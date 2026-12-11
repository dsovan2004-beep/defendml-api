// In-memory stand-in for the queue recovery step-1 database contract.
// Mirrors docs/migrations/queue_recovery_step1.sql (app repository), which is proven
// separately against real PostgreSQL (scripts/qa/queue-recovery/pg-contract.test.mjs).
// Single-threaded: it models outcomes, not lock interleavings. Not a test file.
import assert from 'node:assert/strict';

export const ORIGIN = 'https://jobs.synthetic.invalid';
export const SERVICE_KEY = 'synthetic-only';

const iso = (ms) => (ms == null ? null : new Date(ms).toISOString());
const REPORT_FIELDS = ['total_prompts', 'total_tests', 'blocked_count', 'allowed_count', 'flagged_count',
  'error_count', 'block_rate', 'success_rate', 'total_latency_ms', 'completed_at', 'analysis_completed_at',
  'attack_intelligence', 'remediation_playbook', 'layer_breakdown'];

export function createJobDatabase({
  jobId, reportUuid = '20000000-0000-4000-8000-0000000000aa', targetId = '30000000-0000-4000-8000-0000000000aa',
  organizationId = '50000000-0000-4000-8000-0000000000aa', state = 'queued', now = Date.parse('2026-12-10T22:00:00Z'),
  grantExpiresAt = null, totalScans = 0, memory = [],
} = {}) {
  const clock = { now };
  const jobs = new Map();
  const targets = new Map([[targetId, { id: targetId, status: 'pending', status_job_seq: 1, total_scans: totalScans, last_report_id: null }]]);
  const results = [];
  const memoryRows = new Map(memory.map((m) => [`${m.target_id}|${m.category}`, structuredClone(m)]));
  const requests = [];
  const sends = [];
  const audit = [];
  const inject = {};
  let seq = 1;

  function newJob(id, fields = {}) {
    const job = {
      id: fields.id || reportUuid, report_id: id, job_state: 'queued', target_id: targetId,
      organization_id: organizationId, lease_token: null, lease_expires_at: null, execution_attempts: 0,
      traffic_started_at: null, dispatch_attempts: 0, last_dispatched_at: null, queued_at: clock.now,
      failure_code: null, failed_at: null, admission_seq: seq++, grant_expires_at: grantExpiresAt,
      job_started_at: null, fields: {}, ...fields,
    };
    jobs.set(id, job);
    return job;
  }
  if (jobId) newJob(jobId, { job_state: state });

  const leaseValid = (j, token) => j && j.job_state === 'running' && token && j.lease_token === token
    && j.lease_expires_at != null && j.lease_expires_at > clock.now;
  // targets.last_scan_status CHECK (docs/SPRINT.md Fix #264): any other value fails the RPC.
  const TARGET_STATUSES = ['pending', 'running', 'failed', 'completed'];
  const setTarget = (j, status, countScan) => {
    if (!TARGET_STATUSES.includes(status)) throw Object.assign(Error('targets_last_scan_status_check'), { status: 400 });
    const t = targets.get(j.target_id);
    if (!t || t.status_job_seq > j.admission_seq) return false;
    t.status = status; t.status_job_seq = j.admission_seq;
    if (countScan) { t.total_scans += 1; t.last_report_id = j.id; t.last_scan_at = iso(clock.now); }
    return true;
  };
  const terminate = (j, code) => {
    Object.assign(j, { job_state: 'failed', failure_code: code, failed_at: clock.now, lease_token: null, lease_expires_at: null });
    setTarget(j, 'failed', false);
  };
  const applyFields = (j, fields) => {
    if (!fields || typeof fields !== 'object') return;
    for (const key of REPORT_FIELDS) if (key in fields) j.fields[key] = structuredClone(fields[key]);
  };

  const rpc = {
    scan_job_admit(a) {
      if (!targets.has(a.p_target_id)) return [{ outcome: 'target_missing', report_id: null, job_state: null }];
      const active = [...jobs.values()].find((j) => j.target_id === a.p_target_id && ['queued', 'running'].includes(j.job_state));
      if (active) return [{ outcome: 'existing', report_id: active.report_id, job_state: active.job_state }];
      const j = newJob(a.p_report_id, { id: crypto.randomUUID(), organization_id: a.p_organization_id,
        requested_by: a.p_requested_by, target: a.p_target_url, custom_objective: a.p_custom_objective || null,
        authorization_grant_id: a.p_authorization_grant_id, dispatch_key: a.p_dispatch_key });
      const t = targets.get(a.p_target_id); t.status = 'pending'; t.status_job_seq = j.admission_seq;
      return [{ outcome: 'created', report_id: j.report_id, job_state: 'queued' }];
    },
    scan_job_reserve_dispatch(a) {
      const j = jobs.get(a.p_report_id);
      if (!j || j.job_state !== 'queued' || j.dispatch_attempts !== a.p_expected_attempts) return 'stale';
      if (a.p_dispatch_budget == null || j.dispatch_attempts >= a.p_dispatch_budget) return 'exhausted';
      j.dispatch_attempts += 1; j.last_dispatched_at = clock.now; return 'reserved';
    },
    scan_job_claim(a) {
      const j = jobs.get(a.p_report_id);
      if (!j) return [{ outcome: 'missing' }];
      if (j.job_state == null) return [{ outcome: 'not_a_job' }];
      if (['completed', 'failed'].includes(j.job_state)) return [{ outcome: 'terminal', job_state: j.job_state, failure_code: j.failure_code }];
      if (j.job_state === 'running') {
        if (j.lease_expires_at != null && j.lease_expires_at > clock.now) {
          return [{ outcome: 'busy', lease_expires_at: iso(j.lease_expires_at), target_id: j.target_id, job_state: 'running', execution_attempts: j.execution_attempts }];
        }
        return [{ outcome: 'expired', lease_token: j.lease_token, lease_expires_at: iso(j.lease_expires_at), target_id: j.target_id, job_state: 'running', execution_attempts: j.execution_attempts }];
      }
      if (j.traffic_started_at != null) terminate(j, 'EXECUTION_INTERRUPTED');
      else if (j.execution_attempts >= a.p_attempt_budget) terminate(j, 'EXECUTION_ATTEMPTS_EXHAUSTED');
      else if (j.execution_attempts >= 1 && (j.grant_expires_at == null || j.grant_expires_at <= clock.now)) terminate(j, 'AUTHORIZATION_EXPIRED');
      if (j.job_state === 'failed') return [{ outcome: 'terminal', job_state: 'failed', failure_code: j.failure_code, target_id: j.target_id }];
      Object.assign(j, { job_state: 'running', lease_token: crypto.randomUUID(), lease_expires_at: clock.now + a.p_lease_seconds * 1000,
        execution_attempts: j.execution_attempts + 1, job_started_at: clock.now, failure_code: null });
      setTarget(j, 'running', false);
      return [{ outcome: 'claimed', lease_token: j.lease_token, lease_expires_at: iso(j.lease_expires_at), target_id: j.target_id,
        job_state: 'running', execution_attempts: j.execution_attempts, failure_code: null }];
    },
    scan_job_mark_traffic(a) {
      const j = jobs.get(a.p_report_id);
      if (!leaseValid(j, a.p_token)) return false;
      if (j.traffic_started_at == null) j.traffic_started_at = clock.now;
      return true;
    },
    scan_job_recover(a) {
      const j = jobs.get(a.p_report_id);
      if (!j) return [{ outcome: 'missing' }];
      if (j.job_state !== 'running' || j.lease_token !== a.p_observed_token) {
        return [{ outcome: 'not_applicable', job_state: j.job_state, failure_code: j.failure_code }];
      }
      if (!a.p_voluntary && j.lease_expires_at > clock.now) return [{ outcome: 'live', job_state: 'running' }];
      if (j.traffic_started_at == null && j.execution_attempts < a.p_attempt_budget) {
        Object.assign(j, { job_state: 'queued', lease_token: null, lease_expires_at: null, job_started_at: null });
        setTarget(j, 'pending', false);
        return [{ outcome: 'released', job_state: 'queued', failure_code: null }];
      }
      terminate(j, j.traffic_started_at == null ? 'EXECUTION_ATTEMPTS_EXHAUSTED' : 'EXECUTION_INTERRUPTED');
      return [{ outcome: 'terminated', job_state: 'failed', failure_code: j.failure_code }];
    },
    scan_job_fail(a) {
      assert.match(a.p_failure_code, /^[A-Z][A-Z0-9_]{2,63}$/);
      const j = jobs.get(a.p_report_id);
      if (!leaseValid(j, a.p_token)) return false;
      applyFields(j, a.p_report_fields);
      terminate(j, a.p_failure_code);
      return true;
    },
    scan_job_finalize(a) {
      const j = jobs.get(a.p_report_id);
      if (!leaseValid(j, a.p_token) || j.traffic_started_at == null) return false;
      const rows = Array.isArray(a.p_memory_rows) ? a.p_memory_rows : [];
      if (rows.some((r) => r.target_id !== j.target_id)) throw Object.assign(Error('scan_job_memory_target_mismatch'), { status: 400 });
      applyFields(j, a.p_report_fields);
      Object.assign(j, { job_state: 'completed', failure_code: null, failed_at: null, lease_token: null, lease_expires_at: null });
      if (setTarget(j, 'completed', true)) for (const r of rows) memoryRows.set(`${r.target_id}|${r.category}`, structuredClone(r));
      return true;
    },
    scan_job_sweep_candidates(a) {
      const due = [];
      const exempt = new Set((a.p_hold_exempt || []).map((x) => String(x).toLowerCase()));
      for (const j of jobs.values()) {
        // Held Targets are excluded before ranking; an unknown hold state counts as held.
        if (a.p_hold !== false && !exempt.has(String(j.target_id).toLowerCase())) continue;
        if (j.job_state === 'running' && j.lease_expires_at <= clock.now) {
          due.push({ kind: 'expired_lease', report_id: j.report_id, target_id: j.target_id, organization_id: j.organization_id,
            lease_token: j.lease_token, dispatch_attempts: j.dispatch_attempts, due_since: j.lease_expires_at });
        } else if (j.job_state === 'queued' && (j.last_dispatched_at ?? j.queued_at) <= clock.now - a.p_dispatch_age_seconds * 1000) {
          due.push({ kind: 'aged_queued', report_id: j.report_id, target_id: j.target_id, organization_id: j.organization_id,
            lease_token: null, dispatch_attempts: j.dispatch_attempts, due_since: j.last_dispatched_at ?? j.queued_at });
        }
      }
      due.sort((x, y) => x.due_since - y.due_since);
      const perOrg = new Map();
      return due.filter((d) => {
        const n = (perOrg.get(d.organization_id) || 0) + 1; perOrg.set(d.organization_id, n); return n <= a.p_per_org;
      }).slice(0, a.p_limit).map((d) => ({ ...d, due_since: iso(d.due_since) }));
    },
    scan_job_dispatch_lost(a) {
      const j = jobs.get(a.p_report_id);
      if (!j || j.job_state !== 'queued' || j.dispatch_attempts < a.p_dispatch_budget
        || (j.last_dispatched_at ?? j.queued_at) > clock.now - a.p_dispatch_age_seconds * 1000) return false;
      terminate(j, 'DISPATCH_LOST');
      return true;
    },
  };

  function project(j, select) {
    const all = { ...j, ...j.fields, lease_expires_at: iso(j.lease_expires_at), traffic_started_at: iso(j.traffic_started_at),
      last_dispatched_at: iso(j.last_dispatched_at), queued_at: iso(j.queued_at), job_started_at: iso(j.job_started_at) };
    delete all.fields;
    if (!select || select === '*') return all;
    return Object.fromEntries(select.split(',').map((k) => [k, all[k] ?? null]));
  }

  async function fetcher(input, init = {}) {
    const url = new URL(String(input));
    assert.equal(url.origin, ORIGIN, `unexpected network request to ${url.origin}`);
    const headers = new Headers(init.headers);
    assert.equal(headers.get('apikey'), SERVICE_KEY);
    const method = init.method || 'GET';
    const body = init.body ? JSON.parse(init.body) : null;
    const entry = { path: url.pathname, query: url.search, method, body, headers: Object.fromEntries(headers) };
    requests.push(entry);
    const name = url.pathname.startsWith('/rest/v1/rpc/') ? url.pathname.slice('/rest/v1/rpc/'.length)
      : url.pathname === '/rest/v1/red_team_results' ? 'results' : url.pathname === '/rest/v1/red_team_reports' ? 'read' : url.pathname;
    const hook = inject[name];
    if (hook) {
      const out = await hook({ ...entry, name, db: api });
      if (out !== undefined) return out;
    }
    if (url.pathname.startsWith('/rest/v1/rpc/')) {
      assert.equal(method, 'POST');
      const fn = rpc[name];
      assert.ok(fn, `unknown rpc ${name}`);
      try {
        return Response.json(fn(body));
      } catch (e) {
        return Response.json({ code: 'P0001', message: e.message }, { status: e.status || 400 });
      }
    }
    if (url.pathname === '/rest/v1/red_team_reports') {
      assert.equal(method, 'GET', 'job rows are changed only through RPCs');
      if (!url.searchParams.has('report_id')) {
        // Listing (health check): job_state in./eq., failure_code in., failed_at gte.
        const list = (v) => v?.match(/^in\.\((.*)\)$/)?.[1].split(',') ?? (v?.startsWith('eq.') ? [v.slice(3)] : null);
        const states = list(url.searchParams.get('job_state'));
        const codes = list(url.searchParams.get('failure_code'));
        const since = url.searchParams.get('failed_at')?.replace(/^gte\./, '');
        assert.ok(states, 'listing needs a job_state filter');
        const limit = Number(url.searchParams.get('limit') || Infinity);
        const listed = [...jobs.values()].filter((x) => states.includes(x.job_state)
          && (!codes || codes.includes(x.failure_code))
          && (!since || (x.failed_at != null && x.failed_at >= Date.parse(since)))).slice(0, limit);
        return Response.json(listed.map((x) => project(x, url.searchParams.get('select'))));
      }
      const id = url.searchParams.get('report_id')?.replace(/^eq\./, '');
      let j = jobs.get(id);
      const state = url.searchParams.get('job_state');
      const token = url.searchParams.get('lease_token');
      if (j && state && state !== `eq.${j.job_state}`) j = null;
      if (j && token && token !== `eq.${j.lease_token}`) j = null;
      return Response.json(j ? [project(j, url.searchParams.get('select'))] : []);
    }
    if (url.pathname === '/rest/v1/red_team_results') {
      assert.equal(method, 'POST', 'result rows are never deleted or patched');
      for (const row of body) {
        const j = [...jobs.values()].find((x) => x.id === row.report_uuid);
        if (j && j.job_state != null && (!leaseValid(j, row.lease_token) || j.traffic_started_at == null)) {
          return Response.json({ code: 'P0001', message: 'scan_job_lease_rejected' }, { status: 400 });
        }
      }
      for (const row of body) {
        if (!results.some((r) => r.report_uuid === row.report_uuid && r.test_id === row.test_id)) results.push(structuredClone(row));
      }
      return new Response(null, { status: 201 });
    }
    if (url.pathname === '/rest/v1/target_memory') {
      assert.equal(method, 'GET', 'memory is written only inside finalize');
      const rows = [...memoryRows.values()].filter((m) => `eq.${m.target_id}` === url.searchParams.get('target_id'));
      return Response.json(rows, { headers: { 'content-range': `0-${Math.max(rows.length - 1, 0)}/${rows.length}` } });
    }
    if (url.pathname === '/rest/v1/audit_logs') {
      assert.equal(method, 'POST');
      // Live CHECK audit_logs_exactly_one_organization_model: exactly one of org_id and
      // current_organization_id is set.
      for (const row of [body].flat()) {
        if ((row.org_id != null) === (row.current_organization_id != null)) {
          return Response.json({ code: '23514', message: 'audit_logs_exactly_one_organization_model' }, { status: 400 });
        }
      }
      audit.push(body);
      return new Response(null, { status: 201 });
    }
    throw Error(`unexpected synthetic request ${method} ${url.pathname}`);
  }

  const queue = {
    failures: 0,
    async send(message) {
      if (queue.failures > 0) { queue.failures -= 1; throw Error('synthetic queue send failure'); }
      sends.push(structuredClone(message));
    },
  };

  const api = {
    clock, jobs, targets, results, memoryRows, requests, sends, audit, inject, queue, rpc, fetcher, newJob,
    job: (id = jobId) => jobs.get(id),
    target: () => targets.get(targetId),
    env: (extra = {}) => ({ SUPABASE_URL: ORIGIN, SUPABASE_SERVICE_ROLE_KEY: SERVICE_KEY, SCAN_JOB_INTERNAL_TOKEN: 'synthetic-internal', SCAN_JOBS: queue, ...extra }),
    // Direct table writes (PATCH/DELETE/PUT) never happen in step 1.
    directWrites: () => requests.filter((r) => ['PATCH', 'DELETE', 'PUT'].includes(r.method)),
    rpcCalls: (fn) => requests.filter((r) => r.path === `/rest/v1/rpc/${fn}`),
    claimNow(id = jobId, leaseSeconds = 1200) {
      const [row] = rpc.scan_job_claim({ p_report_id: id, p_lease_seconds: leaseSeconds, p_attempt_budget: 2 });
      assert.equal(row.outcome, 'claimed');
      return row.lease_token;
    },
    markTrafficNow(id = jobId, token = jobs.get(id)?.lease_token) {
      assert.equal(rpc.scan_job_mark_traffic({ p_report_id: id, p_token: token }), true);
    },
  };
  return api;
}

// Installs a fake as globalThis.fetch for one test and a deterministic Date.
export async function withGlobals(db, run) {
  const oldFetch = globalThis.fetch; const OldDate = Date;
  globalThis.fetch = db.fetcher;
  globalThis.Date = class extends OldDate {
    constructor(...args) { super(...(args.length ? args : [db.clock.now])); }
    static now() { return db.clock.now; }
  };
  try { return await run(); } finally { globalThis.fetch = oldFetch; globalThis.Date = OldDate; }
}

// Queue message double that records ack/retry decisions.
export function message(jobId, attempts = 1) {
  const receipt = { ack: 0, retry: 0, delays: [] };
  return {
    receipt,
    body: { jobId }, attempts,
    ack() { receipt.ack += 1; },
    retry(options) { receipt.retry += 1; receipt.delays.push(options?.delaySeconds); },
  };
}

// The completion closures defined in worker.js before the first interface branch.
export function completionPrelude(source) {
  const start = source.indexOf('        const stampRows = (rows) =>');
  const end = source.indexOf('        };\n', source.indexOf('        const completeReport = async', start)) + '        };\n'.length;
  assert.ok(start > 0 && end > start, 'completion prelude present');
  return source.slice(start, end);
}
