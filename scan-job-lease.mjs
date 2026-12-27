// Execution authority for durable scan jobs (queue recovery step 1, design 2026-12-10).
//
// Every authority-dependent write goes through a service-role Postgres RPC that locks the
// job row first and validates the lease with clock_timestamp() after the lock
// (docs/migrations/queue_recovery_step1.sql in the app repository). This module only
// wraps those RPCs; it never decides authority on its own. A transport or decoding
// failure is UNKNOWN, never success and never proof of rejection.
import { buildScanJobMessage } from './worker-helpers.mjs';
import { releaseValidationTargets, scanReleaseHeld } from './scan-release-hold.mjs';

export const SCAN_JOB_LEASE_SECONDS = 20 * 60;          // > 15 min consumer wall limit
export const SCAN_JOB_ATTEMPT_BUDGET = 2;               // owner decision P6
export const SCAN_JOB_DISPATCH_BUDGET = 5;              // total queue sends per job
export const SCAN_JOB_DISPATCH_AGE_SECONDS = 10 * 60;   // queued without delivery → re-send
export const SCAN_JOB_SWEEP_LIMIT = 25;
export const SCAN_JOB_SWEEP_PER_ORG = 3;
export const SCAN_JOB_HEADER = 'x-defendml-scan-job';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
export const isUuid = (value) => typeof value === 'string' && UUID.test(value);

export function scanJobConfig(env, fetchImpl = fetch) {
  const serviceKey = env.SUPABASE_SERVICE_ROLE_KEY || env.SUPABASE_SERVICE_ROLE;
  if (!env.SUPABASE_URL || !serviceKey) return null;
  return {
    url: env.SUPABASE_URL,
    // Callers use cfg.fetchImpl(...). The Workers runtime throws "Illegal invocation" when
    // its fetch runs with `this` bound to another object (here, cfg), and Node does not, so
    // the tests never saw it. Wrap it: the platform fetch is always called plainly.
    fetchImpl: (...args) => fetchImpl(...args),
    headers: { 'content-type': 'application/json', apikey: serviceKey, authorization: `Bearer ${serviceKey}` },
  };
}

export async function scanJobRpc(cfg, name, args) {
  try {
    const res = await cfg.fetchImpl(`${cfg.url}/rest/v1/rpc/${name}`, {
      method: 'POST', headers: cfg.headers, body: JSON.stringify(args),
    });
    if (!res.ok) return { ok: false, status: res.status, data: null };
    return { ok: true, status: res.status, data: await res.json() };
  } catch (_) {
    return { ok: false, status: 0, data: null };
  }
}

// RETURNS TABLE functions answer with exactly one row; anything else is UNKNOWN.
function singleRow(result) {
  if (!result.ok || !Array.isArray(result.data) || result.data.length !== 1) return null;
  const row = result.data[0];
  return row && typeof row === 'object' && !Array.isArray(row) ? row : null;
}
const boolOutcome = (result, yes, no) =>
  !result.ok ? 'unknown' : result.data === true ? yes : result.data === false ? no : 'unknown';

// ── Admission and dispatch ──────────────────────────────────────────────────────
export async function admitScanJob(cfg, args) {
  const row = singleRow(await scanJobRpc(cfg, 'scan_job_admit', {
    p_report_id: args.reportId, p_target_id: args.targetId, p_organization_id: args.organizationId,
    p_requested_by: args.requestedBy, p_target_url: args.targetUrl,
    p_custom_objective: args.customObjective || '', p_authorization_grant_id: args.grantId,
    p_dispatch_key: args.dispatchKey,
  }));
  if (!row || !['created', 'existing', 'target_missing'].includes(row.outcome)) return { outcome: 'unknown' };
  return { outcome: row.outcome, reportId: row.report_id, state: row.job_state };
}

// 'reserved' | 'stale' | 'exhausted' | 'unknown'. The database enforces the dispatch budget
// under the job-row lock, so no send path (dispatch, aged re-send, post-release re-send)
// can exceed it.
const RESERVE_OUTCOMES = ['reserved', 'stale', 'exhausted'];
export async function reserveDispatch(cfg, reportId, expectedAttempts) {
  const result = await scanJobRpc(cfg, 'scan_job_reserve_dispatch', {
    p_report_id: reportId, p_expected_attempts: expectedAttempts, p_dispatch_budget: SCAN_JOB_DISPATCH_BUDGET,
  });
  return result.ok && RESERVE_OUTCOMES.includes(result.data) ? result.data : 'unknown';
}

// Records the send before sending, so total sends stay bounded even when a send's
// outcome is ambiguous. A failed send leaves the job queued; the sweeper re-sends it.
export async function sendScanJob(cfg, queue, reportId, expectedAttempts) {
  const reservation = await reserveDispatch(cfg, reportId, expectedAttempts);
  if (reservation !== 'reserved') return reservation;
  try {
    await queue.send(buildScanJobMessage(reportId));
    return 'sent';
  } catch (_) {
    return 'send_failed';
  }
}

// ── Claim, recovery, reads ──────────────────────────────────────────────────────
const CLAIM_OUTCOMES = ['missing', 'not_a_job', 'terminal', 'busy', 'expired', 'claimed'];
export async function claimScanJob(cfg, reportId) {
  const row = singleRow(await scanJobRpc(cfg, 'scan_job_claim', {
    p_report_id: reportId, p_lease_seconds: SCAN_JOB_LEASE_SECONDS, p_attempt_budget: SCAN_JOB_ATTEMPT_BUDGET,
  }));
  if (!row || !CLAIM_OUTCOMES.includes(row.outcome)) return { outcome: 'unknown' };
  if (row.outcome === 'claimed' && !isUuid(row.lease_token)) return { outcome: 'unknown' };
  return {
    outcome: row.outcome, token: row.lease_token || null, leaseExpiresAt: row.lease_expires_at || null,
    targetId: row.target_id || null, state: row.job_state || null, failureCode: row.failure_code || null,
  };
}

const RECOVER_OUTCOMES = ['missing', 'not_applicable', 'live', 'released', 'terminated'];
export async function recoverScanJob(cfg, reportId, observedToken, voluntary) {
  if (!isUuid(observedToken)) return { outcome: 'not_applicable' };
  const row = singleRow(await scanJobRpc(cfg, 'scan_job_recover', {
    p_report_id: reportId, p_observed_token: observedToken, p_voluntary: voluntary,
    p_attempt_budget: SCAN_JOB_ATTEMPT_BUDGET,
  }));
  if (!row || !RECOVER_OUTCOMES.includes(row.outcome)) return { outcome: 'unknown' };
  return { outcome: row.outcome, state: row.job_state || null, failureCode: row.failure_code || null };
}

export async function failScanJob(cfg, reportId, token, code, fields = null) {
  if (!isUuid(token)) return 'rejected';
  return boolOutcome(await scanJobRpc(cfg, 'scan_job_fail', {
    p_report_id: reportId, p_token: token, p_failure_code: code, p_report_fields: fields,
  }), 'failed', 'rejected');
}

// Read-only job lookup. Returns the row, null for a confirmed-missing job, or
// undefined when the answer is UNKNOWN.
export async function readScanJob(cfg, reportId, select) {
  try {
    const res = await cfg.fetchImpl(`${cfg.url}/rest/v1/red_team_reports?report_id=eq.${encodeURIComponent(reportId)}&select=${select}&limit=1`, { headers: cfg.headers });
    if (!res.ok) return undefined;
    const rows = await res.json();
    if (!Array.isArray(rows) || rows.length > 1) return undefined;
    if (rows.length === 0) return null;
    const row = rows[0];
    if (!row || typeof row !== 'object' || Array.isArray(row) || row.report_id !== reportId) return undefined;
    return row;
  } catch (_) {
    return undefined;
  }
}

// An observer of a live lease waits for it: remaining lease + 60 s (design 4.5).
export function busyRetryDelaySeconds(leaseExpiresAt, nowMs = Date.now()) {
  const expires = Date.parse(leaseExpiresAt || '');
  const fallback = SCAN_JOB_LEASE_SECONDS + 60;
  if (!Number.isFinite(expires)) return fallback;
  return Math.min(fallback, Math.max(60, Math.ceil((expires - nowMs) / 1000) + 60));
}

// ── Lease holder (the executing request) ──────────────────────────────────────────
export function scanJobLease(cfg, reportId, token) {
  const call = async (name, args, yes, no) => {
    const first = boolOutcome(await scanJobRpc(cfg, name, args), yes, no);
    if (first !== 'unknown') return first;
    // One retry: every lease RPC is fenced, so a duplicate after an ambiguous
    // commit is rejected by validation rather than applied twice.
    return boolOutcome(await scanJobRpc(cfg, name, args), yes, no);
  };
  return Object.freeze({
    reportId,
    token,
    // No Target request may be sent unless this returns 'confirmed' (design 4.3).
    markTraffic: async () => boolOutcome(await scanJobRpc(cfg, 'scan_job_mark_traffic', {
      p_report_id: reportId, p_token: token,
    }), 'confirmed', 'rejected'),
    stamp: (rows) => rows.map((row) => ({ ...row, lease_token: token })),
    finalize: (reportFields, memoryRows) => call('scan_job_finalize', {
      p_report_id: reportId, p_token: token, p_report_fields: reportFields, p_memory_rows: memoryRows,
    }, 'finalized', 'rejected'),
    fail: (code, reportFields = null) => call('scan_job_fail', {
      p_report_id: reportId, p_token: token, p_failure_code: code, p_report_fields: reportFields,
    }, 'failed', 'rejected'),
  });
}

// ── Escalation signal (owner decision P7) ────────────────────────────────────────────
// One structured log line per event, for diagnosis. Alerting does not depend on it: a
// stopped or failing sweeper is detected from job state by the health check below. No
// audit_logs row: every audit row must name exactly one organization
// (audit_logs_exactly_one_organization_model), and a sweeper event names none.
export function recordScanJobEscalation(event, log = console) {
  log.error(JSON.stringify({ type: 'scan_job.escalation', ...event, timestamp: new Date().toISOString() }));
}

// ── Sweeper (cron). Transitions rows and re-sends; never executes a scan. ─────────────
// Both sweeper branches spend the same dispatch budget and end the job the same way.
async function endDispatchLost(cfg, reportId, summary) {
  const lost = boolOutcome(await scanJobRpc(cfg, 'scan_job_dispatch_lost', {
    p_report_id: reportId, p_dispatch_budget: SCAN_JOB_DISPATCH_BUDGET,
    p_dispatch_age_seconds: SCAN_JOB_DISPATCH_AGE_SECONDS,
  }), 'lost', 'skipped');
  if (lost === 'lost') summary.dispatch_lost++;
  else if (lost === 'unknown') summary.errors++;
  else summary.skipped++;
}
async function resendWithinBudget(cfg, env, reportId, attempts, summary) {
  const sent = await sendScanJob(cfg, env.SCAN_JOBS, reportId, attempts);
  if (sent === 'sent') summary.resent++;
  else if (sent === 'send_failed') summary.send_failed++;
  else if (sent === 'exhausted') await endDispatchLost(cfg, reportId, summary);
  else if (sent === 'unknown') summary.errors++;
  else summary.skipped++;
}

export async function runScanJobSweep(env, { fetchImpl = fetch, log = console } = {}) {
  const summary = { candidates: 0, released: 0, terminated: 0, resent: 0, send_failed: 0,
    dispatch_lost: 0, held: 0, skipped: 0, errors: 0 };
  const cfg = scanJobConfig(env, fetchImpl);
  if (!cfg || !env.SCAN_JOBS) {
    recordScanJobEscalation({ reason: 'sweeper_unconfigured' }, log);
    return { status: 'unconfigured', summary };
  }
  // Held Targets are excluded in SQL before ranking, so they never occupy the run's slots.
  const listed = await scanJobRpc(cfg, 'scan_job_sweep_candidates', {
    p_limit: SCAN_JOB_SWEEP_LIMIT, p_per_org: SCAN_JOB_SWEEP_PER_ORG,
    p_dispatch_age_seconds: SCAN_JOB_DISPATCH_AGE_SECONDS,
    p_hold: env.SCAN_RELEASE_HOLD === 'true', p_hold_exempt: [...releaseValidationTargets(env)],
  });
  if (!listed.ok || !Array.isArray(listed.data)) {
    recordScanJobEscalation({ reason: 'sweeper_candidates_unavailable', status: listed.status }, log);
    return { status: 'failed', summary };
  }
  summary.candidates = listed.data.length;
  for (const row of listed.data) {
    const reportId = row && typeof row.report_id === 'string' ? row.report_id : '';
    if (!reportId) { summary.errors++; continue; }
    // Release hold backstop (the SQL already excludes held Targets): no claims, releases,
    // re-sends or terminal transitions for held Targets.
    if (scanReleaseHeld(env, row.target_id)) { summary.held++; continue; }
    const attempts = Number(row.dispatch_attempts);
    if (!Number.isInteger(attempts) || attempts < 0) { summary.errors++; continue; }
    if (row.kind === 'expired_lease') {
      const recovered = await recoverScanJob(cfg, reportId, row.lease_token, false);
      if (recovered.outcome === 'released') {
        summary.released++;
        await resendWithinBudget(cfg, env, reportId, attempts, summary);
      } else if (recovered.outcome === 'terminated') summary.terminated++;
      else if (recovered.outcome === 'unknown') summary.errors++;
      else summary.skipped++;
    } else if (row.kind === 'aged_queued') {
      if (attempts >= SCAN_JOB_DISPATCH_BUDGET) await endDispatchLost(cfg, reportId, summary);
      else await resendWithinBudget(cfg, env, reportId, attempts, summary);
    } else {
      summary.errors++;
    }
  }
  log.log(JSON.stringify({ type: 'scan_job.sweep', ...summary }));
  const backlog = summary.candidates >= SCAN_JOB_SWEEP_LIMIT;
  if (summary.errors > 0 || summary.send_failed > 0 || summary.dispatch_lost > 0 || backlog) {
    recordScanJobEscalation({ reason: backlog ? 'sweeper_backlog' : 'sweeper_errors', ...summary }, log);
  }
  return { status: 'ok', summary };
}

// ── Health check (owner decision P7) ──────────────────────────────────────────────────
// State-based: a job the sweeper should already have moved on is overdue, and a recent
// failure DefendML owns is failing, so a stopped or failing sweeper, a lost queue and a
// crashing executor all show here without the sweeper reporting on itself. An external
// HTTP monitor polls GET /api/health/scan-jobs and alerts the owner on any non-200. The
// body carries counts only: no job, organization or Target ids.
export const SCAN_JOB_HEALTH_GRACE_SECONDS = 15 * 60;          // three sweep intervals
export const SCAN_JOB_HEALTH_MAX_AGE_SECONDS = 3 * 60 * 60;     // operational escalation
export const SCAN_JOB_HEALTH_FAILURE_WINDOW_SECONDS = 30 * 60;  // a failure alerts this long
export const SCAN_JOB_HEALTH_ROW_LIMIT = 500;
export const SCAN_JOB_HEALTH_MEMO_SECONDS = 30;                 // bounds database reads
// Terminal codes DefendML owns (not the customer's endpoint or an operator's decision).
// WORKER_REJECTED is left out: it also covers policy refusals such as the free-tier scan
// limit (402) and a deleted Target (404), which must not raise a platform alert.
export const SCAN_JOB_PLATFORM_FAILURE_CODES = ['EXECUTION_INTERRUPTED', 'DISPATCH_LOST',
  'EXECUTION_ATTEMPTS_EXHAUSTED', 'AUTHORIZATION_EXPIRED', 'RESULT_STORAGE_REJECTED'];

// Overdue classes; one row can fall in several. A row with any timestamp that cannot be
// read (missing admission time, malformed, or infinite) is unreadable only, never healthy.
export function assessScanJobHealth(rows, nowMs) {
  const counts = { active: 0, expired_lease: 0, unleased_running: 0, aged_queued: 0, over_age: 0, unreadable: 0 };
  const grace = SCAN_JOB_HEALTH_GRACE_SECONDS * 1000;
  const time = (v) => (v == null ? null : typeof v === 'string' ? Date.parse(v) : NaN);
  for (const row of rows) {
    counts.active++;
    const state = row && row.job_state;
    const queuedAt = time(row && row.queued_at);
    const dispatchedAt = time(row && row.last_dispatched_at);
    const leaseAt = time(row && row.lease_expires_at);
    if (queuedAt == null || [queuedAt, dispatchedAt, leaseAt].some((t) => Number.isNaN(t))
        || (state !== 'queued' && state !== 'running')) {
      counts.unreadable++;
      continue;
    }
    if (state === 'running' && leaseAt == null) counts.unleased_running++;
    if (state === 'running' && leaseAt != null && leaseAt <= nowMs - grace) counts.expired_lease++;
    if (state === 'queued' && (dispatchedAt ?? queuedAt) <= nowMs - SCAN_JOB_DISPATCH_AGE_SECONDS * 1000 - grace) {
      counts.aged_queued++;
    }
    if (queuedAt <= nowMs - SCAN_JOB_HEALTH_MAX_AGE_SECONDS * 1000) counts.over_age++;
  }
  return counts;
}

// Concurrent requests in one isolate share one read: the memo holds the in-flight promise.
let healthMemo = null;
export function resetScanJobHealthMemo() { healthMemo = null; }

// Resolves { status, body }: 200 ok; 503 backlog, overdue, failing, held or unavailable.
export function checkScanJobHealth(env, { fetchImpl = fetch, now = Date.now() } = {}) {
  if (healthMemo && now - healthMemo.at >= 0 && now - healthMemo.at < SCAN_JOB_HEALTH_MEMO_SECONDS * 1000) {
    return healthMemo.promise;
  }
  const promise = readScanJobHealth(env, fetchImpl, now)
    .catch(() => ({ status: 503, body: { status: 'unavailable', checked_at: new Date(now).toISOString() } }));
  healthMemo = { at: now, promise };
  return promise;
}

async function readRows(cfg, query) {
  try {
    const res = await cfg.fetchImpl(`${cfg.url}/rest/v1/red_team_reports?${query}`, { headers: cfg.headers });
    if (!res.ok) return null;
    const rows = await res.json();
    return Array.isArray(rows) ? rows : null;
  } catch (_) {
    return null;
  }
}

async function readScanJobHealth(env, fetchImpl, now) {
  const checkedAt = new Date(now).toISOString();
  const unavailable = { status: 503, body: { status: 'unavailable', checked_at: checkedAt } };
  const cfg = scanJobConfig(env, fetchImpl);
  if (!cfg) return unavailable;
  const since = new Date(now - SCAN_JOB_HEALTH_FAILURE_WINDOW_SECONDS * 1000).toISOString();
  const [rows, failures] = await Promise.all([
    readRows(cfg, 'select=job_state,queued_at,last_dispatched_at,lease_expires_at'
      + `&job_state=in.(queued,running)&limit=${SCAN_JOB_HEALTH_ROW_LIMIT + 1}`),
    readRows(cfg, `select=failure_code&job_state=eq.failed&failed_at=gte.${encodeURIComponent(since)}`
      + `&failure_code=in.(${SCAN_JOB_PLATFORM_FAILURE_CODES.join(',')})&limit=${SCAN_JOB_HEALTH_ROW_LIMIT + 1}`),
  ]);
  if (!rows || !failures) return unavailable;
  const counts = assessScanJobHealth(rows.slice(0, SCAN_JOB_HEALTH_ROW_LIMIT), now);
  const recentFailures = Math.min(failures.length, SCAN_JOB_HEALTH_ROW_LIMIT);
  const overdue = counts.expired_lease + counts.unleased_running + counts.aged_queued + counts.over_age + counts.unreadable;
  const status = rows.length > SCAN_JOB_HEALTH_ROW_LIMIT ? 'backlog'
    : overdue > 0 ? 'overdue'
    : recentFailures > 0 ? 'failing'
    : env.SCAN_RELEASE_HOLD === 'true' ? 'held'
    : 'ok';
  return { status: status === 'ok' ? 200 : 503,
    body: { status, checked_at: checkedAt, ...counts, recent_failures: recentFailures } };
}
