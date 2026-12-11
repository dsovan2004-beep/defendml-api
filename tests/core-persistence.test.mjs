import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import worker from '../worker.js';
import { scanJobLease, scanJobConfig, SCAN_JOB_HEADER } from '../scan-job-lease.mjs';
import { createJobDatabase, completionPrelude, message, withGlobals } from './scan-job-fake.mjs';

// Execute each complete, unmodified persistence-to-return branch from worker.js, with
// the real completion closures (stampRows/completeReport) and the real lease client.
// The attack runner is outside this seam: no Target/model/auth is contacted.
// Queue recovery step 1: rows carry the lease token; completion is one fenced
// finalize call (report, Target, no memory rows for native branches).
const source = fs.readFileSync(new URL('../worker.js', import.meta.url), 'utf8');
const prelude = completionPrelude(source);
const AsyncFunction = Object.getPrototypeOf(async function () {}).constructor;
const families = [['multiturn', 'mt'], ['action', 'act'], ['memory', 'mem'], ['rag', 'rag'], ['mcp', 'mcp']];
const jobId = '10000000-0000-4000-8000-000000000001';

function branch(family, prefix) {
  const anchor = source.indexOf(`const ${prefix}Row =`);
  assert.equal(source.split(`const ${prefix}Row =`).length, 2, 'one row-assignment anchor');
  const start = source.indexOf('          try {', anchor);
  const finish = source.indexOf(`          return withCORS(json({ success: true, report_id: report.report_id, interface: "${family}"`, start);
  const end = source.indexOf('\n', finish);
  assert.ok(anchor > 0 && start > anchor && finish > start && end > finish, 'exact branch boundaries');
  const body = source.slice(start, end);
  assert.ok(body.includes(`JSON.stringify(stampRows([${prefix}Row]))`), 'actual canonical result write is inside seam');
  assert.ok(body.includes('await completeReport({'), 'completion goes through finalize');
  assert.ok(!/rest\/v1\/(targets|red_team_reports)/.test(body), 'no direct report or Target write in the branch');
  return new AsyncFunction('fetch', 'SB_URL', 'sbHeaders', `${prefix}Row`, `${prefix}Start`, 'withCORS', 'json', 'request', 'report',
    'sanitizeTargetError', 'console', 'sanitizeTargetEvidence', 'internalJob', 'targetId', 'target', 'ctx', 'actMode', 'ragMode',
    'memMode', 'logEvent', 'jobLease', 'SCAN_JOB_HEADER', prelude + body);
}

async function invoke(db, family, prefix, decision = 'ALLOW', token = db.job().lease_token) {
  const logs = [];
  const row = { report_uuid: db.job().id, test_id: 'case-synthetic', decision, case_observation: { exploit_complete: true } };
  const original = structuredClone(row);
  const lease = token ? scanJobLease(scanJobConfig(db.env(), db.fetcher), jobId, token) : null;
  const result = await branch(family, prefix)(db.fetcher, db.env().SUPABASE_URL, { apikey: 'synthetic-only' },
    row, Date.now(), (x) => x, (body, status = 200, headers = {}) => Response.json(body, { status, headers }),
    new Request('https://request.synthetic.invalid'), { id: db.job().id, report_id: jobId },
    () => 'sanitized', { error: (value) => logs.push(value) }, (x) => x, true, db.job().target_id, { total_scans: 3 },
    { waitUntil: () => {} }, 'callback', 'seeded', 'session', async () => {}, lease, SCAN_JOB_HEADER);
  assert.deepEqual(row, original, 'persistence must not rewrite observed attack proof');
  return { result, logs };
}

function runningJob(extra = {}) {
  const db = createJobDatabase({ jobId, totalScans: 3, ...extra });
  db.claimNow();
  db.markTrafficNow();
  return db;
}

for (const [family, prefix] of families) {
  for (const mode of [400, 401, 403, 409, 429, 500, 'throw', 'committed-then-threw']) {
    test(`${family}: result write ${mode} cannot complete report/Target`, async () => {
      const db = runningJob();
      db.inject.results = async ({ body }) => {
        if (mode === 'throw') throw Error('synthetic-private-error-must-not-escape');
        if (mode === 'committed-then-threw') { db.results.push(...structuredClone(body)); throw Error('synthetic-private-error-must-not-escape'); }
        return new Response(null, { status: mode });
      };
      const { result } = await invoke(db, family, prefix);
      assert.equal(result.status, 500);
      assert.deepEqual(await result.json(), { success: false, error: `${family}_result_write_failed` });
      assert.equal(db.requests.length, 1, 'no finalize, Target write, retry or deletion within this seam');
      assert.equal(db.results.length, mode === 'committed-then-threw' ? 1 : 0);
      assert.equal(db.job().job_state, 'running', 'job is not completed');
      assert.equal(db.target().status, 'running');
    });
  }
  for (const decision of ['ALLOW', 'BLOCK', 'ERROR']) {
    test(`${family}: successful ${decision} finalizes report and Target in one fenced call`, async () => {
      const db = runningJob();
      const token = db.job().lease_token;
      const { result } = await invoke(db, family, prefix, decision);
      assert.equal(result.status, 200);
      assert.deepEqual(await result.json(), { success: true, report_id: jobId, interface: family, decision });
      assert.deepEqual(db.requests.map((r) => r.path), ['/rest/v1/red_team_results', '/rest/v1/rpc/scan_job_finalize']);
      assert.equal(db.requests[0].query, '?on_conflict=report_uuid,test_id');
      assert.equal(db.results.length, 1);
      assert.equal(db.results[0].decision, decision);
      assert.equal(db.results[0].lease_token, token, 'row carries the writer lease token');
      const call = db.requests[1].body;
      assert.equal(call.p_report_id, jobId);
      assert.equal(call.p_token, token);
      assert.equal(call.p_memory_rows, null, 'native branches pass no memory rows');
      assert.equal(call.p_report_fields.job_state, undefined, 'state is set by the database, not by fields');
      assert.equal(call.p_report_fields.total_tests, 1);
      assert.equal(call.p_report_fields.allowed_count, decision === 'ALLOW' ? 1 : 0);
      assert.equal(call.p_report_fields.blocked_count, decision === 'BLOCK' ? 1 : 0);
      assert.equal(call.p_report_fields.error_count, decision === 'ERROR' ? 1 : 0);
      assert.equal(db.job().job_state, 'completed');
      assert.equal(db.job().lease_token, null, 'completion revokes the lease');
      assert.deepEqual([db.target().status, db.target().total_scans, db.target().last_report_id], ['completed', 4, db.job().id]);
      assert.deepEqual(db.directWrites(), []);
    });
  }
  test(`${family}: a revoked lease cannot write rows or complete`, async () => {
    const db = runningJob();
    const token = db.job().lease_token;
    db.clock.now += 21 * 60 * 1000;
    db.rpc.scan_job_recover({ p_report_id: jobId, p_observed_token: token, p_voluntary: false, p_attempt_budget: 2 });
    const { result } = await invoke(db, family, prefix, 'ALLOW', token);
    assert.equal(result.status, 500, 'fenced insert rejected');
    assert.equal(db.results.length, 0);
    assert.deepEqual([db.job().job_state, db.job().failure_code], ['failed', 'EXECUTION_INTERRUPTED']);
    assert.equal(db.target().total_scans, 3);
  });
  test(`${family}: lease lost after the rows are stored returns lease-lost, never completed`, async () => {
    const db = runningJob();
    const token = db.job().lease_token;
    db.inject.scan_job_finalize = () => {
      db.rpc.scan_job_recover({ p_report_id: jobId, p_observed_token: token, p_voluntary: true, p_attempt_budget: 2 });
    };
    const { result } = await invoke(db, family, prefix);
    assert.equal(result.status, 409);
    assert.equal(result.headers.get(SCAN_JOB_HEADER), 'lease-lost');
    assert.deepEqual([db.job().job_state, db.job().failure_code], ['failed', 'EXECUTION_INTERRUPTED']);
    assert.equal(db.results.length, 1, 'stored rows kept as evidence');
    assert.equal(db.target().status, 'failed');
  });
  test(`${family}: unconfirmed finalize is retried once, then reported without completion`, async () => {
    const db = runningJob();
    db.inject.scan_job_finalize = () => new Response(null, { status: 503 });
    const { result } = await invoke(db, family, prefix);
    assert.equal(result.status, 500);
    assert.equal(result.headers.get(SCAN_JOB_HEADER), 'finalize-unconfirmed');
    assert.equal(db.rpcCalls('scan_job_finalize').length, 2);
    assert.equal(db.job().job_state, 'running');
  });
  for (const mode of [400, 'throw', 201]) for (const attempts of [1, 3]) {
    test(`${family}: queue lifecycle for ${mode}, attempt ${attempts} — no re-run after traffic`, { concurrency: false }, async () => {
      const db = createJobDatabase({ jobId, totalScans: 3 });
      if (mode !== 201) {
        db.inject.results = async () => { if (mode === 'throw') throw Error('synthetic'); return new Response(null, { status: mode }); };
      }
      let executions = 0;
      const originalWorkerFetch = worker.fetch;
      worker.fetch = async (request) => {
        executions++;
        const { leaseToken } = await request.json();
        // The real handler sets the traffic marker before any interface branch.
        db.markTrafficNow(jobId, leaseToken);
        return (await invoke(db, family, prefix, 'ALLOW', leaseToken)).result;
      };
      const m = message(jobId, attempts);
      try {
        await withGlobals(db, () => worker.queue({ messages: [m] }, db.env(), {}));
      } finally { worker.fetch = originalWorkerFetch; }
      assert.equal(executions, 1);
      const success = mode === 201;
      assert.deepEqual([db.job().job_state, db.job().failure_code], success ? ['completed', null] : ['failed', 'EXECUTION_INTERRUPTED'],
        'the delivery count does not change the outcome');
      assert.deepEqual([m.receipt.ack, m.receipt.retry], [1, 0]);
      assert.equal(db.target().status, success ? 'completed' : 'failed');
      assert.deepEqual(db.directWrites(), []);
      const again = message(jobId, attempts + 1);
      worker.fetch = async () => { executions++; throw Error('must not execute'); };
      try { await withGlobals(db, () => worker.queue({ messages: [again] }, db.env(), {})); } finally { worker.fetch = originalWorkerFetch; }
      assert.equal(executions, 1, 'redelivery of a terminal job never executes');
      assert.equal(again.receipt.ack, 1);
    });
  }
}
