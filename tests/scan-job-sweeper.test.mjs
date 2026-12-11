import test from 'node:test';
import assert from 'node:assert/strict';
import worker from '../worker.js';
import { runScanJobSweep, SCAN_JOB_DISPATCH_BUDGET } from '../scan-job-lease.mjs';
import { createJobDatabase, withGlobals } from './scan-job-fake.mjs';

// Sweeper (queue recovery design 4.6): transitions rows and re-sends; never executes.
const MIN = 60 * 1000;
const JOB = '40000000-0000-4000-8000-000000000031';
const quiet = () => { const lines = []; return { lines, log: (x) => lines.push(['log', x]), error: (x) => lines.push(['error', x]) }; };
async function sweep(db, env = {}) {
  const log = quiet();
  let executions = 0; const original = worker.fetch;
  worker.fetch = async () => { executions++; throw Error('the sweeper must never execute a scan'); };
  try {
    const out = await withGlobals(db, () => runScanJobSweep(db.env(env), { fetchImpl: db.fetcher, log }));
    assert.equal(executions, 0);
    return { ...out, log };
  } finally { worker.fetch = original; }
}
const auditWrites = (db) => db.requests.filter((r) => r.path === '/rest/v1/audit_logs').length;
const escalations = (log) => log.lines.filter(([kind, x]) => kind === 'error' && JSON.parse(x).type === 'scan_job.escalation').map(([, x]) => JSON.parse(x));

test('bounded, fair candidate query: 25 per run, 3 per organization, 10-minute dispatch age', async () => {
  const db = createJobDatabase({ jobId: JOB });
  await sweep(db);
  assert.deepEqual(db.rpcCalls('scan_job_sweep_candidates')[0].body, { p_limit: 25, p_per_org: 3, p_dispatch_age_seconds: 600, p_hold: false, p_hold_exempt: [] });
});

test('expired lease before traffic: released and re-sent once', async () => {
  const db = createJobDatabase({ jobId: JOB });
  assert.equal(db.rpc.scan_job_reserve_dispatch({ p_report_id: JOB, p_expected_attempts: 0, p_dispatch_budget: SCAN_JOB_DISPATCH_BUDGET }), 'reserved');
  db.claimNow();
  db.clock.now += 21 * MIN;
  const { summary } = await sweep(db);
  assert.deepEqual([summary.released, summary.resent], [1, 1]);
  assert.deepEqual(db.sends, [{ jobId: JOB }]);
  assert.deepEqual([db.job().job_state, db.job().dispatch_attempts], ['queued', 2]);
  assert.deepEqual(db.directWrites(), []);
});

test('expired lease after traffic: EXECUTION_INTERRUPTED; nothing re-sent', async () => {
  const db = createJobDatabase({ jobId: JOB });
  db.claimNow(); db.markTrafficNow();
  db.clock.now += 21 * MIN;
  const { summary } = await sweep(db);
  assert.equal(summary.terminated, 1);
  assert.deepEqual([db.job().failure_code, db.target().status, db.sends.length], ['EXECUTION_INTERRUPTED', 'failed', 0]);
});

test('a live lease is not a candidate and is left alone', async () => {
  const db = createJobDatabase({ jobId: JOB });
  const token = db.claimNow();
  db.clock.now += 19 * MIN;
  const { summary } = await sweep(db);
  assert.equal(summary.candidates, 0);
  assert.equal(db.job().lease_token, token);
});

test('aged queued job is re-sent within the dispatch budget, then ends DISPATCH_LOST', async () => {
  const db = createJobDatabase({ jobId: JOB });
  for (let send = 1; send <= SCAN_JOB_DISPATCH_BUDGET; send++) {
    db.clock.now += 11 * MIN;
    const { summary } = await sweep(db);
    assert.equal(summary.resent, 1, `send ${send}`);
  }
  assert.equal(db.sends.length, SCAN_JOB_DISPATCH_BUDGET);
  db.clock.now += 9 * MIN;
  assert.equal((await sweep(db)).summary.candidates, 0, 'not aged yet');
  db.clock.now += 2 * MIN;
  const last = await sweep(db);
  assert.equal(last.summary.dispatch_lost, 1);
  assert.deepEqual([db.job().job_state, db.job().failure_code, db.target().status], ['failed', 'DISPATCH_LOST', 'failed']);
  assert.ok(escalations(last.log).some((e) => e.dispatch_lost === 1));
});

test('a failed re-send still counts toward the budget and raises the failure signal', async () => {
  const db = createJobDatabase({ jobId: JOB });
  db.queue.failures = 1;
  db.clock.now += 11 * MIN;
  const { summary, log } = await sweep(db);
  assert.deepEqual([summary.send_failed, db.job().dispatch_attempts, db.sends.length], [1, 1, 0]);
  assert.equal(escalations(log).length, 1);
  // A sweeper event names no organization, so an audit row would violate the live
  // exactly-one-organization CHECK; the signal is the log line and the health check.
  assert.equal(auditWrites(db), 0);
});

test('release hold: held Targets are excluded (no recovery, re-send or DISPATCH_LOST)', async () => {
  const db = createJobDatabase({ jobId: JOB });
  db.claimNow(); db.markTrafficNow();
  db.clock.now += 21 * MIN;
  const held = await sweep(db, { SCAN_RELEASE_HOLD: 'true' });
  assert.deepEqual(db.rpcCalls('scan_job_sweep_candidates')[0].body, { p_limit: 25, p_per_org: 3, p_dispatch_age_seconds: 600, p_hold: true, p_hold_exempt: [] });
  assert.equal(held.summary.candidates, 0);
  assert.equal(db.job().job_state, 'running');
  const allowed = await sweep(db, { SCAN_RELEASE_HOLD: 'true', SCAN_RELEASE_QA_TARGETS: db.job().target_id });
  assert.deepEqual(db.rpcCalls('scan_job_sweep_candidates')[1].body.p_hold_exempt, [db.job().target_id]);
  assert.equal(allowed.summary.terminated, 1);
});

test('release hold backstop: a held row returned anyway is still skipped by the Worker', async () => {
  const db = createJobDatabase({ jobId: JOB });
  db.claimNow(); db.markTrafficNow();
  db.clock.now += 21 * MIN;
  db.inject.scan_job_sweep_candidates = ({ body }) => Response.json(db.rpc.scan_job_sweep_candidates({ ...body, p_hold: false }));
  const out = await sweep(db, { SCAN_RELEASE_HOLD: 'true' });
  assert.deepEqual([out.summary.candidates, out.summary.held, db.job().job_state], [1, 1, 'running']);
});

test('held jobs never starve a later exempt job in the same organization (repeated sweeps)', async () => {
  const db = createJobDatabase({});
  const org = crypto.randomUUID();
  const held = [0, 1, 2].map((i) => db.newJob(`40000000-0000-4000-8000-0000000003${i}0`,
    { id: crypto.randomUUID(), organization_id: org, target_id: crypto.randomUUID(), queued_at: db.clock.now - (40 - i) * MIN }));
  const exemptTarget = crypto.randomUUID();
  const exempt = db.newJob('40000000-0000-4000-8000-000000000399', { id: crypto.randomUUID(), organization_id: org, target_id: exemptTarget });
  const env = { SCAN_RELEASE_HOLD: 'true', SCAN_RELEASE_QA_TARGETS: exemptTarget };
  for (let run = 1; run <= 2; run++) {
    db.clock.now += 11 * MIN;
    const { summary } = await sweep(db, env);
    assert.deepEqual([summary.candidates, summary.resent, summary.held], [1, 1, 0], `run ${run}`);
  }
  assert.equal(exempt.dispatch_attempts, 2);
  assert.deepEqual(held.map((j) => j.dispatch_attempts), [0, 0, 0]);
  assert.deepEqual(db.sends, [{ jobId: exempt.report_id }, { jobId: exempt.report_id }]);
});

test('expired lease at the dispatch budget: released but never sent a sixth time; DISPATCH_LOST', async () => {
  const db = createJobDatabase({});
  const id = '40000000-0000-4000-8000-000000000033';
  db.newJob(id, { id: crypto.randomUUID(), dispatch_attempts: SCAN_JOB_DISPATCH_BUDGET, last_dispatched_at: db.clock.now });
  db.claimNow(id);
  db.clock.now += 21 * MIN;
  const { summary, log } = await sweep(db);
  assert.deepEqual([summary.released, summary.resent, summary.dispatch_lost], [1, 0, 1]);
  assert.deepEqual([db.sends.length, db.job(id).dispatch_attempts], [0, SCAN_JOB_DISPATCH_BUDGET]);
  assert.deepEqual([db.job(id).job_state, db.job(id).failure_code, db.target().status], ['failed', 'DISPATCH_LOST', 'failed']);
  assert.ok(escalations(log).some((e) => e.dispatch_lost === 1));
});

test('candidate query failure raises the escalation signal and changes nothing', async () => {
  const db = createJobDatabase({ jobId: JOB });
  db.inject.scan_job_sweep_candidates = () => new Response(null, { status: 503 });
  const out = await sweep(db);
  assert.equal(out.status, 'failed');
  assert.equal(escalations(out.log)[0].reason, 'sweeper_candidates_unavailable');
  assert.equal(auditWrites(db), 0);
});

test('backlog at the per-run cap raises the escalation signal', async () => {
  const db = createJobDatabase({});
  for (let i = 0; i < 30; i++) {
    const id = `40000000-0000-4000-8000-0000000001${String(i).padStart(2, '0')}`;
    db.newJob(id, { id: crypto.randomUUID(), target_id: db.target().id, organization_id: crypto.randomUUID() });
  }
  db.clock.now += 11 * MIN;
  const out = await sweep(db);
  assert.equal(out.summary.candidates, 25);
  assert.equal(escalations(out.log)[0].reason, 'sweeper_backlog');
});

test('per-organization fairness: one organization cannot take the whole run', async () => {
  const db = createJobDatabase({});
  const org = crypto.randomUUID();
  for (let i = 0; i < 10; i++) db.newJob(`40000000-0000-4000-8000-0000000002${String(i).padStart(2, '0')}`, { id: crypto.randomUUID(), organization_id: org });
  db.newJob('40000000-0000-4000-8000-000000000299', { id: crypto.randomUUID(), organization_id: crypto.randomUUID() });
  db.clock.now += 11 * MIN;
  const out = await sweep(db);
  assert.deepEqual([out.summary.candidates, out.summary.resent], [4, 4]);
});

test('unconfigured sweeper escalates and does nothing', async () => {
  const log = quiet();
  const out = await runScanJobSweep({}, { log });
  assert.equal(out.status, 'unconfigured');
  assert.equal(escalations(log)[0].reason, 'sweeper_unconfigured');
});

test('scheduled() runs the sweeper', async () => {
  const db = createJobDatabase({ jobId: JOB });
  db.claimNow(); db.markTrafficNow();
  db.clock.now += 21 * MIN;
  const original = console.log; console.log = () => {};
  try { await withGlobals(db, () => worker.scheduled({ cron: '*/5 * * * *' }, db.env(), { waitUntil() {} })); }
  finally { console.log = original; }
  assert.equal(db.job().failure_code, 'EXECUTION_INTERRUPTED');
});
