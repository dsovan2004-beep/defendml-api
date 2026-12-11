import test from 'node:test';
import assert from 'node:assert/strict';
import worker from '../worker.js';
import { SCAN_JOB_HEADER } from '../scan-job-lease.mjs';
import { createJobDatabase, message, withGlobals } from './scan-job-fake.mjs';

// Queue consumer contract, queue recovery step 1 (design 2026-12-10, items 4.4–4.6).
// Real queue method; the execute handler is replaced by a counted stub. Every fetch is
// served by the in-memory job database (tests/scan-job-fake.mjs), which mirrors the
// SQL contract proven against real PostgreSQL in the app repository.
//
// Replaced cases: the November characterization (recent-running ACK, stale reset to
// queued, attempt-3 WORKER_RETRY_EXHAUSTED, direct terminal PATCH + read-back) described
// behaviors step 1 removes on purpose: deliveries never ACK a non-terminal job, never
// write job or Target rows directly, and never re-run a job after traffic.
const JOB = '40000000-0000-4000-8000-000000000024';
const MIN = 60 * 1000;

async function deliver(db, { attempts = 1, handler, env = {} } = {}) {
  let executions = 0; const bodies = [];
  const original = worker.fetch;
  worker.fetch = async (request) => {
    executions++;
    assert.equal(new URL(request.url).origin, 'https://internal.defendml');
    assert.equal(request.headers.get('x-scan-job-token'), 'synthetic-internal');
    const body = await request.json(); bodies.push(body);
    return handler ? handler(body) : Response.json({ success: true });
  };
  const m = message(JOB, attempts);
  try { await withGlobals(db, () => worker.queue({ messages: [m] }, db.env(env), {})); } finally { worker.fetch = original; }
  return { ...m.receipt, executions, bodies };
}
// Stub handlers that act like the real execute handler under the lease.
const finalizeOk = (db) => (body) => {
  db.markTrafficNow(JOB, body.leaseToken);
  assert.equal(db.rpc.scan_job_finalize({ p_report_id: JOB, p_token: body.leaseToken, p_report_fields: { total_tests: 1 }, p_memory_rows: null }), true);
  return Response.json({ success: true });
};
const afterTraffic = (db, status, headers = {}) => (body) => {
  db.markTrafficNow(JOB, body.leaseToken);
  return Response.json({ success: false, error: 'synthetic' }, { status, headers });
};
const beforeTraffic = (status, headers = {}) => () => Response.json({ success: false, error: 'synthetic' }, { status, headers });
const onlyReadsAndRpcs = (db) => assert.deepEqual(db.directWrites(), [], 'no direct table writes from the consumer');

test('invalid job ID is acknowledged without any database call', async () => {
  const db = createJobDatabase({ jobId: JOB });
  const m = message('not-a-job-id');
  await withGlobals(db, () => worker.queue({ messages: [m] }, db.env(), {}));
  assert.deepEqual([m.receipt.ack, m.receipt.retry, db.requests.length], [1, 0, 0]);
});

test('missing configuration retries without touching the job', async () => {
  const db = createJobDatabase({ jobId: JOB });
  const r = await deliver(db, { env: { SCAN_JOB_INTERNAL_TOKEN: '' } });
  assert.deepEqual([r.ack, r.retry, r.delays, r.executions, db.requests.length], [0, 1, [60], 0, 0]);
});

for (const mode of [503, 'throw', 'invalid-json', 'non-array', 'multiple', 'null-row', 'array-row', 'wrong-id']) {
  test(`lookup UNKNOWN (${mode}) retries; never acknowledges, claims or executes`, async () => {
    const db = createJobDatabase({ jobId: JOB });
    db.inject.read = () => {
      if (mode === 'throw') throw Error('synthetic lookup failure');
      if (mode === 503) return Response.json([], { status: 503 });
      if (mode === 'invalid-json') return new Response('{');
      if (mode === 'non-array') return Response.json({ error: 'synthetic' });
      if (mode === 'multiple') return Response.json([{ report_id: JOB }, { report_id: JOB }]);
      if (mode === 'null-row') return Response.json([null]);
      if (mode === 'array-row') return Response.json([[]]);
      return Response.json([{ report_id: 'wrong-job', job_state: 'queued' }]);
    };
    for (const attempts of [1, 3]) {
      const r = await deliver(db, { attempts });
      assert.deepEqual([r.ack, r.retry, r.delays, r.executions], [0, 1, [60], 0]);
    }
    assert.equal(db.rpcCalls('scan_job_claim').length, 0);
    assert.equal(db.job().job_state, 'queued');
  });
}

test('confirmed-missing and terminal jobs are acknowledged without a claim', async () => {
  for (const state of ['completed', 'failed']) {
    const db = createJobDatabase({ jobId: JOB, state });
    const r = await deliver(db);
    assert.deepEqual([r.ack, r.retry, r.executions], [1, 0, 0]);
    assert.equal(db.rpcCalls('scan_job_claim').length, 0);
  }
  const db = createJobDatabase({ jobId: '40000000-0000-4000-8000-000000000999' });
  const r = await deliver(db);
  assert.deepEqual([r.ack, r.executions], [1, 0]);
});

test('release hold: no claim or execution for held Targets; validation Targets proceed', async () => {
  const db = createJobDatabase({ jobId: JOB });
  let r = await deliver(db, { env: { SCAN_RELEASE_HOLD: 'true' } });
  assert.deepEqual([r.retry, r.delays, r.executions, db.requests.length], [1, [60], 0, 0], 'no validation Targets: whole batch held');
  r = await deliver(db, { env: { SCAN_RELEASE_HOLD: 'true', SCAN_RELEASE_QA_TARGETS: '30000000-0000-4000-8000-0000000000bb' } });
  assert.deepEqual([r.retry, r.executions], [1, 0]);
  assert.equal(db.rpcCalls('scan_job_claim').length, 0);
  r = await deliver(db, { env: { SCAN_RELEASE_HOLD: 'true', SCAN_RELEASE_QA_TARGETS: db.job().target_id }, handler: finalizeOk(db) });
  assert.deepEqual([r.ack, r.executions, db.job().job_state], [1, 1, 'completed']);
});

test('claim UNKNOWN retries without executing', async () => {
  for (const mode of [503, 'throw', 'zero-rows', 'bad-outcome', 'claimed-without-token']) {
    const db = createJobDatabase({ jobId: JOB });
    db.inject.scan_job_claim = () => {
      if (mode === 'throw') throw Error('synthetic');
      if (mode === 503) return new Response(null, { status: 503 });
      if (mode === 'zero-rows') return Response.json([]);
      if (mode === 'bad-outcome') return Response.json([{ outcome: 'surprise' }]);
      return Response.json([{ outcome: 'claimed', lease_token: null }]);
    };
    const r = await deliver(db);
    assert.deepEqual([r.ack, r.retry, r.delays, r.executions], [0, 1, [60], 0], String(mode));
  }
});

test('claimed job runs once with its lease token and is acknowledged only after completion', async () => {
  const db = createJobDatabase({ jobId: JOB });
  const r = await deliver(db, { handler: finalizeOk(db) });
  assert.equal(r.executions, 1);
  assert.equal(r.bodies[0].jobId, JOB);
  assert.equal(r.bodies[0].targetId, db.job().target_id);
  assert.match(r.bodies[0].leaseToken, /^[0-9a-f-]{36}$/);
  assert.deepEqual([r.ack, r.retry], [1, 0]);
  assert.deepEqual([db.job().job_state, db.target().status, db.target().total_scans], ['completed', 'completed', 1]);
  assert.equal(db.rpcCalls('scan_job_claim')[0].body.p_lease_seconds, 1200);
  assert.equal(db.rpcCalls('scan_job_claim')[0].body.p_attempt_budget, 2);
  const again = await deliver(db, { attempts: 2, handler: () => { throw Error('must not run'); } });
  assert.deepEqual([again.ack, again.executions], [1, 0], 'completed redelivery never executes');
  onlyReadsAndRpcs(db);
});

test('a live lease is never acknowledged or modified: retry after remaining lease + 60 s', async () => {
  const db = createJobDatabase({ jobId: JOB });
  const token = db.claimNow();
  db.clock.now += 5 * MIN;
  for (const attempts of [1, 3, 7]) {
    const r = await deliver(db, { attempts });
    assert.deepEqual([r.ack, r.retry, r.delays, r.executions], [0, 1, [15 * 60 + 60], 0]);
  }
  assert.deepEqual([db.job().job_state, db.job().lease_token, db.job().execution_attempts], ['running', token, 1]);
  onlyReadsAndRpcs(db);
});

test('expired lease before traffic: released and re-claimed through the normal claim', async () => {
  const db = createJobDatabase({ jobId: JOB, grantExpiresAt: Date.parse('2026-12-10T23:00:00Z') });
  db.claimNow();
  db.clock.now += 21 * MIN;
  const r = await deliver(db);
  assert.deepEqual([r.ack, r.retry, r.delays, r.executions], [0, 1, [5], 0], 'recovery never executes');
  assert.deepEqual([db.job().job_state, db.job().lease_token, db.target().status], ['queued', null, 'pending']);
  const next = await deliver(db, { attempts: 2, handler: finalizeOk(db) });
  assert.deepEqual([next.ack, next.executions, db.job().execution_attempts, db.job().job_state], [1, 1, 2, 'completed']);
});

test('expired lease after traffic: EXECUTION_INTERRUPTED, no re-run (owner P1)', async () => {
  const db = createJobDatabase({ jobId: JOB });
  db.claimNow(); db.markTrafficNow();
  db.clock.now += 21 * MIN;
  const r = await deliver(db, { handler: () => { throw Error('must not run'); } });
  assert.deepEqual([r.ack, r.retry, r.executions], [1, 0, 0]);
  assert.deepEqual([db.job().job_state, db.job().failure_code, db.target().status], ['failed', 'EXECUTION_INTERRUPTED', 'failed']);
  assert.equal(db.target().total_scans, 0, 'an interrupted job never counts as a completed scan');
});

test('P5: a re-claim after the authorization grant expired ends AUTHORIZATION_EXPIRED', async () => {
  const db = createJobDatabase({ jobId: JOB, grantExpiresAt: Date.parse('2026-12-10T22:10:00Z') });
  const r1 = await deliver(db, { handler: beforeTraffic(503, { [SCAN_JOB_HEADER]: 'lookup-unavailable' }) });
  assert.deepEqual([r1.retry, r1.delays, db.job().job_state], [1, [5], 'queued']);
  db.clock.now += 11 * MIN;
  const r2 = await deliver(db, { attempts: 2, handler: () => { throw Error('must not run'); } });
  assert.deepEqual([r2.ack, r2.executions], [1, 0]);
  assert.deepEqual([db.job().job_state, db.job().failure_code], ['failed', 'AUTHORIZATION_EXPIRED']);
});

test('P6: the attempt budget ends a job that keeps failing before traffic', async () => {
  const db = createJobDatabase({ jobId: JOB, grantExpiresAt: Date.parse('2026-12-11T22:00:00Z') });
  const handler = beforeTraffic(503, { [SCAN_JOB_HEADER]: 'lookup-unavailable' });
  const r1 = await deliver(db, { handler });
  assert.deepEqual([r1.retry, db.job().job_state, db.job().execution_attempts], [1, 'queued', 1]);
  const r2 = await deliver(db, { attempts: 2, handler });
  assert.deepEqual([r2.ack, r2.executions, db.job().job_state, db.job().failure_code], [1, 1, 'failed', 'EXECUTION_ATTEMPTS_EXHAUSTED']);
  const r3 = await deliver(db, { attempts: 3, handler });
  assert.deepEqual([r3.ack, r3.executions], [1, 0]);
});

const FAILURE_CASES = [
  ['422 INVALID_TARGET (already settled by the handler)', 422, {}, 'INVALID_TARGET', true],
  ['409 inactive Target', 409, {}, 'TARGET_INACTIVE', false],
  ['404 Target not found', 404, {}, 'WORKER_REJECTED', false],
  ['402 free-tier cap', 402, {}, 'WORKER_REJECTED', false],
  ['400 bad request', 400, {}, 'WORKER_REJECTED', false],
  ['500 storage rejected-no-retry', 500, { 'x-defendml-result-storage': 'rejected-no-retry' }, 'RESULT_STORAGE_REJECTED', true],
];
for (const [label, status, headers, code, traffic] of FAILURE_CASES) {
  test(`handler ${label} ends the job ${code} with Target status in one fenced call`, async () => {
    const db = createJobDatabase({ jobId: JOB });
    const handler = (body) => {
      if (traffic) db.markTrafficNow(JOB, body.leaseToken);
      if (code === 'INVALID_TARGET') {
        assert.equal(db.rpc.scan_job_fail({ p_report_id: JOB, p_token: body.leaseToken, p_failure_code: 'INVALID_TARGET', p_report_fields: { error_count: 1 } }), true);
      }
      return Response.json({ success: false, error: 'synthetic' }, { status, headers });
    };
    for (const attempts of [1, 3]) {
      if (attempts === 3) Object.assign(db.job(), { job_state: 'queued', failure_code: null, execution_attempts: 0, traffic_started_at: null });
      const r = await deliver(db, { attempts, handler });
      assert.deepEqual([r.ack, r.retry, r.executions], [1, 0, 1]);
      assert.deepEqual([db.job().job_state, db.job().failure_code, db.target().status], ['failed', code, 'failed']);
    }
    onlyReadsAndRpcs(db);
  });
}

test('generic failure after traffic: EXECUTION_INTERRUPTED, acknowledged, never re-run, independent of attempts', async () => {
  for (const attempts of [1, 2, 3]) {
    const db = createJobDatabase({ jobId: JOB });
    const r = await deliver(db, { attempts, handler: afterTraffic(db, 500) });
    assert.deepEqual([r.ack, r.retry, r.executions], [1, 0, 1]);
    assert.deepEqual([db.job().job_state, db.job().failure_code], ['failed', 'EXECUTION_INTERRUPTED']);
    const again = await deliver(db, { attempts: attempts + 1, handler: () => { throw Error('must not run'); } });
    assert.deepEqual([again.ack, again.executions], [1, 0]);
  }
});

test('handler throw is settled from the durable row like any other failure', async () => {
  const db = createJobDatabase({ jobId: JOB });
  const r = await deliver(db, { handler: (body) => { db.markTrafficNow(JOB, body.leaseToken); throw Error('synthetic'); } });
  assert.deepEqual([r.ack, db.job().failure_code], [1, 'EXECUTION_INTERRUPTED']);
  const pre = createJobDatabase({ jobId: JOB, grantExpiresAt: Date.parse('2026-12-11T22:00:00Z') });
  const r2 = await deliver(pre, { handler: () => { throw Error('synthetic'); } });
  assert.deepEqual([r2.ack, r2.retry, r2.delays, pre.job().job_state], [0, 1, [5], 'queued']);
});

test('ambiguous traffic marker: no release by the holder; recovery decides after expiry', async () => {
  for (const committed of [true, false]) {
    const db = createJobDatabase({ jobId: JOB, grantExpiresAt: Date.parse('2026-12-11T22:00:00Z') });
    const r = await deliver(db, { handler: (body) => {
      if (committed) db.markTrafficNow(JOB, body.leaseToken);
      return Response.json({ success: false }, { status: 503, headers: { [SCAN_JOB_HEADER]: 'marker-unconfirmed' } });
    } });
    assert.deepEqual([r.ack, r.retry, r.delays], [0, 1, [20 * 60 + 60]]);
    assert.equal(db.job().job_state, 'running', 'lease not released');
    assert.equal(db.rpcCalls('scan_job_recover').length, 0);
    db.clock.now += 21 * MIN;
    const next = await deliver(db, { attempts: 2, handler: () => { throw Error('must not run'); } });
    assert.equal(next.executions, 0);
    if (committed) assert.deepEqual([next.ack, db.job().failure_code], [1, 'EXECUTION_INTERRUPTED']);
    else assert.deepEqual([next.retry, next.delays, db.job().job_state], [1, [5], 'queued']);
  }
});

test('lease lost during execution: the handler reports it; the consumer acknowledges the terminal row', async () => {
  const db = createJobDatabase({ jobId: JOB });
  const r = await deliver(db, { handler: (body) => {
    db.markTrafficNow(JOB, body.leaseToken);
    db.clock.now += 21 * MIN;
    db.rpc.scan_job_recover({ p_report_id: JOB, p_observed_token: body.leaseToken, p_voluntary: false, p_attempt_budget: 2 });
    return Response.json({ success: false, error: 'scan_job_lease_lost' }, { status: 409, headers: { [SCAN_JOB_HEADER]: 'lease-lost' } });
  } });
  assert.deepEqual([r.ack, r.retry], [1, 0]);
  assert.equal(db.rpcCalls('scan_job_fail').length, 0, 'a lease signal is not a Target failure code');
  assert.equal(db.job().failure_code, 'EXECUTION_INTERRUPTED');
});

test('settlement read UNKNOWN: no acknowledgement; retry after the lease', async () => {
  const db = createJobDatabase({ jobId: JOB });
  let reads = 0;
  db.inject.read = () => { reads += 1; return reads === 1 ? undefined : new Response(null, { status: 503 }); };
  const r = await deliver(db, { handler: afterTraffic(db, 500) });
  assert.deepEqual([r.ack, r.retry, r.delays], [0, 1, [20 * 60 + 60]]);
  assert.equal(db.job().job_state, 'running');
});

test('settlement: another holder or a released job is never acknowledged', async () => {
  const db = createJobDatabase({ jobId: JOB, grantExpiresAt: Date.parse('2026-12-11T22:00:00Z') });
  const r = await deliver(db, { handler: (body) => {
    db.rpc.scan_job_recover({ p_report_id: JOB, p_observed_token: body.leaseToken, p_voluntary: true, p_attempt_budget: 2 });
    return Response.json({ success: false }, { status: 503 });
  } });
  assert.deepEqual([r.ack, r.retry, r.delays, db.job().job_state], [0, 1, [5], 'queued']);
  const db2 = createJobDatabase({ jobId: JOB, grantExpiresAt: Date.parse('2026-12-11T22:00:00Z') });
  const r2 = await deliver(db2, { handler: (body) => {
    db2.rpc.scan_job_recover({ p_report_id: JOB, p_observed_token: body.leaseToken, p_voluntary: true, p_attempt_budget: 2 });
    db2.claimNow();
    return Response.json({ success: false }, { status: 503 });
  } });
  assert.deepEqual([r2.ack, r2.retry, r2.delays], [0, 1, [20 * 60 + 60]]);
  assert.equal(db2.job().job_state, 'running');
});

test('the consumer has no attempt-count exhaustion path and no direct writes', async () => {
  const fs = await import('node:fs');
  const source = fs.readFileSync(new URL('../worker.js', import.meta.url), 'utf8');
  const consumer = source.slice(source.indexOf('  async queue(batch, env, ctx) {'), source.indexOf('  async scheduled('));
  assert.ok(consumer.length > 1000);
  assert.doesNotMatch(consumer, /message\.attempts/);
  assert.doesNotMatch(consumer, /WORKER_RETRY_EXHAUSTED/);
  assert.doesNotMatch(consumer, /method: "PATCH"|method: "DELETE"|rest\/v1\/targets/);
});
