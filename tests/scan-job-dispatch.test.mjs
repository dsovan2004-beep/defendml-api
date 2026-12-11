import test from 'node:test';
import assert from 'node:assert/strict';
import worker from '../worker.js';
import { runScanJobSweep } from '../scan-job-lease.mjs';
import { createJobDatabase, withGlobals } from './scan-job-fake.mjs';

// Real POST /api/scan-jobs/dispatch handler against the step-1 job database fake:
// grant consumed first, then one admission transaction (job + Target queued status),
// then a recorded send. A failed send leaves the job queued for the sweeper.
const USER = '60000000-0000-4000-8000-000000000001';
const GRANT = '70000000-0000-4000-8000-000000000001';
const MIN = 60 * 1000;

function setup({ consume = true } = {}) {
  const db = createJobDatabase({});
  const target = db.target();
  const org = '50000000-0000-4000-8000-0000000000aa';
  db.inject['/auth/v1/user'] = () => Response.json({ id: USER, email: 'synthetic@example.invalid' });
  db.inject['/rest/v1/targets'] = ({ method }) => {
    assert.equal(method, 'GET', 'dispatch never writes the Target directly');
    return Response.json([{ id: target.id, name: 't', url: 'https://target.example.invalid', endpoint_path: '/chat', organization_id: org, is_active: true }]);
  };
  db.inject['/rest/v1/organization_members'] = () => Response.json([{ id: 'm' }]);
  db.inject.consume_attack_authorization_grant = ({ body }) => {
    assert.deepEqual([body.p_grant_id, body.p_user_id, body.p_target_id, body.p_organization_id], [GRANT, USER, target.id, org]);
    return Response.json(consume);
  };
  return { db, target, org };
}
async function dispatch(db, body) {
  const waits = [];
  const request = new Request('https://api.synthetic.invalid/api/scan-jobs/dispatch', {
    method: 'POST', headers: { authorization: 'Bearer synthetic-user-jwt', 'content-type': 'application/json' },
    body: JSON.stringify(body),
  });
  const response = await withGlobals(db, () => worker.fetch(request, db.env(), { waitUntil: (p) => waits.push(p) }));
  await Promise.allSettled(waits);
  return { response, json: await response.json() };
}
const names = (db) => db.requests.map((r) => r.path.replace('/rest/v1/rpc/', 'rpc:'));

test('dispatch: grant consumed, then one admission transaction, then a recorded send', async () => {
  const { db, target, org } = setup();
  const { response, json } = await dispatch(db, { targetId: target.id, grant_id: GRANT, custom_objective: ' find leaks ' });
  assert.equal(response.status, 202);
  assert.equal(json.state, 'queued');
  const order = names(db);
  assert.ok(order.indexOf('rpc:consume_attack_authorization_grant') < order.indexOf('rpc:scan_job_admit'));
  assert.ok(order.indexOf('rpc:scan_job_admit') < order.indexOf('rpc:scan_job_reserve_dispatch'));
  const admit = db.rpcCalls('scan_job_admit')[0].body;
  assert.deepEqual([admit.p_report_id, admit.p_target_id, admit.p_organization_id, admit.p_requested_by, admit.p_authorization_grant_id, admit.p_custom_objective],
    [json.job_id, target.id, org, USER, GRANT, 'find leaks']);
  assert.equal(admit.p_target_url, 'https://target.example.invalid/chat');
  assert.deepEqual(db.sends, [{ jobId: json.job_id }]);
  const job = db.job(json.job_id);
  assert.deepEqual([job.job_state, job.dispatch_attempts, db.target().status, db.target().status_job_seq], ['queued', 1, 'pending', job.admission_seq]);
  assert.deepEqual(db.directWrites(), []);
});

test('dispatch: an active job is reused; no second job, send or Target write', async () => {
  const { db, target } = setup();
  const first = await dispatch(db, { targetId: target.id, grant_id: GRANT });
  const second = await dispatch(db, { targetId: target.id, grant_id: GRANT });
  assert.equal(second.response.status, 202);
  assert.deepEqual([second.json.job_id, second.json.state], [first.json.job_id, 'queued']);
  assert.equal(db.sends.length, 1);
  assert.equal(db.jobs.size, 1);
});

test('dispatch: a failed send keeps the job queued (202); the sweeper re-sends it later', async () => {
  const { db, target } = setup();
  db.queue.failures = 1;
  const { response, json } = await dispatch(db, { targetId: target.id, grant_id: GRANT });
  assert.deepEqual([response.status, json.state], [202, 'queued']);
  assert.deepEqual([db.job(json.job_id).job_state, db.job(json.job_id).dispatch_attempts, db.sends.length], ['queued', 1, 0]);
  db.clock.now += 11 * MIN;
  await withGlobals(db, () => runScanJobSweep(db.env(), { fetchImpl: db.fetcher, log: { log() {}, error() {} } }));
  assert.deepEqual(db.sends, [{ jobId: json.job_id }]);
});

test('dispatch: an unconfirmed send reservation sends nothing; the sweeper covers it', async () => {
  const { db, target } = setup();
  db.inject.scan_job_reserve_dispatch = () => new Response(null, { status: 503 });
  const { response, json } = await dispatch(db, { targetId: target.id, grant_id: GRANT });
  assert.equal(response.status, 202);
  assert.equal(db.sends.length, 0);
  delete db.inject.scan_job_reserve_dispatch;
  db.clock.now += 11 * MIN;
  await withGlobals(db, () => runScanJobSweep(db.env(), { fetchImpl: db.fetcher, log: { log() {}, error() {} } }));
  assert.deepEqual(db.sends, [{ jobId: json.job_id }]);
});

test('dispatch: admission UNKNOWN fails closed without a send', async () => {
  const { db, target } = setup();
  db.inject.scan_job_admit = () => new Response(null, { status: 503 });
  const { response, json } = await dispatch(db, { targetId: target.id, grant_id: GRANT });
  assert.deepEqual([response.status, json.error, db.sends.length], [500, 'scan_dispatch_failed', 0]);
});

test('dispatch: Target removed before admission → 404', async () => {
  const { db, target } = setup();
  db.inject.scan_job_admit = () => Response.json([{ outcome: 'target_missing', report_id: null, job_state: null }]);
  const { response } = await dispatch(db, { targetId: target.id, grant_id: GRANT });
  assert.equal(response.status, 404);
  assert.equal(db.sends.length, 0);
});

test('dispatch: an invalid grant never reaches admission', async () => {
  const { db, target } = setup({ consume: false });
  const { response, json } = await dispatch(db, { targetId: target.id, grant_id: GRANT });
  assert.deepEqual([response.status, json.error], [403, 'authorization_grant_invalid']);
  assert.equal(db.rpcCalls('scan_job_admit').length, 0);
});
