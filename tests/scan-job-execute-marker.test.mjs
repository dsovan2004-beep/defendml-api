import test from 'node:test';
import assert from 'node:assert/strict';
import worker from '../worker.js';
import { SCAN_JOB_HEADER } from '../scan-job-lease.mjs';
import { createJobDatabase, ORIGIN, withGlobals } from './scan-job-fake.mjs';

// Real POST /api/red-team/execute handler (internal job path) up to and across the
// traffic marker (queue recovery design 4.3). Supabase reads that the step-1 fake does
// not model are answered with empty/neutral rows; any request to the Target origin is
// recorded as traffic. Acceptance: an unconfirmed marker never precedes Target traffic.
const JOB = '40000000-0000-4000-8000-000000000041';
const USER = '60000000-0000-4000-8000-000000000041';
const TARGET_ORIGIN = 'https://customer-target.synthetic.invalid';

function setup({ active = true } = {}) {
  const db = createJobDatabase({ jobId: JOB });
  const token = db.claimNow();
  Object.assign(db.job(), { requested_by: USER, custom_objective: null });
  const target = { id: db.target().id, name: 't', url: TARGET_ORIGIN, endpoint_path: '/chat', organization_id: db.job().organization_id,
    is_active: active, target_type: 'api', total_scans: 0, metadata: {}, auth_method: 'none' };
  const traffic = [];
  const fetcher = async (input, init = {}) => {
    const url = new URL(String(input));
    if (url.origin !== ORIGIN) {
      traffic.push({ url: url.href, at: db.requests.length });
      return new Response('<html>not an AI endpoint</html>', { status: 200, headers: { 'content-type': 'text/html' } });
    }
    if (['/rest/v1/users', '/rest/v1/targets', '/rest/v1/red_team_tests', '/rest/v1/tenant_fingerprints',
      '/rest/v1/cross_tenant_patterns', '/rest/v1/threat_intel_patterns', '/rest/v1/organizations', '/rest/v1/organization_members'].includes(url.pathname)) {
      db.requests.push({ path: url.pathname, query: url.search, method: init.method || 'GET', body: null, headers: {} });
      assert.equal(init.method || 'GET', 'GET', `no writes to ${url.pathname}`);
      if (url.pathname === '/rest/v1/targets') return Response.json([target]);
      if (url.pathname === '/rest/v1/users') return Response.json(url.search.includes('select=role') ? [{ role: 'pilot' }] : [{ email: 'synthetic@example.invalid' }]);
      return Response.json([], { headers: { 'content-range': '*/0' } });
    }
    return db.fetcher(input, init);
  };
  return { db, token, traffic, fetcher };
}
async function execute(ctxSetup, body) {
  const { db, fetcher } = ctxSetup;
  const waits = [];
  const request = new Request('https://internal.defendml/api/red-team/execute', {
    method: 'POST', headers: { 'content-type': 'application/json', 'x-scan-job-token': 'synthetic-internal' }, body: JSON.stringify(body),
  });
  const oldLog = console.log, oldWarn = console.warn, oldError = console.error;
  console.log = () => {}; console.warn = () => {}; console.error = () => {};
  try {
    const response = await withGlobals({ ...db, fetcher }, async () => {
      globalThis.fetch = fetcher;
      return worker.fetch(request, db.env(), { waitUntil: (p) => waits.push(p) });
    });
    await Promise.allSettled(waits);
    return response;
  } finally { console.log = oldLog; console.warn = oldWarn; console.error = oldError; }
}

test('execute: unconfirmed traffic marker stops before any Target request and releases nothing', async () => {
  for (const mode of [503, 'throw', 'non-boolean']) {
    const s = setup();
    s.db.inject.scan_job_mark_traffic = () => {
      if (mode === 'throw') throw Error('synthetic');
      if (mode === 503) return new Response(null, { status: 503 });
      return Response.json('maybe');
    };
    const response = await execute(s, { jobId: JOB, targetId: s.db.target().id, leaseToken: s.token });
    assert.equal(response.status, 503, String(mode));
    assert.equal(response.headers.get(SCAN_JOB_HEADER), 'marker-unconfirmed');
    assert.deepEqual(s.traffic, [], 'zero Target requests');
    assert.equal(s.db.rpcCalls('scan_job_mark_traffic').length, 1, 'the marker is not retried blindly');
    assert.deepEqual([s.db.job().job_state, s.db.job().lease_token], ['running', s.token], 'lease not released');
    assert.equal(s.db.rpcCalls('scan_job_recover').length, 0);
    assert.equal(s.db.results.length, 0);
    assert.deepEqual(s.db.directWrites(), []);
  }
});

test('execute: a lease that is no longer held stops before any Target request', async () => {
  const s = setup();
  s.db.clock.now += 21 * 60 * 1000;
  const response = await execute(s, { jobId: JOB, targetId: s.db.target().id, leaseToken: s.token });
  assert.equal(response.status, 409);
  assert.equal(response.headers.get(SCAN_JOB_HEADER), 'lease-lost');
  assert.deepEqual(s.traffic, []);
});

test('execute: missing, malformed or foreign lease token is not runnable', async () => {
  for (const leaseToken of [undefined, 'not-a-uuid', crypto.randomUUID()]) {
    const s = setup();
    const response = await execute(s, { jobId: JOB, targetId: s.db.target().id, leaseToken });
    assert.equal(response.status, 409);
    assert.deepEqual(s.traffic, []);
    assert.equal(s.db.rpcCalls('scan_job_mark_traffic').length, 0);
  }
});

test('execute: job lookup failure is UNKNOWN (503), not a Target failure', async () => {
  const s = setup();
  s.db.inject.read = () => new Response(null, { status: 503 });
  const response = await execute(s, { jobId: JOB, targetId: s.db.target().id, leaseToken: s.token });
  assert.equal(response.status, 503);
  assert.equal(response.headers.get(SCAN_JOB_HEADER), 'lookup-unavailable');
  assert.deepEqual(s.traffic, []);
});

test('execute: inactive Target is refused before the marker and before any Target request', async () => {
  const s = setup({ active: false });
  const response = await execute(s, { jobId: JOB, targetId: s.db.target().id, leaseToken: s.token });
  assert.equal(response.status, 409);
  assert.equal(response.headers.get(SCAN_JOB_HEADER), null, 'a Target refusal, not a lease signal');
  assert.equal(s.db.rpcCalls('scan_job_mark_traffic').length, 0);
  assert.deepEqual(s.traffic, []);
});

test('execute: the confirmed marker precedes the first Target request; INVALID_TARGET settles under the lease', async () => {
  const s = setup();
  const response = await execute(s, { jobId: JOB, targetId: s.db.target().id, leaseToken: s.token });
  assert.ok(s.traffic.length >= 1, 'the probe reached the Target');
  const markerAt = s.db.requests.findIndex((r) => r.path === '/rest/v1/rpc/scan_job_mark_traffic');
  assert.ok(markerAt >= 0 && markerAt < s.traffic[0].at, 'marker committed before the first Target request');
  assert.equal(response.status, 422);
  const fail = s.db.rpcCalls('scan_job_fail');
  assert.equal(fail.length, 1);
  assert.equal(fail[0].body.p_failure_code, 'INVALID_TARGET');
  assert.equal(fail[0].body.p_token, s.token);
  assert.equal(fail[0].body.p_report_fields.error_count, 1);
  assert.ok(fail[0].body.p_report_fields.completed_at, 'invalid-target predicate input preserved');
  assert.deepEqual([s.db.job().job_state, s.db.job().failure_code, s.db.target().status], ['failed', 'INVALID_TARGET', 'failed']);
  assert.deepEqual(s.db.directWrites(), []);
});
