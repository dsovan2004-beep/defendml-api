import test from 'node:test';
import assert from 'node:assert/strict';
import worker from '../worker.js';
import { assessScanJobHealth, checkScanJobHealth, resetScanJobHealthMemo, runScanJobSweep,
  SCAN_JOB_HEALTH_ROW_LIMIT } from '../scan-job-lease.mjs';
import { createJobDatabase, ORIGIN, SERVICE_KEY, withGlobals } from './scan-job-fake.mjs';

// Health check (queue recovery P7): state-based, counts only, any non-200 alerts the owner.
const MIN = 60 * 1000;
const NOW = Date.parse('2026-12-11T12:00:00Z');
const at = (minutesAgo) => new Date(NOW - minutesAgo * MIN).toISOString();
const ENV = { SUPABASE_URL: ORIGIN, SUPABASE_SERVICE_ROLE_KEY: SERVICE_KEY };
const ZERO = { expired_lease: 0, unleased_running: 0, aged_queued: 0, over_age: 0, unreadable: 0 };

function stub(rows, { status = 200, throws = false } = {}) {
  const calls = [];
  const fetchImpl = async (url, init) => {
    calls.push({ url: String(url), init });
    if (throws) throw Error('synthetic network failure');
    return status === 200 ? Response.json(rows) : new Response('{}', { status });
  };
  return { calls, fetchImpl };
}
async function check(rows, opts = {}, env = ENV) {
  resetScanJobHealthMemo();
  const s = stub(rows, opts);
  return { ...(await checkScanJobHealth(env, { fetchImpl: s.fetchImpl, now: opts.now ?? NOW })), calls: s.calls };
}

test('no active jobs: 200 ok; one narrow service-role read of active jobs', async () => {
  const out = await check([]);
  assert.equal(out.status, 200);
  assert.deepEqual(out.body, { status: 'ok', checked_at: new Date(NOW).toISOString(), active: 0, ...ZERO });
  assert.equal(out.calls.length, 1);
  const url = new URL(out.calls[0].url);
  assert.equal(url.pathname, '/rest/v1/red_team_reports');
  assert.equal(url.searchParams.get('select'), 'job_state,queued_at,last_dispatched_at,lease_expires_at');
  assert.equal(url.searchParams.get('job_state'), 'in.(queued,running)');
  assert.equal(url.searchParams.get('limit'), String(SCAN_JOB_HEALTH_ROW_LIMIT + 1));
  assert.equal(out.calls[0].init.method, undefined, 'GET only');
  assert.equal(new Headers(out.calls[0].init.headers).get('apikey'), SERVICE_KEY);
});

test('jobs inside every designed deadline are healthy', async () => {
  const out = await check([
    { job_state: 'queued', queued_at: at(2), last_dispatched_at: null, lease_expires_at: null },
    { job_state: 'queued', queued_at: at(60), last_dispatched_at: at(24.9), lease_expires_at: null },
    { job_state: 'running', queued_at: at(30), last_dispatched_at: at(30), lease_expires_at: at(-5) },
    { job_state: 'running', queued_at: at(40), last_dispatched_at: at(40), lease_expires_at: at(14.9) },
  ]);
  assert.equal(out.status, 200);
  assert.deepEqual(out.body, { status: 'ok', checked_at: new Date(NOW).toISOString(), active: 4, ...ZERO });
});

test('boundaries: lease expired 15 min, queued 25 min since send, active 3 h', () => {
  const c = (row) => assessScanJobHealth([row], NOW);
  assert.equal(c({ job_state: 'running', queued_at: at(30), lease_expires_at: at(15) }).expired_lease, 1);
  assert.equal(c({ job_state: 'running', queued_at: at(30), lease_expires_at: at(14.99) }).expired_lease, 0);
  assert.equal(c({ job_state: 'queued', queued_at: at(25), last_dispatched_at: null }).aged_queued, 1);
  assert.equal(c({ job_state: 'queued', queued_at: at(24.99), last_dispatched_at: null }).aged_queued, 0);
  assert.equal(c({ job_state: 'queued', queued_at: at(90), last_dispatched_at: at(25) }).aged_queued, 1);
  assert.equal(c({ job_state: 'queued', queued_at: at(90), last_dispatched_at: at(24.99) }).aged_queued, 0);
  assert.equal(c({ job_state: 'running', queued_at: at(180), lease_expires_at: at(-10) }).over_age, 1);
  assert.equal(c({ job_state: 'queued', queued_at: at(179.99), last_dispatched_at: at(1) }).over_age, 0);
  assert.equal(c({ job_state: 'running', queued_at: at(1), lease_expires_at: null }).unleased_running, 1);
});

test('unreadable rows count as overdue, never as healthy', async () => {
  const out = await check([{ job_state: 'queued', queued_at: null, last_dispatched_at: null }]);
  assert.deepEqual([out.status, out.body.status, out.body.unreadable], [503, 'overdue', 1]);
  const c = (row) => assessScanJobHealth([row], NOW).unreadable;
  assert.equal(c({ job_state: 'queued', queued_at: null }), 1);
  assert.equal(c({ job_state: 'queued', queued_at: 'not a time' }), 1);
  assert.equal(c({ job_state: 'running', queued_at: at(1), lease_expires_at: 12345 }), 1);
  assert.equal(c({ job_state: 'completed', queued_at: at(1) }), 1);
  assert.equal(c(null), 1);
});

test('overdue: 503 with counts only, no identifiers', async () => {
  const ids = ['40000000-0000-4000-8000-000000000901', '50000000-0000-4000-8000-000000000902'];
  const out = await check([
    { job_state: 'running', queued_at: at(50), last_dispatched_at: at(50), lease_expires_at: at(20), report_id: ids[0], organization_id: ids[1] },
    { job_state: 'queued', queued_at: at(30), last_dispatched_at: null, lease_expires_at: null },
  ]);
  assert.equal(out.status, 503);
  assert.deepEqual(out.body, { status: 'overdue', checked_at: new Date(NOW).toISOString(), active: 2, ...ZERO, expired_lease: 1, aged_queued: 1 });
  for (const id of ids) assert.ok(!JSON.stringify(out.body).includes(id));
});

test('database or configuration failure: 503 unavailable, never ok', async () => {
  for (const [rows, opts, env] of [[[], {}, {}], [[], { status: 500 }, ENV], [[], { throws: true }, ENV], [{ rows: [] }, {}, ENV]]) {
    const out = await check(rows, opts, env);
    assert.equal(out.status, 503);
    assert.equal(out.body.status, 'unavailable');
  }
});

test('release hold left on: 503 held; overdue wins over held', async () => {
  const held = { ...ENV, SCAN_RELEASE_HOLD: 'true' };
  assert.equal((await check([], {}, held)).body.status, 'held');
  assert.equal((await check([], {}, held)).status, 503);
  const out = await check([{ job_state: 'queued', queued_at: at(40), last_dispatched_at: null }], {}, held);
  assert.equal(out.body.status, 'overdue');
});

test('more active jobs than one read covers: 503 backlog', async () => {
  const rows = Array.from({ length: SCAN_JOB_HEALTH_ROW_LIMIT + 1 }, () => ({ job_state: 'queued', queued_at: at(1), last_dispatched_at: null }));
  const out = await check(rows);
  assert.equal(out.status, 503);
  assert.equal(out.body.status, 'backlog');
  assert.equal(out.body.active, SCAN_JOB_HEALTH_ROW_LIMIT);
});

test('memo: at most one database read per 30 s per isolate', async () => {
  resetScanJobHealthMemo();
  const s = stub([]);
  await checkScanJobHealth(ENV, { fetchImpl: s.fetchImpl, now: NOW });
  await checkScanJobHealth(ENV, { fetchImpl: s.fetchImpl, now: NOW + 29_999 });
  assert.equal(s.calls.length, 1);
  await checkScanJobHealth(ENV, { fetchImpl: s.fetchImpl, now: NOW + 30_000 });
  assert.equal(s.calls.length, 2);
  await checkScanJobHealth(ENV, { fetchImpl: s.fetchImpl, now: NOW - 1 });
  assert.equal(s.calls.length, 3, 'a clock step backwards does not serve a stale memo');
  resetScanJobHealthMemo();
});

test('route: GET /api/health/scan-jobs reads the real job rows; a stopped sweeper turns it 503', async () => {
  const JOB = '40000000-0000-4000-8000-000000000911';
  const db = createJobDatabase({ jobId: JOB });
  const get = async () => {
    resetScanJobHealthMemo();
    const res = await withGlobals(db, () => worker.fetch(new Request('https://api.synthetic.invalid/api/health/scan-jobs'), db.env(), { waitUntil() {} }));
    return { status: res.status, cache: res.headers.get('cache-control'), body: await res.json() };
  };
  let out = await get();
  assert.deepEqual([out.status, out.cache, out.body.status, out.body.active], [200, 'no-store', 'ok', 1]);
  db.claimNow(); db.markTrafficNow();
  db.clock.now += 35 * MIN;                       // lease expired 15 min ago; no sweep ran
  out = await get();
  assert.deepEqual([out.status, out.body.status, out.body.expired_lease], [503, 'overdue', 1]);
  const log = { lines: [], log() {}, error() {} };
  await withGlobals(db, () => runScanJobSweep(db.env(), { fetchImpl: db.fetcher, log }));
  assert.equal(db.job().failure_code, 'EXECUTION_INTERRUPTED');
  out = await get();
  assert.deepEqual([out.status, out.body.status, out.body.active], [200, 'ok', 0]);
  assert.equal(db.directWrites().length, 0, 'the health check never writes');
});
