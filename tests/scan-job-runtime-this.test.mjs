// Release 2026-12-27: in production every step-1 database call failed because
// scan-job-lease.mjs called the platform fetch as a method (cfg.fetchImpl(...)). The Workers
// runtime throws "TypeError: Illegal invocation" when its fetch runs with `this` bound to
// another object; Node's fetch does not, and every earlier test injected a plain fake.
// strictFetch below rejects any call whose `this` is not undefined or globalThis, as the
// Workers runtime does, and these tests drive every entry point through it, including the
// default-parameter path the Worker uses in production (scanJobConfig(env) with no fetch).
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  scanJobConfig, scanJobRpc, readScanJob, checkScanJobHealth, resetScanJobHealthMemo,
  runScanJobSweep,
} from '../scan-job-lease.mjs';

const ENV = { SUPABASE_URL: 'https://db.example.test', SUPABASE_SERVICE_ROLE_KEY: 'service-test-key' };

function strictFetcher() {
  const calls = [];
  function strictFetch(url, init) {
    if (this !== undefined && this !== globalThis) {
      throw new TypeError('Illegal invocation: function called with incorrect `this` reference.');
    }
    calls.push({ url: String(url), method: (init && init.method) || 'GET' });
    return Promise.resolve(new Response('[]', { status: 200, headers: { 'content-type': 'application/json' } }));
  }
  return { strictFetch, calls };
}

async function withGlobalFetch(fn, impl) {
  const original = globalThis.fetch;
  globalThis.fetch = impl;
  try { return await fn(); } finally { globalThis.fetch = original; }
}

test('scanJobRpc reaches the database through a runtime-strict fetch', async () => {
  const { strictFetch, calls } = strictFetcher();
  const result = await scanJobRpc(scanJobConfig(ENV, strictFetch), 'scan_job_example', {});
  assert.deepEqual(result, { ok: true, status: 200, data: [] });
  assert.equal(calls.length, 1);
  assert.match(calls[0].url, /\/rest\/v1\/rpc\/scan_job_example$/);
});

test('the production default (no injected fetch) also uses a plain call', async () => {
  const { strictFetch, calls } = strictFetcher();
  const result = await withGlobalFetch(() => scanJobRpc(scanJobConfig(ENV), 'scan_job_example', {}), strictFetch);
  assert.equal(result.ok, true);
  assert.equal(calls.length, 1);
});

test('readScanJob answers a confirmed miss (null), not UNKNOWN', async () => {
  const { strictFetch } = strictFetcher();
  assert.equal(await readScanJob(scanJobConfig(ENV, strictFetch), 'rpt_1', 'report_id'), null);
});

test('health reads succeed under a runtime-strict fetch: held, not unavailable', async () => {
  resetScanJobHealthMemo();
  const { strictFetch, calls } = strictFetcher();
  const health = await checkScanJobHealth({ ...ENV, SCAN_RELEASE_HOLD: 'true' }, { fetchImpl: strictFetch, now: Date.now() });
  assert.equal(health.status, 503);
  assert.equal(health.body.status, 'held');
  assert.equal(calls.length, 2);
  resetScanJobHealthMemo();
  const ok = await withGlobalFetch(() => checkScanJobHealth(ENV, { now: Date.now() }), strictFetch);
  assert.equal(ok.status, 200);
  assert.equal(ok.body.status, 'ok');
  resetScanJobHealthMemo();
});

test('the sweeper lists candidates under a runtime-strict fetch', async () => {
  const { strictFetch, calls } = strictFetcher();
  const logged = [];
  const log = { log: (...a) => logged.push(a), error: (...a) => logged.push(a), warn: (...a) => logged.push(a) };
  const env = { ...ENV, SCAN_JOBS: { send: async () => {} } };
  const run = await withGlobalFetch(() => runScanJobSweep(env, { log }), strictFetch);
  assert.equal(run.status, 'ok');
  assert.equal(calls.length, 1);
  assert.equal(JSON.stringify(logged).includes('sweeper_candidates_unavailable'), false);
});
