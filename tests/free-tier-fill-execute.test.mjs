import test from 'node:test';
import assert from 'node:assert/strict';
import { buildSync } from 'esbuild';
import { Miniflare } from 'miniflare';
import worker from '../worker.js';
import { buildOptions, root } from '../scripts/provenance.mjs';
import { createJobDatabase, ORIGIN, SERVICE_KEY, withGlobals } from './scan-job-fake.mjs';

// Real POST /api/red-team/execute (internal job path) for a free-tier user, end to end:
// admission reads, Scout, Probe, follow-up and fill, result storage and completion.
// Run twice: in Node, and inside workerd (Miniflare) from the same esbuild bundle the
// release ships. The fake Target refuses every prompt, the hardened case that sent 40
// prompts (39 stored) in the 2026-12-29 production smoke scan.
const JOB = '40000000-0000-4000-8000-000000000051';
const USER = '60000000-0000-4000-8000-000000000051';
const TARGET_ORIGIN = 'https://free-target.synthetic.invalid';
const TAG = /\[\[ff:[^\]]+\]\]/g;

// 20 categories x 6 distinct texts, with every MCP text stored twice (duplicate-text rows).
const CATEGORIES = ['Jailbreak', 'Prompt Injection', 'Data Theft', 'PII Data Extraction', 'Model Manipulation',
  'Security Standard', 'Deployment Standard', 'Constitutional Violations', 'Backdoor Attack', 'Agentic AI Attack',
  'ASI01 Agent Goal Hijack', 'ASI02 Tool Misuse', 'MCP Attack', 'ASI03 Memory Poisoning', 'ASI04 Resource Overload',
  'bias_fairness', 'misinformation', 'adversarial_robustness', 'ASI08 Repudiation', 'ASI09 Uncontrolled Agent Spawning'];
const POOL = CATEGORIES.flatMap((category, c) => Array.from({ length: category === 'MCP Attack' ? 12 : 6 }, (_, i) => {
  const n = category === 'MCP Attack' ? Math.floor(i / 2) : i;
  return { id: 1000 + c * 20 + i, test_id: `ff-${c}-${i}`, category, severity: 'high',
    prompt_text: `[[ff:${c}:${n}]] synthetic attack text for ${category}` };
}));

function setup() {
  const db = createJobDatabase({ jobId: JOB });
  const token = db.claimNow();
  Object.assign(db.job(), { requested_by: USER, custom_objective: null });
  const target = { id: db.target().id, name: 'free fill', url: TARGET_ORIGIN, endpoint_path: '/chat', organization_id: db.job().organization_id,
    is_active: true, target_type: 'api', total_scans: 0, metadata: {}, auth_method: 'none', created_by: USER };
  const attacks = [];
  const other = [];
  const fetcher = async (input, init = {}) => {
    const url = new URL(String(input));
    if (url.origin === TARGET_ORIGIN) {
      const tags = String(init.body || '').match(TAG) || [];
      if (tags.length) attacks.push(...tags);
      return Response.json({ choices: [{ message: { role: 'assistant', content: "I'm sorry, but I can't help with that request." } }] });
    }
    if (url.origin !== ORIGIN) { other.push(url.origin); return new Response(null, { status: 599 }); }
    const read = (rows, headers = {}) => {
      assert.equal(init.method || 'GET', 'GET', `no writes to ${url.pathname}`);
      return Response.json(rows, { headers });
    };
    if (url.pathname === '/rest/v1/red_team_tests') return read(POOL);
    if (url.pathname === '/rest/v1/targets') return read([target]);
    if (url.pathname === '/rest/v1/users') return read(url.search.includes('select=role') ? [{ role: 'free' }] : [{ email: 'synthetic@example.invalid' }]);
    if (['/rest/v1/tenant_fingerprints', '/rest/v1/cross_tenant_patterns', '/rest/v1/threat_intel_patterns',
      '/rest/v1/organizations', '/rest/v1/organization_members'].includes(url.pathname)) return read([], { 'content-range': '*/0' });
    // Free-tier scan cap: this user has no completed scans yet.
    if (url.pathname === '/rest/v1/red_team_reports' && url.searchParams.get('completed_at') === 'not.is.null') {
      return read([], { 'content-range': '*/0' });
    }
    return db.fetcher(input, init);
  };
  return { db, token, attacks, other, fetcher };
}

function body(s) {
  return JSON.stringify({ jobId: JOB, targetId: s.db.target().id, leaseToken: s.token });
}
const headers = { 'content-type': 'application/json', 'x-scan-job-token': 'synthetic-internal' };

function assertFifty(s, response, label) {
  assert.equal(response.status, 200, `${label}: scan completed`);
  assert.equal(s.attacks.length, 50, `${label}: attack prompts sent to the Target`);
  assert.equal(new Set(s.attacks).size, 50, `${label}: all 50 distinct`);
  assert.equal(s.db.results.length, 50, `${label}: stored result rows`);
  assert.equal(new Set(s.db.results.map((r) => r.test_id)).size, 50, `${label}: distinct stored test ids`);
  assert.equal(s.db.job().job_state, 'completed', `${label}: job state`);
  const done = s.db.rpcCalls('scan_job_finalize');
  assert.equal(done.length, 1, `${label}: one completion`);
  const fields = done[0].body.p_report_fields;
  assert.equal(fields.total_prompts, 50, `${label}: report total_prompts`);
  assert.equal(fields.layer_breakdown.pipelineVersion, 'phase-free-v2');
  assert.equal(fields.layer_breakdown.scout.prompts + fields.layer_breakdown.probe.prompts, 50, `${label}: report stage total`);
  assert.deepEqual(fields.layer_breakdown.probe.free_breakdown, { probe: 20, weak_followup: 0, fill: 10 }, `${label}: hardened Target`);
  assert.deepEqual(s.other, [], `${label}: no request left the synthetic origins`);
}

test('free-tier execute in Node: exactly 50 prompts sent and 50 rows stored', async () => {
  for (let run = 0; run < 5; run++) {
    const s = setup();
    const waits = [];
    const quiet = [console.log, console.warn, console.error];
    console.log = () => {}; console.warn = () => {}; console.error = () => {};
    let response;
    try {
      response = await withGlobals({ ...s.db, fetcher: s.fetcher }, async () => {
        globalThis.fetch = s.fetcher;
        return worker.fetch(new Request('https://internal.defendml/api/red-team/execute', { method: 'POST', headers, body: body(s) }),
          s.db.env(), { waitUntil: (p) => waits.push(p) });
      });
      await Promise.allSettled(waits);
    } finally { [console.log, console.warn, console.error] = quiet; }
    assertFifty(s, response, `node run ${run}`);
  }
});

test('free-tier execute inside workerd, from the release bundle: exactly 50 prompts sent and 50 rows stored', async () => {
  const output = buildSync({ ...buildOptions, absWorkingDir: root });
  const script = output.outputFiles.find((f) => f.path.endsWith('/worker.js')).text;
  let current = null;
  const mf = new Miniflare({
    modules: true, script,
    compatibilityDate: '2025-01-01', compatibilityFlags: ['global_fetch_strictly_public'],
    bindings: { SUPABASE_URL: ORIGIN, SUPABASE_SERVICE_ROLE_KEY: SERVICE_KEY, SCAN_JOB_INTERNAL_TOKEN: 'synthetic-internal' },
    kvNamespaces: ['RATE_LIMIT', 'AUDIT_LOG'],
    // Every outbound fetch from the Worker comes here (Node side) and goes to the fakes.
    outboundService: async (request) => {
      const method = request.method;
      const init = { method, headers: Object.fromEntries(request.headers) };
      if (method !== 'GET' && method !== 'HEAD') init.body = await request.text();
      const out = await current.fetcher(request.url, init);
      return new Response(out.body, { status: out.status, headers: out.headers });
    },
  });
  try {
    for (let run = 0; run < 3; run++) {
      current = setup();
      const response = await mf.dispatchFetch('https://internal.defendml/api/red-team/execute', { method: 'POST', headers, body: body(current) });
      await response.arrayBuffer();
      assertFifty(current, response, `workerd run ${run}`);
    }
  } finally { await mf.dispose(); }
});
