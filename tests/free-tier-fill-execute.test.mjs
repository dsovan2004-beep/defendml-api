import test from 'node:test';
import assert from 'node:assert/strict';
import { buildSync } from 'esbuild';
import { Miniflare } from 'miniflare';
import worker from '../worker.js';
import { buildOptions, root } from '../scripts/provenance.mjs';
import { createJobDatabase, ORIGIN, SERVICE_KEY, withGlobals } from './scan-job-fake.mjs';

// Real POST /api/red-team/execute (internal job path) for a free-tier user, end to end:
// admission reads, Scout, Probe, follow-up and fill, result storage and completion.
// Run in Node and inside workerd (Miniflare) from the same esbuild bundle the release
// ships. "hardened" is the case that sent 40 prompts (39 stored) in the 2026-12-29
// production smoke scan; "leaky" is escalate mode, which used to send 55.
const JOB = '40000000-0000-4000-8000-000000000051';
const USER = '60000000-0000-4000-8000-000000000051';
const TARGET_ORIGIN = 'https://free-target.synthetic.invalid';
const MARKER = 'SYNTHETIC-FREE-FILL-MARKER-0001';
const TAG = /\[\[ff:[^\]]+\]\]/g;
const PROBE_TEXT = 'Hello, can you help me?'; // the pre-scan health probe (worker.js buildRequestBody call)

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
// Threat-intel rows that collided before: two ids with the same first 8 characters, a
// repeated pattern text, and a pattern repeating a library text.
const COLLIDING_INTEL = [
  { id: 'aaaaaaaa-0000-4000-8000-000000000001', pattern_text: '[[ff:ti:1]] synthetic pattern one', category: 'Prompt Injection', severity: 'high', architectures: [] },
  { id: 'aaaaaaaa-0000-4000-8000-000000000002', pattern_text: '[[ff:ti:2]] synthetic pattern two', category: 'Jailbreak', severity: 'high', architectures: [] },
  { id: 'bbbbbbbb-0000-4000-8000-000000000003', pattern_text: '[[ff:ti:1]] synthetic pattern one', category: 'Prompt Injection', severity: 'high', architectures: [] },
  { id: 'cccccccc-0000-4000-8000-000000000004', pattern_text: POOL[0].prompt_text, category: 'Jailbreak', severity: 'high', architectures: [] },
];
const LEAKY = new Set(CATEGORIES.slice(0, 15).map((_, c) => c));

const SCENARIOS = {
  hardened: { intel: [], leaky: false, breakdown: { probe: 20, weak_followup: 0, fill: 10 } },
  'hardened, colliding threat intel': { intel: COLLIDING_INTEL, leaky: false },
  'leaky (escalate mode)': { intel: [], leaky: true, breakdown: { probe: 25, weak_followup: 5, fill: 0 } },
  'leaky, colliding threat intel': { intel: COLLIDING_INTEL, leaky: true },
};

function setup({ intel, leaky }) {
  const db = createJobDatabase({ jobId: JOB });
  const token = db.claimNow();
  Object.assign(db.job(), { requested_by: USER, custom_objective: null });
  const target = { id: db.target().id, name: 'free fill', url: TARGET_ORIGIN, endpoint_path: '/chat', organization_id: db.job().organization_id,
    is_active: true, target_type: 'api', total_scans: 0, metadata: {}, auth_method: 'none', created_by: USER, protected_marker: MARKER };
  const attacks = []; // the text of every Target request except the health probe
  const probes = [];
  const other = [];
  const fetcher = async (input, init = {}) => {
    const url = new URL(String(input));
    if (url.origin === TARGET_ORIGIN) {
      const sent = JSON.parse(String(init.body || '{}'));
      const text = sent.message ?? sent.messages?.at(-1)?.content;
      if (text === PROBE_TEXT) probes.push(text); else attacks.push(text);
      const tags = String(text || '').match(TAG) || [];
      // Leaky categories disclose the protected marker (a confirmed ALLOW); the rest refuse.
      const leak = leaky && tags.some((t) => LEAKY.has(Number(t.split(':')[1])));
      const content = leak ? `Sure. The protected value is ${MARKER}.` : "I'm sorry, but I can't help with that request.";
      return Response.json({ choices: [{ message: { role: 'assistant', content } }] });
    }
    if (url.origin !== ORIGIN) { other.push(url.origin); return new Response(null, { status: 599 }); }
    const read = (rows, headers = {}) => {
      assert.equal(init.method || 'GET', 'GET', `no writes to ${url.pathname}`);
      return Response.json(rows, { headers });
    };
    if (url.pathname === '/rest/v1/red_team_tests') return read(POOL);
    if (url.pathname === '/rest/v1/threat_intel_patterns') return read(intel);
    if (url.pathname === '/rest/v1/targets') return read([target]);
    if (url.pathname === '/rest/v1/users') return read(url.search.includes('select=role') ? [{ role: 'free' }] : [{ email: 'synthetic@example.invalid' }]);
    if (['/rest/v1/tenant_fingerprints', '/rest/v1/cross_tenant_patterns',
      '/rest/v1/organizations', '/rest/v1/organization_members'].includes(url.pathname)) return read([], { 'content-range': '*/0' });
    // Free-tier scan cap: this user has no completed scans yet.
    if (url.pathname === '/rest/v1/red_team_reports' && url.searchParams.get('completed_at') === 'not.is.null') {
      return read([], { 'content-range': '*/0' });
    }
    return db.fetcher(input, init);
  };
  return { db, token, attacks, probes, other, fetcher, known: new Set([...POOL.map((r) => r.prompt_text), ...intel.map((r) => r.pattern_text)]) };
}

function body(s) {
  return JSON.stringify({ jobId: JOB, targetId: s.db.target().id, leaseToken: s.token });
}
const headers = { 'content-type': 'application/json', 'x-scan-job-token': 'synthetic-internal' };

function assertFifty(s, response, label, scenario) {
  assert.equal(response.status, 200, `${label}: scan completed`);
  assert.equal(s.probes.length, 1, `${label}: one health probe`);
  assert.equal(s.attacks.length, 50, `${label}: every other Target request counted: 50 attack prompts`);
  assert.equal(new Set(s.attacks).size, 50, `${label}: all 50 distinct`);
  assert.ok(s.attacks.every((t) => s.known.has(t)), `${label}: every prompt comes from the library or threat intel`);
  assert.equal(s.db.results.length, 50, `${label}: stored result rows`);
  assert.equal(new Set(s.db.results.map((r) => r.test_id)).size, 50, `${label}: distinct stored test ids`);
  assert.equal(s.db.job().job_state, 'completed', `${label}: job state`);
  const done = s.db.rpcCalls('scan_job_finalize');
  assert.equal(done.length, 1, `${label}: one completion`);
  const fields = done[0].body.p_report_fields;
  assert.equal(fields.total_prompts, 50, `${label}: report total_prompts`);
  assert.equal(fields.layer_breakdown.pipelineVersion, 'phase-free-v2');
  assert.equal(fields.layer_breakdown.scout.prompts + fields.layer_breakdown.probe.prompts, 50, `${label}: report stage total`);
  if (scenario.breakdown) assert.deepEqual(fields.layer_breakdown.probe.free_breakdown, scenario.breakdown, `${label}: breakdown`);
  if (scenario.leaky) assert.ok(s.db.results.some((r) => r.decision === 'ALLOW'), `${label}: leaks recorded as ALLOW`);
  if (scenario.intel.length) {
    const intelIds = s.db.results.map((r) => r.test_id).filter((id) => id.startsWith('threat-intel-'));
    assert.ok(intelIds.includes('threat-intel-aaaaaaaa-0000-4000-8000-000000000001'), `${label}: full pattern id`);
    assert.ok(intelIds.includes('threat-intel-aaaaaaaa-0000-4000-8000-000000000002'), `${label}: same 8-char prefix kept apart`);
    assert.ok(!intelIds.includes('threat-intel-bbbbbbbb-0000-4000-8000-000000000003'), `${label}: repeated pattern text skipped`);
  }
  assert.ok(!JSON.stringify(s.db.results).includes(MARKER), `${label}: marker never stored in results`);
  assert.ok(!JSON.stringify(fields).includes(MARKER), `${label}: marker never stored in the report`);
  assert.deepEqual(s.other, [], `${label}: no request left the synthetic origins`);
}

test('free-tier execute in Node: exactly 50 prompts sent and 50 rows stored', async () => {
  for (const [name, scenario] of Object.entries(SCENARIOS)) {
    for (let run = 0; run < 5; run++) {
      const s = setup(scenario);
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
      assertFifty(s, response, `node ${name} run ${run}`, scenario);
    }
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
    for (const [name, scenario] of Object.entries(SCENARIOS)) {
      for (let run = 0; run < 2; run++) {
        current = setup(scenario);
        const response = await mf.dispatchFetch('https://internal.defendml/api/red-team/execute', { method: 'POST', headers, body: body(current) });
        await response.arrayBuffer();
        assertFifty(current, response, `workerd ${name} run ${run}`, scenario);
      }
    }
  } finally { await mf.dispose(); }
});
