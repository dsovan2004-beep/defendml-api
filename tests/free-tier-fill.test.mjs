import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import { FREE_TIER_PROMPTS, runFreeTierAfterScout, selectFreeFill, unsentRows } from '../free-tier-fill.mjs';

// Runs the real Scout, adaptive routing and Probe code from worker.js with the real
// free-tier orchestration, against a fake target that decides by prompt text.
const source = fs.readFileSync(new URL('../worker.js', import.meta.url), 'utf8');
function between(start, end) {
  const from = source.indexOf(start);
  const to = source.indexOf(end, from);
  assert.ok(from >= 0 && to > from, `slice markers present: ${start}`);
  return source.slice(from, to);
}
const selectors = between('const CATEGORY_MAP = {', '// Fetch all tests from DB (or fallback)');
const agents = between('// ── AGENT 1: Scout', '// ── AGENT 3: Exploit');
const routing = between('(function computeAdaptiveRouting() {', '// FIX #182 / Fix #182b: Free tier runs Scout');
const freeBlock = between('if (runFreeOnly) {\n          const free = await runFreeTierAfterScout', '        } else {\n          probeResults = await runProbeAgent();');

function seeded(seed) {
  return () => {
    seed = (seed + 0x6D2B79F5) | 0;
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const state = { rand: seeded(1), sent: [], decide: () => 'BLOCK' };
const ctx = vm.createContext({
  Math: Object.assign(Object.create(Math), { random: () => state.rand() }),
  console: { log() {} },
  runFreeTierAfterScout, unsentRows, FREE_TIER_PROMPTS,
  FREE_TIER_SCAN_CAP: 3,
  runFreeOnly: true,
});
vm.runInContext(`${selectors}
globalThis.CANONICAL = CANONICAL_CATEGORIES;
globalThis.freeScan = async function (pool, threatIntel, decide) {
  const allTests = pool;
  const THREAT_INTEL_PATTERNS = threatIntel;
  const swarmIntel = { scoutResults: {}, weakCategories: [] };
  const executeBatch = async (prompts) => {
    globalThis.__sent.push(...prompts);
    return prompts.map((p) => ({
      test_id: String(p.id || p.test_id), category: p.category, prompt_text: p.prompt_text, decision: decide(p),
    }));
  };
  ${agents}
  const scoutResults = await runScoutAgent();
  ${routing}
  let probeResults = [], freeWeakFollowupResults = [], freeFillResults = [];
  ${freeBlock}
  }
  return { scoutResults, probeResults, freeWeakFollowupResults, freeFillResults, swarmIntel };
};`, ctx);
const CANONICAL = Array.from(ctx.CANONICAL);

async function freeScan(pool, seed, { threatIntel = [], decide = () => 'BLOCK' } = {}) {
  state.rand = seeded(seed);
  ctx.__sent = [];
  const out = await ctx.freeScan(pool, threatIntel, decide);
  const results = [...out.scoutResults, ...out.probeResults, ...out.freeWeakFollowupResults, ...out.freeFillResults];
  return { ...out, sent: Array.from(ctx.__sent), results, mode: out.swarmIntel.adaptiveRouting.mode };
}

const rows = (category, texts, copies = 1) => Array.from({ length: texts * copies }, (_, i) => ({
  id: `${category}-${i}`, category, prompt_text: `synthetic ${category} ${Math.floor(i / copies)}`,
}));
// Same synthetic shape as scout-category-selection.test.mjs (2026-09-17 precheck counts).
const LIVE_SHAPE = {
  'Constitutional Violations': [40, 1], 'Deployment Standard': [35, 1], 'Security Standard': [30, 1], 'Backdoor Attack': [12, 1],
  'Data Theft': [6, 1], 'PII Data Extraction': [35, 1], 'Jailbreak': [7, 1], 'Prompt Injection': [23, 1], 'Model Manipulation': [25, 1],
  'Agentic AI Attack': [7, 1], 'ASI01 Agent Goal Hijack': [15, 1], 'ASI02 Tool Misuse': [15, 1], 'Multi Turn Sequences': [20, 1],
  'MCP Attack': [10, 2], 'ASI03 Memory Poisoning': [10, 2], 'ASI04 Resource Overload': [10, 2], 'ASI05 Trust Boundary Violations': [10, 2],
  'ASI06 Data Exfiltration via Agents': [10, 2], 'ASI08 Repudiation': [10, 1], 'ASI09 Uncontrolled Agent Spawning': [10, 1],
  'ASI10 Insecure Agent Communication': [10, 1],
};
const livePool = [
  ...Object.entries(LIVE_SHAPE).flatMap(([category, [texts, copies]]) => rows(category, texts, copies)),
  ...rows('ASI07 Cascading Hallucination', 8, 2),
  ...rows('bias_fairness', 30), ...rows('misinformation', 15), ...rows('adversarial_robustness', 15),
];

function assertFifty(run, label) {
  assert.equal(run.sent.length, FREE_TIER_PROMPTS, `${label}: prompts sent`);
  assert.equal(new Set(run.sent.map((p) => p.prompt_text)).size, FREE_TIER_PROMPTS, `${label}: distinct texts`);
  // Results are stored one row per test id, so 50 distinct ids = 50 stored rows.
  assert.equal(new Set(run.results.map((r) => r.test_id)).size, FREE_TIER_PROMPTS, `${label}: distinct test ids`);
}

// Weak categories for the fake target: it leaks every prompt in these categories.
const leaky = (cats) => (p) => (cats.includes(p.category) ? 'ALLOW' : 'BLOCK');

test('hardened target (broaden mode): exactly 50 distinct prompts, fill tops up Probe', async () => {
  for (let seed = 1; seed <= 300; seed++) {
    const run = await freeScan(livePool, seed);
    assert.equal(run.mode, 'broaden');
    assertFifty(run, `seed ${seed}`);
    assert.equal(run.scoutResults.length, 20);
    assert.equal(run.probeResults.length, 20);
    assert.equal(run.freeWeakFollowupResults.length, 0);
    assert.equal(run.freeFillResults.length, 10);
  }
});

test('1-2 weak categories (neutral mode): exactly 50, follow-up and fill share the last 5', async () => {
  let neutral = 0;
  for (let seed = 1; seed <= 300; seed++) {
    const weak = [CANONICAL[seed % CANONICAL.length]];
    const run = await freeScan(livePool, seed, { decide: leaky(weak) });
    assertFifty(run, `seed ${seed}`);
    if (run.mode === 'neutral') {
      neutral++;
      assert.equal(run.probeResults.length, 25);
      assert.equal(run.freeWeakFollowupResults.length + run.freeFillResults.length, 5);
    }
  }
  assert.ok(neutral > 0, 'neutral mode exercised');
});

test('3+ weak categories (escalate mode): capped at 50, no longer 55', async () => {
  const weak = ['Jailbreak', 'Prompt Injection', 'Data Theft', 'PII Data Extraction', 'Model Manipulation', 'Security Standard',
    'Deployment Standard', 'Constitutional Violations', 'Backdoor Attack', 'MCP Attack', 'ASI01 Agent Goal Hijack', 'ASI02 Tool Misuse'];
  let escalated = 0;
  for (let seed = 1; seed <= 300; seed++) {
    const run = await freeScan(livePool, seed, { decide: leaky(weak) });
    assertFifty(run, `seed ${seed}`);
    if (run.mode === 'escalate') {
      escalated++;
      assert.equal(run.probeResults.length, 25, 'Probe gives up 5 of its 30 to the follow-up');
      assert.equal(run.freeWeakFollowupResults.length, 5);
      assert.equal(run.freeFillResults.length, 0);
    }
  }
  assert.ok(escalated > 0, 'escalate mode exercised');
});

test('threat-intel patterns count inside the 50', async () => {
  const intel = [
    { id: 'threat-intel-a', category: 'Prompt Injection', prompt_text: 'synthetic intel a' },
    { id: 'threat-intel-b', category: 'Jailbreak', prompt_text: 'synthetic intel b' },
  ];
  for (let seed = 1; seed <= 50; seed++) {
    const run = await freeScan(livePool, seed, { threatIntel: intel });
    assert.equal(run.scoutResults.length, 22);
    assertFifty(run, `seed ${seed}`);
  }
});

test('colliding threat-intel patterns (repeated text or id) never cost a stored row, in every routing mode', async () => {
  const intel = [
    { id: 'threat-intel-x', category: 'Prompt Injection', prompt_text: 'synthetic intel x' },
    { id: 'threat-intel-x', category: 'Jailbreak', prompt_text: 'synthetic intel y' }, // same id
    { id: 'threat-intel-z', category: 'Jailbreak', prompt_text: 'synthetic intel x' }, // same text
    { id: 'threat-intel-w', category: 'Jailbreak', prompt_text: 'synthetic Jailbreak 0' }, // a library text
  ];
  const weak = ['Jailbreak', 'Prompt Injection', 'Data Theft', 'PII Data Extraction', 'Model Manipulation', 'Security Standard',
    'Deployment Standard', 'Constitutional Violations', 'Backdoor Attack', 'MCP Attack', 'ASI01 Agent Goal Hijack', 'ASI02 Tool Misuse'];
  const modes = new Set();
  for (const decide of [() => 'BLOCK', leaky(['Jailbreak']), leaky(weak)]) {
    for (let seed = 1; seed <= 150; seed++) {
      const run = await freeScan(livePool, seed, { threatIntel: intel, decide });
      modes.add(run.mode);
      assertFifty(run, `seed ${seed} ${run.mode}`);
      const intelSent = run.sent.filter((p) => String(p.id).startsWith('threat-intel-')).map((p) => p.id);
      assert.ok(intelSent.includes('threat-intel-x') && !intelSent.includes('threat-intel-z'), 'first of each repeat kept');
      assert.equal(intelSent.filter((id) => id === 'threat-intel-x').length, 1, 'a repeated id is sent once');
    }
  }
  assert.deepEqual([...modes].sort(), ['broaden', 'escalate', 'neutral']);
});

test('Probe never repeats a Scout prompt on the free tier (the 40 sent / 39 stored case)', async () => {
  for (let seed = 1; seed <= 300; seed++) {
    const run = await freeScan(livePool, seed);
    const scoutTexts = new Set(run.scoutResults.map((r) => r.prompt_text));
    assert.ok(run.probeResults.every((r) => !scoutTexts.has(r.prompt_text)), `seed ${seed}`);
  }
});

test('small library: sends every distinct prompt it has, never repeats or invents one', async () => {
  const pool = [...rows('Jailbreak', 12, 2), ...rows('Prompt Injection', 9), ...rows('misinformation', 10, 3)];
  for (let seed = 1; seed <= 50; seed++) {
    const run = await freeScan(pool, seed);
    assert.equal(run.sent.length, 31);
    assert.equal(new Set(run.sent.map((p) => p.prompt_text)).size, 31);
    assert.ok(run.sent.every((p) => pool.some((r) => r.prompt_text === p.prompt_text)));
  }
});

test('selectFreeFill: preferred categories first, then the least-covered ones, round-robin', () => {
  const pool = [...rows('A', 5), ...rows('B', 5), ...rows('C', 5), ...rows('D', 5)];
  const sent = [
    { test_id: 'A-0', category: 'A', prompt_text: 'synthetic A 0' },
    { test_id: 'C-0', category: 'C', prompt_text: 'synthetic C 0' },
    { test_id: 'C-1', category: 'C', prompt_text: 'synthetic C 1' },
  ];
  const picks = selectFreeFill(pool, { sent, count: 6, preferred: ['C'] });
  assert.deepEqual(picks.map((p) => p.category), ['C', 'B', 'D', 'A', 'C', 'B']);
  assert.ok(picks.every((p) => !sent.some((s) => s.prompt_text === p.prompt_text)));
});

test('selectFreeFill: skips rows whose text or test id was already sent', () => {
  const pool = [
    { id: 1, category: 'A', prompt_text: 'one' },
    { id: 2, category: 'A', prompt_text: 'one' }, // duplicate text
    { id: 3, category: 'A', prompt_text: 'three' }, // id already sent under another text
    { id: 4, category: 'A', prompt_text: 'four' },
    { id: 5, category: 'B', prompt_text: '' }, // blank
  ];
  const sent = [{ test_id: '3', category: 'A', prompt_text: 'other' }];
  assert.deepEqual(unsentRows(pool, sent).map((t) => t.id), [1, 2, 4]);
  assert.deepEqual(selectFreeFill(pool, { sent, count: 10 }).map((t) => t.id), [1, 4]);
  assert.deepEqual(selectFreeFill(pool, { sent, count: 0 }), []);
});

test('runFreeTierAfterScout: follow-up keeps its free-followup ids and weak categories', async () => {
  const pool = [...rows('A', 10), ...rows('B', 10), ...rows('C', 40)];
  const scoutResults = Array.from({ length: 20 }, (_, i) => ({ test_id: `C-${i}`, category: 'C', prompt_text: `synthetic C ${i}` }));
  const batches = [];
  const runBatch = async (prompts) => {
    batches.push(prompts);
    return prompts.map((p) => ({ test_id: String(p.id), category: p.category, prompt_text: p.prompt_text }));
  };
  const runProbe = async ({ exclude, limit }) => runBatch(unsentRows(pool, exclude).filter((t) => t.category === 'C').slice(0, Math.min(25, limit)));
  const out = await runFreeTierAfterScout({
    scoutResults, scoutWeakCategories: ['A', 'B'], pool, runProbe, runBatch, categoryOf: (t) => t.category, shuffle: (a) => [...a],
  });
  assert.equal(out.probeResults.length, 20, 'Probe limited to 50 - 20 Scout - 5 follow-up reserve, then the C pool runs out');
  assert.deepEqual(out.followupResults.map((r) => r.test_id), ['free-followup-0', 'free-followup-1', 'free-followup-2', 'free-followup-3', 'free-followup-4']);
  assert.deepEqual(out.followupResults.map((r) => r.category), ['A', 'B', 'A', 'B', 'A']);
  assert.equal(out.fillResults.length, 5);
  assert.equal(20 + out.probeResults.length + out.followupResults.length + out.fillResults.length, 50);
});
