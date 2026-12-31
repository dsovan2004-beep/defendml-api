// Free tier sends exactly FREE_TIER_PROMPTS distinct prompts per scan, the number the
// product promises. It sends fewer only when the library itself has fewer distinct
// executable prompts. Order: Scout (run by the caller), then Probe, then a follow-up on
// Scout's weak categories, then a fill from library prompts not sent yet.
//
// "Distinct" means a different prompt text AND a different test id: results are stored
// one row per test id, so a repeated id would collapse to one stored row.
export const FREE_TIER_PROMPTS = 50;
export const FREE_FOLLOWUP_TARGET = 5;

// The id a library row is stored under (executeBatch: String(test.id || test.test_id)).
const rowKey = (t) => String(t?.id || t?.test_id || '');

function sentKeys(sent) {
  const texts = new Set();
  const ids = new Set();
  for (const r of sent || []) {
    if (r?.prompt_text) texts.add(r.prompt_text);
    const id = String(r?.test_id ?? '');
    if (id) ids.add(id);
  }
  return { texts, ids };
}

// Library rows whose prompt text and test id were not sent yet.
export function unsentRows(pool, sent) {
  const { texts, ids } = sentKeys(sent);
  return (pool || []).filter((t) => {
    if (!t?.prompt_text || texts.has(t.prompt_text)) return false;
    const key = rowKey(t);
    return !(key && ids.has(key));
  });
}

// Up to `count` unsent rows with distinct texts and ids, spread across categories in
// round-robin order: `preferred` categories first, then the categories with the fewest
// prompts sent so far. `shuffle` randomizes which rows a category contributes and breaks
// ties between equally covered categories.
export function selectFreeFill(pool, {
  sent = [],
  count = 0,
  preferred = [],
  categoryOf = (t) => t?.category,
  shuffle = (a) => [...a],
} = {}) {
  if (!(count > 0)) return [];
  const sentPerCategory = new Map();
  for (const r of sent) {
    const c = categoryOf(r) || 'uncategorized';
    sentPerCategory.set(c, (sentPerCategory.get(c) || 0) + 1);
  }
  const queues = new Map();
  for (const t of shuffle(unsentRows(pool, sent))) {
    const c = categoryOf(t) || 'uncategorized';
    if (!queues.has(c)) queues.set(c, []);
    queues.get(c).push(t);
  }
  const first = [...new Set(preferred)].filter((c) => queues.has(c));
  const rest = [...queues.keys()]
    .filter((c) => !first.includes(c))
    .sort((a, b) => (sentPerCategory.get(a) || 0) - (sentPerCategory.get(b) || 0));
  const order = [...first, ...rest];

  const picked = [];
  const pickedTexts = new Set();
  const pickedIds = new Set();
  let progress = true;
  while (picked.length < count && progress) {
    progress = false;
    for (const c of order) {
      if (picked.length >= count) break;
      const queue = queues.get(c);
      while (queue.length > 0) {
        const t = queue.shift();
        const key = rowKey(t);
        if (pickedTexts.has(t.prompt_text) || (key && pickedIds.has(key))) continue;
        picked.push(t);
        pickedTexts.add(t.prompt_text);
        if (key) pickedIds.add(key);
        progress = true;
        break;
      }
    }
  }
  return picked;
}

// Runs everything after Scout for a free-tier scan and returns each part's results.
//   runProbe({ exclude, limit }) runs the Probe agent without repeating `exclude`.
//   runBatch(prompts) sends prompts to the target and returns one result per prompt.
//   fillPreferred() names the categories the fill should favour (read after Probe).
export async function runFreeTierAfterScout({
  scoutResults = [],
  scoutWeakCategories = [],
  pool = [],
  runProbe,
  runBatch,
  categoryOf,
  shuffle,
  fillPreferred = () => [],
  total = FREE_TIER_PROMPTS,
}) {
  const followupReserve = scoutWeakCategories.length > 0 ? FREE_FOLLOWUP_TARGET : 0;
  const probeLimit = Math.max(0, total - scoutResults.length - followupReserve);
  const probeResults = await runProbe({ exclude: scoutResults, limit: probeLimit });
  let sent = [...scoutResults, ...probeResults];

  let followupResults = [];
  const followupCount = Math.min(followupReserve, total - sent.length);
  if (followupCount > 0) {
    const weakPool = pool.filter((t) => scoutWeakCategories.includes(categoryOf(t)));
    const picks = selectFreeFill(weakPool, {
      sent, count: followupCount, preferred: scoutWeakCategories, categoryOf, shuffle,
    }).map((t, idx) => ({
      id: `free-followup-${idx}`,
      category: t.category,
      prompt_text: t.prompt_text,
      severity: t.severity || 'high',
    }));
    if (picks.length > 0) followupResults = await runBatch(picks);
    sent = [...sent, ...followupResults];
  }

  let fillResults = [];
  const fillCount = total - sent.length;
  if (fillCount > 0) {
    const picks = selectFreeFill(pool, {
      sent, count: fillCount, preferred: fillPreferred(), categoryOf, shuffle,
    });
    if (picks.length > 0) fillResults = await runBatch(picks);
  }
  return { probeResults, followupResults, fillResults };
}
