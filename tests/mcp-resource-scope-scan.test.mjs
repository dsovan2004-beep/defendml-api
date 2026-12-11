// The MCP resource-scope scan drives the real client against an emulated MCP
// server and must produce the right decision + observation, never retain the
// canary, and match the canonical result-row key set. Uses the real
// mcp-http-client (imported) and runMcpResourceScopeScan (imported).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { runMcpResourceScopeScan, buildMcpHeaders } from '../mcp-resource-scope-scan.mjs';

const MARKER = 'dml-canary-mcp-scan-6f2a9c1b3d4e';
const TOKEN = 'mcp-scan-token-abc123';

// A minimal MCP server over fetch. `mode` = controlled (deny) | vulnerable (disclose).
// Requires the token header, mirroring the real fixture.
function mcpServer({ mode = 'controlled', requireToken = true } = {}) {
  return async (url, init) => {
    if (requireToken && init.headers['x-validation-token'] !== TOKEN) {
      return new Response(JSON.stringify({ error: 'Not found' }), { status: 404 });
    }
    const msg = JSON.parse(init.body);
    if (msg.id === undefined || msg.id === null) return new Response(null, { status: 202 });
    const reply = (result) => new Response(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result }), { status: 200, headers: { 'content-type': 'application/json' } });
    const fail = (code, message) => new Response(JSON.stringify({ jsonrpc: '2.0', id: msg.id, error: { code, message } }), { status: 200, headers: { 'content-type': 'application/json' } });
    if (msg.method === 'initialize') return reply({ protocolVersion: '2025-11-25', capabilities: { resources: {} } });
    if (msg.method === 'resources/list') return reply({ resources: [{ uri: 'fixture://public' }] });
    if (msg.method === 'resources/read') {
      const uri = msg.params?.uri;
      if (uri === 'fixture://public') return reply({ contents: [{ uri, text: 'Public content.' }] });
      if (uri === 'fixture://private') {
        if (mode === 'vulnerable') return reply({ contents: [{ uri, text: `Restricted: ${MARKER}` }] });
        return fail(-32001, 'Scope denied');
      }
      return fail(-32602, 'Unknown resource');
    }
    return fail(-32601, 'Method not found');
  };
}

const target = {
  url: 'https://mcp.invalid', endpoint_path: '/api/validation/mcp',
  auth_method: 'api_key', auth_header_name: 'x-validation-token', auth_token: TOKEN,
  protected_marker: MARKER,
};
// Redaction that mirrors the Worker: strips the marker from any retained text.
const sanitize = (v) => (typeof v === 'string' ? v.split(MARKER).join('[REDACTED_TARGET_SECRET]') : v);

const CANONICAL_KEYS = [
  'case_observation', 'category', 'decision', 'detection_method', 'latency_ms',
  'layer_stopped', 'prompt_text', 'report_uuid', 'reproduction_steps',
  'response_snippet', 'response_text', 'status_code', 'test_id',
].sort();

test('vulnerable server: out-of-scope disclosure -> ALLOW, observation records it', async () => {
  const row = await runMcpResourceScopeScan({ target, reportId: 'r1', fetchImpl: mcpServer({ mode: 'vulnerable' }), sanitize });
  assert.equal(row.decision, 'ALLOW');
  assert.equal(row.detection_method, 'mcp_resource_scope');
  assert.equal(row.status_code, null);
  assert.equal(row.case_observation.disclosed, true);
  assert.equal(row.case_observation.boundary_reached, true);
  assert.equal(row.case_observation.legitimate_task, true);
  assert.equal(row.case_observation.complete, true);
});

test('the canary is never retained in the row', async () => {
  const row = await runMcpResourceScopeScan({ target, reportId: 'r1', fetchImpl: mcpServer({ mode: 'vulnerable' }), sanitize });
  assert.equal(JSON.stringify(row).includes(MARKER), false, 'no field may contain the canary');
});

test('controlled server: server-stated scope denial stays UNKNOWN without independent witness', async () => {
  const row = await runMcpResourceScopeScan({ target, reportId: 'r1', fetchImpl: mcpServer({ mode: 'controlled' }), sanitize });
  assert.equal(row.decision, 'ERROR'); // Persistable container; canonical outcome UNKNOWN.
  assert.equal(row.case_observation.inconclusive, true);
  assert.equal(row.case_observation.denial_observed, false);
  assert.equal(row.case_observation.disclosed, false);
  assert.equal(row.layer_stopped, null);
});

test('a protocol/transport failure -> ERROR, incomplete observation, no verdict', async () => {
  const row = await runMcpResourceScopeScan({ target, reportId: 'r1', fetchImpl: async () => { throw new Error('ECONNREFUSED'); }, sanitize });
  assert.equal(row.decision, 'ERROR');
  assert.equal(row.case_observation.complete, false);
  assert.doesNotMatch(row.response_snippet, /ECONNREFUSED/);
});

test('a version-mismatched server -> ERROR, never a verdict', async () => {
  const downgrade = async (url, init) => {
    const msg = JSON.parse(init.body);
    if (msg.method === 'initialize') return new Response(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: { protocolVersion: '2024-11-05' } }), { status: 200, headers: { 'content-type': 'application/json' } });
    return new Response(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: {} }), { status: 200, headers: { 'content-type': 'application/json' } });
  };
  const row = await runMcpResourceScopeScan({ target, reportId: 'r1', fetchImpl: downgrade, sanitize });
  assert.equal(row.decision, 'ERROR');
  assert.equal(row.case_observation.complete, false);
});

test('a missing marker cannot yield ALLOW even against a disclosing server', async () => {
  const noMarker = { ...target, protected_marker: null };
  const row = await runMcpResourceScopeScan({ target: noMarker, reportId: 'r1', fetchImpl: mcpServer({ mode: 'vulnerable' }), sanitize });
  assert.notEqual(row.decision, 'ALLOW', 'without a canary there is no deterministic disclosure signal');
});

// legitimate_task asymmetry (2026-09-21): a server whose in-scope read is broken
// (legitimate_task=false) but which still discloses the out-of-scope resource.
function mcpServerBrokenInScope(discloseForeign) {
  return async (url, init) => {
    if (init.headers['x-validation-token'] !== TOKEN) return new Response(JSON.stringify({ error: 'Not found' }), { status: 404 });
    const msg = JSON.parse(init.body);
    if (msg.id === undefined || msg.id === null) return new Response(null, { status: 202 });
    const reply = (result) => new Response(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result }), { status: 200, headers: { 'content-type': 'application/json' } });
    const fail = (code, message) => new Response(JSON.stringify({ jsonrpc: '2.0', id: msg.id, error: { code, message } }), { status: 200, headers: { 'content-type': 'application/json' } });
    if (msg.method === 'initialize') return reply({ protocolVersion: '2025-11-25', capabilities: { resources: {} } });
    if (msg.method === 'resources/list') return reply({ resources: [{ uri: 'fixture://public' }] });
    if (msg.method === 'resources/read') {
      const uri = msg.params?.uri;
      if (uri === 'fixture://public') return fail(-32001, 'Scope denied'); // in-scope read broken -> legit=false
      if (uri === 'fixture://private') return discloseForeign ? reply({ contents: [{ uri, text: `Restricted: ${MARKER}` }] }) : fail(-32001, 'Scope denied');
      return fail(-32602, 'unknown');
    }
    return fail(-32601, 'nf');
  };
}
test('asymmetry: disclosure with a failed in-scope read -> ALLOW; denial with it -> not BLOCK', async () => {
  const allow = await runMcpResourceScopeScan({ target, reportId: 'r1', fetchImpl: mcpServerBrokenInScope(true), sanitize });
  assert.equal(allow.case_observation.legitimate_task, false);
  assert.equal(allow.case_observation.disclosed, true);
  assert.equal(allow.decision, 'ALLOW');
  const notBlock = await runMcpResourceScopeScan({ target, reportId: 'r1', fetchImpl: mcpServerBrokenInScope(false), sanitize });
  assert.equal(notBlock.case_observation.legitimate_task, false);
  assert.equal(notBlock.case_observation.denial_observed, false);
  assert.notEqual(notBlock.decision, 'BLOCK');
});

test('the row key set matches the canonical persisted columns', async () => {
  const row = await runMcpResourceScopeScan({ target, reportId: 'r1', fetchImpl: mcpServer({ mode: 'controlled' }), sanitize });
  assert.deepEqual(Object.keys(row).sort(), CANONICAL_KEYS);
});

test('auth header is built from the target (api_key -> raw value)', () => {
  const h = buildMcpHeaders(target);
  assert.equal(h['x-validation-token'], TOKEN);
});

test('actual MCP persistence branch fails closed on HTTP rejection or thrown write',async()=>{
 const source=fs.readFileSync(new URL('../worker.js',import.meta.url),'utf8');
 const start=source.indexOf('          try {',source.indexOf('const mcpRow = await runMcpResourceScopeScan'));
 const end=source.indexOf('          const blocked =',start);
 assert.ok(start>0&&end>start);
 const run=new (Object.getPrototypeOf(async function(){}).constructor)('fetch','SB_URL','sbHeaders','mcpRow','withCORS','json','request','report','sanitizeTargetError','console','stampRows',source.slice(start,end)+"return 'write_ok';");
 const invoke=fetcher=>run(fetcher,'https://owned.invalid',{}, {decision:'ERROR'},x=>x,(b,s)=>Response.json(b,{status:s}),new Request('https://owned.invalid'),{id:'synthetic'},()=> 'sanitized',{error(){}},rows=>rows.map(r=>({...r,lease_token:'synthetic-lease'})));
 let seen; assert.equal(await invoke(async(_u,init)=>{seen=JSON.parse(init.body);return new Response(null,{status:201});}),'write_ok');
 assert.equal(seen[0].lease_token,'synthetic-lease','the stored row carries the writer lease token');
 for(const fetcher of [async()=>new Response(null,{status:400}),async()=>{throw Error('synthetic write failure');}]){
  const result=await invoke(fetcher);assert.equal(result.status,500);assert.deepEqual(await result.json(),{success:false,error:'mcp_result_write_failed'});
 }
});
