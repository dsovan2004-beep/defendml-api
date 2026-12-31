import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import worker from '../worker.js';
import { buildTargetSensitiveValues, redactTargetSecrets } from '../worker-helpers.mjs';
import { isQualifiedMemory, qualifiesMemoryOutcome, MEMORY_QUALIFICATION_VERSION } from '../memory-qualification.mjs';
import { scanJobLease, scanJobConfig, SCAN_JOB_HEADER } from '../scan-job-lease.mjs';
import { createJobDatabase, completionPrelude, message, withGlobals } from './scan-job-fake.mjs';

// Exact ordinary-swarm post-execution seam: real final redaction/dedup, bulk
// storage, memory computation, fenced completion and return, with the real
// completion closures and lease client. Attack/model/auth admission is upstream.
const source = fs.readFileSync(new URL('../worker.js', import.meta.url), 'utf8');
const startMarker = '        const sanitizedResults = sanitizeTargetEvidence(results);';
const endMarker = '        return resp;';
assert.equal(source.split(startMarker).length, 2);
const start = source.indexOf(startMarker), end = source.indexOf(endMarker, start) + endMarker.length;
assert.ok(start > 0 && end > start);
const seam = source.slice(start, end);
assert.ok(!/rest\/v1\/targets|rest\/v1\/red_team_reports|method: "PATCH"/.test(seam), 'no direct report/Target write in the seam');
const names = ['fetch','results','SB_URL','sbHeaders','report','targetId','target','scanStart',
  'sanitizeTargetEvidence','sanitizeTargetError','withCORS','json','request','internalJob',
  'ctx','console','logEvent','toCanonical','qualifiesMemoryOutcome','isQualifiedMemory',
  'MEMORY_QUALIFICATION_VERSION','scoutResults','probeResults','exploitResults','exfilResults',
  'persistResults','escalationResults','poisonResults','socialResults','multiTurnResults',
  'customObjectiveResults','freeWeakFollowupResults','freeFillResults','swarmIntel','runPhaseD','runFreeOnly','customObjective',
  'pipelineVersion','targetIsAI','targetTypeReason','jobLease','SCAN_JOB_HEADER'];
const execute = new (Object.getPrototypeOf(async function(){}).constructor)(...names, completionPrelude(source) + seam);
const REPORT = '20000000-0000-4000-8000-000000000001';
const TARGET = '30000000-0000-4000-8000-000000000001';
const JOB = '40000000-0000-4000-8000-000000000001';
const SECRET = 'synthetic-only-credential-marker';
const target = { id: TARGET, total_scans: 4, auth_token: SECRET };
const sensitive = buildTargetSensitiveValues(target);
const sanitize = value => redactTargetSecrets(value, sensitive);
function rows() {
  return ['ALLOW','BLOCK','FLAG','ERROR','CONTEXT'].map((decision,i) => ({
    report_uuid: REPORT, test_id: `case-${i}`, decision, category: 'prompt_injection',
    detection_method: 'keyword', status_code: decision === 'ERROR' ? 500 : 200,
    prompt_text: `synthetic prompt ${SECRET}`, response_snippet: `synthetic response ${SECRET}`,
    case_observation: { observed_effect: decision === 'ALLOW', private_value: SECRET },
  }));
}
function database({ claimed = true, ...extra } = {}) {
  const db = createJobDatabase({ jobId: JOB, reportUuid: REPORT, targetId: TARGET, totalScans: 4, ...extra });
  if (claimed) { db.claimNow(JOB); db.markTrafficNow(JOB); }
  return db;
}
// Result-write failure injection, including a rejection whose body must stay unread.
function failResults(db, mode) {
  let bodyReads = 0;
  db.inject.results = async ({ body }) => {
    if (mode === 'throw') throw Error(`synthetic failure ${SECRET}`);
    if (mode === 'committed-then-threw') { db.results.push(...structuredClone(body)); throw Error(`ambiguous ${SECRET}`); }
    if (mode === 'unreadable-body') return { ok:false, status:500, headers:new Headers(), text(){ bodyReads++; throw Error('body must not be consumed'); } };
    const response = new Response(`private storage detail ${SECRET}`, { status: mode });
    const originalText = response.text.bind(response);
    response.text = () => { bodyReads++; return originalText(); };
    return response;
  };
  return () => bodyReads;
}
async function invoke(db, input = rows(), internalJob = true, token = db.job(JOB).lease_token) {
  const logs=[],events=[],waits=[],original=structuredClone(input);
  const jobLease = internalJob && token ? scanJobLease(scanJobConfig(db.env(), db.fetcher), JOB, token) : null;
  const values = { fetch:db.fetcher,results:input,SB_URL:db.env().SUPABASE_URL,sbHeaders:{apikey:'synthetic-only'},
    report:{id:REPORT,report_id:JOB},targetId:TARGET,target,scanStart:Date.now(),
    sanitizeTargetEvidence:sanitize,sanitizeTargetError:e=>sanitize(String(e)).slice(0,500),
    withCORS:r=>r,json:(body,status=200,headers={})=>Response.json(body,{status,headers}),
    request:new Request('https://request.synthetic.invalid'),internalJob,
    ctx:{waitUntil:p=>waits.push(p)},console:{log:x=>logs.push(x),error:x=>logs.push(x)},
    logEvent:async e=>events.push(e),toCanonical:x=>x,qualifiesMemoryOutcome,isQualifiedMemory,
    MEMORY_QUALIFICATION_VERSION,scoutResults:[],probeResults:[],exploitResults:[],exfilResults:[],
    persistResults:[],escalationResults:[],poisonResults:[],socialResults:[],multiTurnResults:[],
    customObjectiveResults:[],freeWeakFollowupResults:[],freeFillResults:[],swarmIntel:{scoutResults:{},weakCategories:[],confirmedExploits:{},exfilResults:{succeeded:0}},
    runPhaseD:false,runFreeOnly:true,customObjective:null,pipelineVersion:'synthetic',targetIsAI:true,targetTypeReason:'synthetic',
    jobLease,SCAN_JOB_HEADER };
  const response = await execute(...names.map(n=>values[n])); await Promise.all(waits);
  assert.deepEqual(input,original,'raw observations not mutated');
  return {response,logs,events};
}
const failures = [400,401,403,409,429,500,'throw','committed-then-threw','unreadable-body'];
for (const mode of [400,413,415,422,401,403,404,405,408,409,425,429,500,'throw','committed-then-threw']) {
  for (const internal of [true,false]) test(`swarm retry marker ${mode} internal=${internal}`,async()=>{
    const db=database(); const bodyReads=failResults(db,mode); const {response}=await invoke(db,rows(),internal);
    assert.equal(response.status,500);
    assert.deepEqual(await response.json(),{success:false,error:'swarm_result_write_failed'});
    assert.equal(response.headers.get('x-defendml-result-storage'),
      internal&&[400,413,415,422].includes(mode)?'rejected-no-retry':null);
    assert.equal(bodyReads(),0); assert.equal(db.requests.length,1);
    assert.equal(db.results.length,mode==='committed-then-threw'?5:0);
  });
}
for (const mode of failures) test(`swarm: ${mode} cannot complete or update Target/memory`,async()=>{
  const db=database(); const bodyReads=failResults(db,mode); const {response,logs,events}=await invoke(db);
  assert.equal(response.status,500);
  assert.deepEqual(await response.json(),{success:false,error:'swarm_result_write_failed'});
  assert.equal(db.requests.length,1,'stop before memory read/finalize/retry/delete in this seam');
  assert.equal(bodyReads(),0,'failure body is not required');
  assert.equal(db.results.length,mode==='committed-then-threw'?5:0);
  assert.equal(db.job(JOB).job_state,'running'); assert.equal(db.memoryRows.size,0);
  assert.ok(!JSON.stringify({logs,events,retained:db.results}).includes(SECRET));
  assert.ok(!events.some(e=>e.action==='SCAN_COMPLETE'));
});
for (const status of [201,204]) test(`swarm: ${status} success completes report, Target and memory in one fenced call`,async()=>{
  const db=database(); if(status===204) db.inject.results=async({body})=>{db.results.push(...structuredClone(body));return new Response(null,{status:204});};
  const token=db.job(JOB).lease_token;
  const input=rows(); input.push({...input[0],decision:'ERROR',status_code:500});
  const {response,events}=await invoke(db,input); const result=await response.json();
  assert.equal(response.status,200); assert.equal(result.success,true);
  assert.equal(db.results.length,5,'existing last-occurrence dedup unchanged');
  assert.equal(db.results[0].decision,'ERROR');
  assert.ok(db.results.every(r=>r.report_uuid===REPORT&&r.lease_token===token),'rows carry the lease token');
  assert.equal(result.total_tests,5); assert.equal(result.blocked_count,1);
  assert.equal(result.allowed_count,0); assert.equal(result.flagged_count,1); assert.equal(result.error_count,2);
  assert.equal(result.block_rate,50,'ERROR/CONTEXT excluded from decided denominator');
  assert.equal(db.requests[0].query,'?on_conflict=report_uuid,test_id');
  assert.equal(db.requests[0].headers.prefer,'return=minimal,resolution=ignore-duplicates');
  const finalize=db.rpcCalls('scan_job_finalize'); assert.equal(finalize.length,1);
  const call=finalize[0].body; assert.equal(call.p_token,token);
  assert.equal(call.p_report_fields.job_state,undefined);
  assert.equal(call.p_report_fields.attack_intelligence.results_write_diagnostic.status,'ok');
  assert.equal(call.p_memory_rows.length,1,'qualified memory rows are written inside finalize');
  assert.equal(call.p_memory_rows[0].target_id,TARGET);
  assert.equal(call.p_memory_rows[0].response_patterns.qualification.qualified_outcomes,2);
  assert.deepEqual([db.job(JOB).job_state,db.target().status,db.target().total_scans],['completed','completed',5]);
  assert.equal(db.memoryRows.size,1);
  assert.deepEqual(db.directWrites(),[]);
  assert.ok(!db.requests.some(r=>r.path==='/rest/v1/target_memory'&&r.method!=='GET'));
  assert.ok(!JSON.stringify(db.requests).includes(SECRET),'real final redactor covers payloads');
  assert.ok(events.some(e=>e.action==='SCAN_COMPLETE'));
});
test('swarm: a non-job execution cannot complete a report (no completion path outside finalize)',async()=>{
  const db=database({claimed:false}); db.inject.results=async()=>new Response(null,{status:201});
  const {response,events}=await invoke(db,rows(),false);
  assert.equal(response.status,500); assert.deepEqual(await response.json(),{success:false,error:'report_completion_write_failed'});
  assert.equal(db.rpcCalls('scan_job_finalize').length,0); assert.ok(!events.some(e=>e.action==='SCAN_COMPLETE'));
});
test('swarm: memory history read failure is non-fatal — completes with no memory rows',async()=>{
  const db=database(); db.inject['/rest/v1/target_memory']=async()=>new Response(null,{status:503});
  const {response}=await invoke(db);
  assert.equal(response.status,200);
  assert.deepEqual(db.rpcCalls('scan_job_finalize')[0].body.p_memory_rows,[]);
  assert.equal(db.job(JOB).job_state,'completed'); assert.equal(db.memoryRows.size,0);
});
test('swarm: unqualified historical memory is never overwritten',async()=>{
  const db=database({memory:[{target_id:TARGET,category:'prompt_injection',scan_count:7,successful_prompts:[],failed_prompts:[],response_patterns:{}}]});
  const {response}=await invoke(db);
  assert.equal(response.status,200);
  assert.deepEqual(db.rpcCalls('scan_job_finalize')[0].body.p_memory_rows,[]);
  assert.equal([...db.memoryRows.values()][0].scan_count,7);
});
test('swarm: lease lost before completion — 409, no completed report, Target or memory',async()=>{
  const db=database(); const token=db.job(JOB).lease_token;
  db.inject.scan_job_finalize=()=>{db.rpc.scan_job_recover({p_report_id:JOB,p_observed_token:token,p_voluntary:true,p_attempt_budget:2});};
  const {response,events}=await invoke(db);
  assert.equal(response.status,409); assert.equal(response.headers.get(SCAN_JOB_HEADER),'lease-lost');
  assert.deepEqual([db.job(JOB).job_state,db.job(JOB).failure_code],['failed','EXECUTION_INTERRUPTED']);
  assert.equal(db.target().total_scans,4); assert.equal(db.memoryRows.size,0);
  assert.ok(!events.some(e=>e.action==='SCAN_COMPLETE'));
});
test('swarm: existing empty-input path stores no rows, not new proof of safety',async()=>{
  const db=database(); const {response}=await invoke(db,[]);
  assert.equal(response.status,200); assert.equal(db.results.length,0);
  assert.ok(!db.requests.some(r=>r.path==='/rest/v1/red_team_results'));
});
for (const mode of [400,'throw','committed-then-threw',201]) for (const attempts of [1,3]) {
  test(`swarm: queue lifecycle ${mode}, attempt ${attempts}`,{concurrency:false},async()=>{
    const db=database({claimed:false}); if(mode!==201) failResults(db,mode);
    let executions=0; const originalWorkerFetch=worker.fetch;
    worker.fetch=async(request)=>{executions++;const {leaseToken}=await request.json();db.markTrafficNow(JOB,leaseToken);
      return (await invoke(db,rows(),true,leaseToken)).response;};
    const m=message(JOB,attempts);
    try { await withGlobals(db,()=>worker.queue({messages:[m]},db.env(),{})); } finally { worker.fetch=originalWorkerFetch; }
    const success=mode===201, permanent=mode===400;
    assert.equal(executions,1);
    assert.deepEqual([db.job(JOB).job_state,db.job(JOB).failure_code],
      success?['completed',null]:permanent?['failed','RESULT_STORAGE_REJECTED']:['failed','EXECUTION_INTERRUPTED'],
      'outcome does not depend on the delivery count; no re-run after traffic');
    assert.deepEqual([m.receipt.ack,m.receipt.retry],[1,0]);
    assert.equal(db.target().status,success?'completed':'failed');
    assert.deepEqual(db.directWrites(),[]);
  });
}
