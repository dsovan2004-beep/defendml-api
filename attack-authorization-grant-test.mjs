import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

const worker = await readFile(new URL('./worker.js', import.meta.url), 'utf8');
const dispatch = worker.slice(worker.indexOf('DURABLE SCAN DISPATCH'), worker.indexOf('RED TEAM EXECUTE'));
assert.match(dispatch, /body\.grant_id/);
assert.match(dispatch, /consume_attack_authorization_grant/);
assert.match(dispatch, /p_user_id: auth\.user\.id/);
assert.match(dispatch, /p_organization_id: target\.organization_id/);
assert.match(dispatch, /p_target_id: target\.id/);
assert.match(dispatch, /authorization_grant_invalid/);
assert.doesNotMatch(dispatch, /authorization_confirmed/);
assert.match(worker, /verified_authorization_grant_required/);
// The queue message carries only the job ID; the send now lives in scan-job-lease.mjs and
// happens only after the grant is consumed and the job is admitted (queue recovery step 1).
const lease = await readFile(new URL('./scan-job-lease.mjs', import.meta.url), 'utf8');
assert.match(lease, /queue\.send\(buildScanJobMessage\(reportId\)\)/);
assert.match(dispatch, /sendScanJob\(jobCfg, env\.SCAN_JOBS, jobId, 0\)/);
assert.ok(dispatch.indexOf('consume_attack_authorization_grant') < dispatch.indexOf('admitScanJob('), 'grant consumed before admission');
assert.ok(dispatch.indexOf('admitScanJob(') < dispatch.indexOf('sendScanJob('), 'admission before enqueue');
console.log('worker authorization boundary: PASS');
