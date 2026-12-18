import test from 'node:test'
import assert from 'node:assert/strict'
import { displayStatus, workflowMessage, responseError, reinvestigationUrl, workflowProgress } from '../src/services/responseWorkflow.js'
test('approval never claims verified enforcement; simulation remains separate', () => {
  assert.match(workflowMessage({ status:'APPROVED' }),/not blocked yet/)
  assert.match(workflowMessage({ status:'EXECUTED',enforcement:{ status:'BLOCK_SIMULATED' } }),/No real application block/)
  assert.match(workflowMessage({ enforcement:{ status:'BLOCK_APPLIED',enforced:true } }),/block has been applied/)
  assert.match(workflowMessage({ enforcement:{ status:'UNBLOCKED',enforced:false } }),/unblocked/)
  assert.match(workflowMessage({ execution:{ status:'VERIFYING' } }),/not yet confirmed/)
})
test('policy refusal and missing model output remain distinct', () => {
  assert.match(workflowMessage({ analysis:{ recommended_action:'REQUEST_BLOCK' },policy_action:'ALERT' }),/policy did not permit/)
  assert.match(workflowMessage({ investigation_status:'RUNNING' }),/in progress/)
  assert.match(workflowMessage({ analysis:{ recommended_action:'MONITOR' } }),/No analyst action/)
  assert.match(workflowMessage({ status:'REJECTED' }),/No block is authorized/)
})
test('expiry, staleness and failed enforcement produce honest next actions', () => {
  assert.match(workflowMessage({ status:'APPROVED',freshness:{ expired:true } }),/expired/)
  assert.match(workflowMessage({ freshness:{ evidence_matches:false,asset_matches:true } }),/new investigation/)
  assert.match(workflowMessage({ execution:{ status:'FAILED' } }),/No successful block/)
  assert.equal(displayStatus('EXECUTED'),'Execution recorded')
})
test('primary errors are readable and technical error values are not mutated', () => {
  for (const [error,kind] of [[{ status:403,code:'CSRF_DENIED',message:'Valid CSRF token required.' },'session'],[{ status:401,message:'Analyst authentication required.' },'session'],[{ status:403,code:'ASSET_DENIED',message:'Asset scope is not authorized.' },'asset'],[{ message:'Approval is stale: security evidence changed.' },'stale'],[{ message:'Approval is expired.' },'expired'],[{ status:502,message:'Adapter failed.' },'enforcement'],[{ message:'Select an explicit asset: incident evidence has no unique authorized asset scope.' },'asset-selection']]) {
    const before = JSON.stringify(error); assert.equal(responseError(error).kind,kind); assert.equal(JSON.stringify(error),before)
  }
})
test('manual reinvestigation always retains recorded incident and asset scope', () => {
  assert.equal(reinvestigationUrl({ incident_id:32,asset_id:'paynova' }),'/ai-operations?incident_id=32&asset_id=paynova')
})

test('completed execution never reappears as needing analyst approval', () => {
  assert.match(workflowMessage({ status:'EXECUTED',policy_action:'REQUEST_BLOCK',enforcement:{ status:'EXPIRED' } }),/block expired/)
  assert.doesNotMatch(workflowMessage({ status:'EXECUTED',policy_action:'REQUEST_BLOCK',enforcement:{ status:'NOT_BLOCKED' } }),/requires analyst approval/)
})

test('progress stops at terminal decisions and does not invent an AI review', () => {
  const rejected = workflowProgress({ status:'REJECTED',analysis:{ recommended_action:'ALERT' },reasoning_provider:{ name:'groq' } })
  assert.equal(rejected.current,3); assert.equal(rejected.steps[4][1],false)
  const guarded = workflowProgress({ analysis:{ recommended_action:'ALERT' },policy_action:'ALERT',reasoning_provider:{ name:'deterministic_evidence_guard' } })
  assert.equal(guarded.steps[2][1],false); assert.equal(guarded.current,2)
  const expired = workflowProgress({ status:'APPROVED',effective_status:'EXPIRED',actor:'analyst',decided_at:'stored' })
  assert.equal(expired.current,4); assert.equal(expired.steps[5][1],false)
  const waiting = workflowProgress({ status:'APPROVED',reasoning_provider:{ name:'groq' } })
  assert.equal(waiting.current,5); assert.equal(waiting.steps[5][1],false)
})

test('a different response blocking the same target does not mark this request applied', () => {
  const row = { id:'own-request',status:'PENDING',enforcement:{ enforced:true,status:'BLOCK_APPLIED',execution:{ approval_id:'different-request' } } }
  assert.match(workflowMessage(row),/another response/)
  const progress = workflowProgress(row)
  assert.equal(progress.steps[4][1],false); assert.equal(progress.steps[5][1],false); assert.equal(progress.current,3)
})
