export const displayStatus = value => ({ PENDING: 'Needs your decision', APPROVED: 'Approved, ready to apply', EXECUTED: 'Execution recorded', BLOCK_APPLIED: 'IP blocked', REJECTED: 'Rejected', EXPIRED: 'Expired', FAILED: 'Action failed', UNBLOCKED: 'Unblocked', BLOCK_SIMULATED: 'Simulation only', NOT_BLOCKED: 'Not blocked', VERIFYING: 'Verification pending', UNBLOCK_VERIFYING: 'Unblock verification pending', UNKNOWN: 'Not verified' })[value] || value || 'Not reported'
export const reinvestigationUrl = row => `/ai-operations?incident_id=${row.incident_id}&asset_id=${encodeURIComponent(row.asset_id)}`
export function workflowMessage({ id, status, investigation_status, analysis, policy_action, enforcement, execution, freshness, expires_at } = {}) {
  if (enforcement?.status === 'UNBLOCKED' && !['PENDING','APPROVED','REJECTED'].includes(status)) return 'This IP has been unblocked.'
  if (enforcement?.enforced === true) return enforcement.execution?.approval_id && enforcement.execution.approval_id !== id ? 'This target is already blocked by another response. This request did not apply that block; review the current block record.' : 'The approved block has been applied.'
  if (enforcement?.status === 'BLOCK_SIMULATED') return 'A simulated block is recorded. No real application block was applied.'
  if (['VERIFYING', 'UNBLOCK_VERIFYING'].includes(enforcement?.status) || execution?.status === 'VERIFYING') return 'Application verification is in progress. A successful outcome is not yet confirmed.'
  if (status === 'REJECTED') return 'Request rejected. No block is authorized by this request.'
  if (status === 'EXPIRED' || freshness?.expired || (['PENDING', 'APPROVED'].includes(status) && expires_at && Date.parse(expires_at) <= Date.now())) return 'This approval expired and cannot be applied. Start a new investigation using the latest evidence.'
  if (freshness && (!freshness.evidence_matches || !freshness.asset_matches)) return 'New security evidence or authorization changes require a new investigation.'
  if (execution?.status === 'FAILED') return 'Approval was saved, but the application could not confirm enforcement. No successful block was recorded.'
  if (status === 'EXECUTED') return enforcement?.status === 'EXPIRED' ? 'The recorded block expired. A new response requires a fresh investigation and approval.' : 'Execution was already recorded. Review the current enforcement state and receipt; do not approve this request again.'
  if (status === 'APPROVED') return 'The request was approved, but the IP is not blocked yet.'
  if (status === 'PENDING' || policy_action === 'REQUEST_BLOCK') return 'A block is recommended and requires analyst approval.'
  if (['PENDING', 'RUNNING'].includes(investigation_status)) return 'AI investigation is in progress.'
  if (investigation_status === 'FAILED') return 'The investigation could not complete. Review the technical error and available retry options.'
  if (analysis?.recommended_action === 'MONITOR') return 'The AI recommends monitoring. No analyst action is required.'
  if (policy_action === 'ALERT' && analysis?.recommended_action === 'REQUEST_BLOCK') return 'The AI proposed a block, but deterministic policy did not permit it. Review the safeguards; no block has been requested.'
  if (analysis?.recommended_action === 'ALERT' || policy_action === 'ALERT') return 'The AI recommends alerting the analyst. No block has been requested.'
  return 'No response decision is recorded yet. Review the investigation status.'
}
export function responseError(error) {
  const message = error?.message || String(error || '')
  if ([401, 403].includes(error?.status) && /session|csrf|authentication/i.test(message + ' ' + error?.code)) return { kind: 'session', message: 'Your secure session expired. Sign in again to continue.' }
  if (/asset.*(not.*authorized|scope.*not.*authorized)|ASSET_DENIED/i.test(message + ' ' + error?.code)) return { kind: 'asset', message: 'You are not authorized to manage responses for this protected asset.' }
  if (/expir/i.test(message)) return { kind: 'expired', message: 'This approval expired and cannot be applied. Start a new investigation using the latest evidence.' }
  if (/stale|security evidence changed|Incident changed/i.test(message)) return { kind: 'stale', message: 'New security evidence was received after this request was created. Review the latest investigation before making another decision.' }
  if (/explicit asset|unique authorized asset/i.test(message)) return { kind: 'asset-selection', message: 'Select the protected asset before starting the investigation.' }
  if (error?.status === 502) return { kind: 'enforcement', message: 'The application did not confirm the requested enforcement change. Review the stored outcome before retrying.' }
  return { kind: 'other', message }
}

export function workflowProgress(row = {}, investigation, decision) {
  const incident = row.incident || investigation?.state?.incident || {}, analysis = row.analysis || decision?.result?.analysis
  const provider = row.reasoning_provider || decision?.result?.reasoning_provider || investigation?.state?.reasoning_provider
  const status = row.effective_status || (['PENDING','APPROVED'].includes(row.status) && row.expires_at && Date.parse(row.expires_at) <= Date.now() ? 'EXPIRED' : row.status)
  const approved = ['APPROVED','EXECUTED'].includes(status) || (status === 'EXPIRED' && Boolean(row.decided_at && row.actor))
  const reviewed = Boolean(analysis && provider?.name && !['deterministic_evidence_guard','controlled_guard_fixture_reusing_captured_assessment'].includes(provider.name))
  const enforcement = row.enforcement, applied = Boolean(row.id && enforcement?.enforced === true && (enforcement.execution?.approval_id || enforcement.record?.approval_id) === row.id)
  const steps = [
    ['Threat detected',Boolean(incident.detection_ids?.length || investigation?.state?.evidence?.length),'Stored detection references'],
    ['Incident created',Boolean(row.incident_id || investigation?.incident_id),'Stored incident'],
    ['AI reviewed',reviewed,reviewed ? 'Assessment recorded' : analysis ? 'No new model review confirmed' : 'Awaiting assessment'],
    ['Analyst decision',approved || status === 'REJECTED',status === 'REJECTED' ? 'Rejected' : status === 'EXPIRED' ? 'Request expired' : approved ? 'Decision recorded' : analysis && row.policy_action !== 'REQUEST_BLOCK' ? 'No response requested' : 'Awaiting decision'],
    ['Approval saved',approved,approved ? 'Authorization recorded' : 'Not approved'],
    ['Block applied',applied,applied ? 'Application verified' : enforcement?.status === 'UNBLOCKED' ? 'Unblocked' : enforcement?.status === 'BLOCK_SIMULATED' ? 'Simulation only' : 'Not verified'],
  ]
  const current = applied || ['BLOCK_SIMULATED','UNBLOCKED'].includes(enforcement?.status) && status === 'EXECUTED' ? 5 : status === 'APPROVED' ? 5 : status === 'REJECTED' ? 3 : status === 'EXPIRED' ? approved ? 4 : 3 : status === 'PENDING' ? 3 : analysis && row.policy_action !== 'REQUEST_BLOCK' ? 2 : steps.findIndex(item => !item[1])
  return { steps,current }
}
