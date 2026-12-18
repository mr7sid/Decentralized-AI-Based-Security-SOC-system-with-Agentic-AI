import { Link } from 'react-router-dom'
import { Badge, Button } from './ui'
import { ResourceState } from './IncidentControls'
import RecordFacts from './RecordFacts'
import { pktTimestamp } from '../services/incidents'
import { displayStatus, responseError, reinvestigationUrl, workflowProgress } from '../services/responseWorkflow'
import { useAnalyst } from '../hooks/useAnalyst'

export function TechnicalData({ value, label = 'Stored technical fields', open = false }) {
  if (value == null) return <p className="response-muted">Not recorded</p>
  if (typeof value !== 'object') return <span className="technical-value">{String(value)}</span>
  const entries = Object.entries(value)
  return <details className="technical-data" open={open || undefined}><summary>{label} <span>({entries.length})</span></summary>{entries.length ? <dl>{entries.map(([key, item]) => <div key={key}><dt>{Array.isArray(value) ? `Item ${Number(key) + 1}` : key.replaceAll('_', ' ')}</dt><dd>{typeof item === 'object' && item !== null ? <TechnicalData value={item} label={Array.isArray(item) ? 'All returned entries' : 'All recorded fields'} /> : item == null ? 'Not recorded' : String(item)}</dd></div>)}</dl> : <p>No entries recorded.</p>}</details>
}
export function ResponseBadge({ value }) {
  return <Badge tone={['FAILED','REJECTED'].includes(value) ? 'critical' : ['PENDING','EXPIRED','VERIFYING','UNBLOCK_VERIFYING','ACTIVE'].includes(value) ? 'warning' : ['BLOCK_APPLIED','UNBLOCKED'].includes(value) ? 'success' : ['APPROVED','BLOCK_SIMULATED'].includes(value) ? 'accent' : 'neutral'}>{displayStatus(value)}</Badge>
}
export function ActionFeedback({ action, row, success }) {
  const analyst = useAnalyst(), error = action.errorDetail || (action.error ? { message: action.error } : null)
  const explanation = error && responseError(error)
  return <>{success && <div className="response-feedback success" role="status">{success}</div>}{error && <div className="response-feedback failure" role="alert"><strong>{explanation.message}</strong>{['stale','expired'].includes(explanation.kind) && row && <Link className="text-link" to={reinvestigationUrl(row)}>Reinvestigate current evidence</Link>}{explanation.kind === 'session' && <button className="text-link" onClick={analyst.resource.invalidate}>Refresh secure session / sign in</button>}<TechnicalData label="Technical error details" value={{ message: error.message, code: error.code, http_status: error.status, response: error.result }} /></div>}</>
}
export function EnforcementFacts({ value, execution }) {
  if (!value) return <div className="enforcement-state"><ResponseBadge value="UNKNOWN" /><p>Current enforcement could not be read. An approval is not proof of blocking.</p></div>
  const receipt = value.execution || execution, detail = receipt?.detail || {}
  return <div className="enforcement-state"><div className="agent-summary"><ResponseBadge value={value.status} /><span>Current asset-scoped database state</span></div><RecordFacts items={[
    ['Protected asset', value.asset_id], ['Target IP', value.source_ip, true], ['Adapter', receipt?.adapter],
    ['Enforcement expiry - PKT', value.record?.expires_at ? pktTimestamp(value.record.expires_at) : 'Not recorded', true],
    ['Verified application response', value.verification?.http_status != null ? `HTTP ${value.verification.http_status}` : 'No HTTP verification recorded'],
    ['Checked - PKT', value.checked_at ? pktTimestamp(value.checked_at) : 'Not recorded', true],
  ]} /><p>{value.status === 'BLOCK_SIMULATED' ? 'Simulated state only. No real application or firewall change.' : value.enforced === true ? 'The stored application enforcement receipt is verified. This does not imply a SOC-wide firewall block.' : value.enforced === false ? 'No active real application block is recorded for this target.' : 'Enforcement is not confirmed. Do not treat this as a successful block.'}</p>{receipt?.id && <Link className="text-link" to={`/blocks/${receipt.id}`}>View Block Record</Link>}<TechnicalData value={{ materialized_state: value.record, execution: receipt, verification: value.verification, detail }} label="Complete enforcement records" /></div>
}
export function ResponseProgress({ row = {}, investigation, decision }) {
  const { steps,current } = workflowProgress(row,investigation,decision)
  return <ol className="response-progress" aria-label="Response workflow">{steps.map(([label, done, detail], index) => <li key={label} className={`${done ? 'complete' : ''} ${index === current ? 'current' : ''}`} aria-current={index === current ? 'step' : undefined}><span aria-hidden="true">{index + 1}</span><div><strong>{label}</strong><small>{detail}</small></div></li>)}</ol>
}

export function WorkflowResourceState({ resource, children }) {
  if (resource.error) return <div className="workflow-load-error"><ActionFeedback action={{ errorDetail:resource.error }} /><Button onClick={resource.invalidate || resource.refresh}>Retry reading stored state</Button></div>
  return <ResourceState resource={resource}>{children}</ResourceState>
}
