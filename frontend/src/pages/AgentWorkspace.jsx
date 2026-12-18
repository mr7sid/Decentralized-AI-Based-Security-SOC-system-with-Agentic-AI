import { WorkflowResourceState, ActionFeedback, TechnicalData } from '../components/ResponsePrimitives'
import AgentInvestigation from './AgentInvestigation'
import ResponseRequests from './ResponseRequests'
import ApprovalEvidence from '../components/ApprovalEvidence'
import { useAnalyst } from '../hooks/useAnalyst'
import { useCallback, useState } from 'react'
import { Link, useNavigate, useParams, useSearchParams } from 'react-router-dom'
import { FileSearch, LockKeyhole, RefreshCw, ShieldCheck } from 'lucide-react'
import { Badge, Button, Card, DataTable, EmptyState, ErrorState, Pagination, Select } from '../components/ui'
import { PageHeading } from '../components/IncidentControls'
import useReadOnlyResource from '../hooks/useReadOnlyResource'
import { pktTimestamp } from '../services/incidents'
import { agent } from '../services/agent'
import '../styles/incidents.css'
import '../styles/operations.css'
import '../styles/agent.css'
import '../styles/response-workflow.css'
import useAction from '../hooks/useAgentAction'
import BlockManagement from './BlockManagement'

const has = (user, role) => user.roles.includes('admin') || user.roles.includes(role)
const badge = status => <Badge tone={['FAILED', 'REJECTED'].includes(status) ? 'critical' : ['PENDING', 'WAITING_APPROVAL', 'VERIFYING', 'UNBLOCK_VERIFYING', 'EXPIRED'].includes(status) ? 'warning' : ['APPROVED', 'RUNNING'].includes(status) ? 'accent' : status === 'EXECUTED' ? 'success' : 'neutral'}>{status}</Badge>
const at = value => <span className="mono">{pktTimestamp(value)}</span>
export default function AgentWorkspace({ approval = false, blockManagement = false }) {
  const { resource, user } = useAnalyst()
  const action = useAction()
  const [username, setUsername] = useState(''), [password, setPassword] = useState('')
  const [pageParams] = useSearchParams()
  const title = blockManagement ? 'Blocked IPs' : approval ? pageParams.get('records') === 'audit' ? 'Audit History' : 'Response Requests' : 'AI Investigations'
  return <div className="page incident-page agent-page"><PageHeading title={title} description={blockManagement ? 'Review asset-scoped blocks and verify authorized removal.' : approval ? 'Authorize scoped responses and inspect their recorded outcomes.' : 'Investigate stored evidence with policy-governed agent reasoning.'}  />
    <WorkflowResourceState resource={resource}>
      {resource.data && (!resource.data.status.enabled || !resource.data.status.authentication_configured) ? <Card><EmptyState icon={LockKeyhole} title="Agent backend unavailable" description={resource.data.status.reason || 'Agent integration or analyst authentication is not configured. Privileged endpoints are disabled. Configure the authorized test database, analyst credentials and protected assets before use.'} action={<Button onClick={resource.refresh}>Check configuration again</Button>} /></Card>
        : resource.data && !user?.authenticated ? <Card title="Analyst sign in" subtitle="Authenticated, explicitly scoped access is required."><form className="agent-login" onSubmit={event => { event.preventDefault(); action.run(signal => agent.login({ username, password }, signal), () => { setPassword(''); resource.refresh() }) }}><label>Analyst username<input autoComplete="username" required maxLength={100} value={username} onChange={event => setUsername(event.target.value)} /></label><label>Password<input type="password" autoComplete="current-password" required maxLength={512} value={password} onChange={event => setPassword(event.target.value)} /></label>{action.error && <p role="alert">{action.error}</p>}<Button type="submit" variant="primary" disabled={action.busy}>Sign in</Button><p>No agent action is authorized by signing in. New blocks require a separate analyst approval and scoped execution.</p></form></Card>
          : user?.authenticated ? blockManagement ? <BlockManagement user={user} /> : approval ? pageParams.get('records') && pageParams.get('records') !== 'approvals' ? <ApprovalCenter user={user} /> : <ResponseRequests user={user} /> : <InvestigationWorkspace user={user} /> : null}
    </WorkflowResourceState>
  </div>
}

function InvestigationWorkspace({ user }) {
  const { investigationId } = useParams()
  if (investigationId) return <AgentInvestigation id={investigationId} user={user} />
  return <InvestigationList user={user} />
}
function InvestigationList({ user }) {
  const navigate = useNavigate()
  const [queryParams] = useSearchParams()
  const [asset, setAsset] = useState(() => user.assets.some(item => item.id === queryParams.get('asset_id')) ? queryParams.get('asset_id') : user.assets.length === 1 ? user.assets[0].id : ''), [incident, setIncident] = useState(queryParams.get('incident_id') || ''), [page, setPage] = useState(1)
  const [ids, setIds] = useState(''), [attested, setAttested] = useState(false)
  const action = useAction()
  const loader = useCallback(signal => agent.list('investigations', { asset_id: asset, page, page_size: 25 }, signal), [asset, page])
  const resource = useReadOnlyResource(loader, `${asset}:${page}`, { interval: 5000 })
  const assetInfo = user.assets.find(item => item.id === asset)
  return <><Card title="Agent investigations" subtitle="Queued work runs in a separate bounded worker. Refresh every 5 seconds while visible."><form className="agent-controls" onSubmit={event => { event.preventDefault(); action.run(signal => agent.start({ incident_id: Number(incident), ...(asset ? { asset_id: asset } : {}) }, user.csrf_token, signal), result => { resource.invalidate(); navigate(`/ai-operations/${result.data.id}`) }) }}><Select label="Investigation asset" value={asset} onChange={event => { setAsset(event.target.value); setPage(1) }}><option value="">Resolve from incident evidence</option>{user.assets.map(item => <option key={item.id}>{item.id}</option>)}</Select><label>Stored incident ID<input type="number" min="1" max="2147483647" required value={incident} onChange={event => setIncident(event.target.value)} /></label><Button type="submit" variant="primary" disabled={action.busy || !has(user, 'investigator') || (asset ? !assetInfo?.authorized : !user.assets.some(item => item.authorized))}>Queue investigation</Button><Button type="button" disabled={resource.loading} icon={RefreshCw} onClick={resource.refresh}>Refresh investigations</Button></form>
    <ActionFeedback action={action} />
    <WorkflowResourceState resource={resource}><DataTable columns={[{ key: 'incident_id', label: 'Incident', render: (value, row) => <Link className="text-link" to={`/ai-operations/${row.id}`}>INC-{value}<FileSearch size={14} /></Link> }, { key: 'asset_id', label: 'Authorized asset', mono: true }, { key: 'status', label: 'Investigation state', render: badge }, { key: 'attempts', label: 'Worker attempts', mono: true }, { key: 'created_at', label: 'Queued · PKT', render: at }]} rows={resource.data?.data.items || []} empty={<EmptyState icon={FileSearch} title="No stored investigations" description="Choose an authorized asset and queue an existing incident. No synthetic decisions are generated." />} /></WorkflowResourceState><Pagination {...pagination(resource)} onPageChange={setPage} /></Card>
    {has(user, 'collector') && <Card title="Attribute evidence to an authorized event source" subtitle="Explicit operator attestation; IP similarity does not establish asset ownership."><form className="agent-controls" onSubmit={event => { event.preventDefault(); action.run(signal => agent.bind(asset, { detection_ids: ids.split(',').map(value => Number(value.trim())), attest_source_ownership: attested }, user.csrf_token, signal), () => { setIds(''); setAttested(false); resource.refresh() }) }}><label>Detection IDs · comma separated<input required pattern="[0-9, ]+" value={ids} onChange={event => setIds(event.target.value)} placeholder="Existing record IDs only" /></label><label className="agent-confirm"><input type="checkbox" required checked={attested} onChange={event => setAttested(event.target.checked)} />I confirm these records came from {assetInfo?.event_source} for asset {asset}.</label><Button type="submit" disabled={action.busy || !assetInfo?.authorized}>Attest evidence scope</Button></form></Card>}
    <p className="agent-notice">Automatic investigation is separately configured and disabled by default. Agent recommendations never approve or execute themselves.</p></>
}
function pagination(resource) {
  const meta = resource.data?.meta?.pagination
  return { page: meta?.page, pageSize: meta?.page_size, total: meta?.total_items ?? null }
}
function ApprovalCenter({ user }) {
  const [routeParams, setRouteParams] = useSearchParams()
  const initialKind = ['approvals', 'executions', 'blocks', 'audit'].includes(routeParams.get('records')) ? routeParams.get('records') : 'approvals'
  const [kind, setKind] = useState(initialKind), [page, setPage] = useState(1), [status, setStatus] = useState(routeParams.get('status') || (initialKind === 'approvals' ? 'PENDING' : '')), [asset, setAsset] = useState(''), [selected, setSelected] = useState(null)
  const [reason, setReason] = useState(''), [confirmed, setConfirmed] = useState(false), action = useAction()
  const loader = useCallback(signal => agent.list(kind, { page, page_size: 25, status: kind === 'audit' ? '' : status, asset_id: asset }, signal), [kind, page, status, asset])
  const resource = useReadOnlyResource(loader, `${kind}:${page}:${status}:${asset}`, { interval: 5000 })
  const items = resource.data?.data.items || [], selectedRow = items.find(item => item.id === selected)
  const adapter = selectedRow && user.assets.find(item => item.id === selectedRow.asset_id)?.adapter
  const switchKind = value => { if (value === 'approvals') { setRouteParams({ records:'approvals' }); return } setKind(value); setStatus(value === 'approvals' ? 'PENDING' : ''); setPage(1); setSelected(null); setReason(''); setConfirmed(false) }
  const columns = kind === 'audit' ? [{ key: 'event', label: 'Recorded action' }, { key: 'actor', label: 'Actor' }, { key: 'asset_id', label: 'Asset', mono: true }, { key:'technical',label:'Complete audit event',render:(_,row) => <TechnicalData value={row} label={row.event} /> }, { key: 'created_at', label: 'Recorded · PKT', render: at }]
    : [{ key: 'id', label: 'Record', render: (value, row) => <button className="text-link agent-record" onClick={() => { setSelected(value); setReason(''); setConfirmed(false) }}>{value.slice(0, 8)}{row.incident_id && <span> · INC-{row.incident_id}</span>}</button> }, { key: 'asset_id', label: 'Authorized asset', mono: true }, { key: 'target_ip', label: 'Target IP', mono: true }, { key: 'status', label: 'Stored state', render: badge }, ...(kind === 'blocks' ? [{ key: 'effective_active', label: 'Effective at check', render: value => value === true ? <Badge tone="success">Active</Badge> : value === false ? <Badge>Inactive</Badge> : 'Not reported' }] : []), ...(kind === 'executions' ? [{ key: 'adapter', label: 'Adapter' }, { key: 'detail', label: 'Outcome', render: value => value?.lifecycle_status === 'UNBLOCKED' ? 'Unblocked; historical execution receipt' : value?.lifecycle_status === 'EXPIRED' ? 'Expired; historical execution receipt' : ['VERIFYING','UNBLOCK_VERIFYING'].includes(value?.lifecycle_status) ? 'Application verification pending' : value?.simulated ? 'Simulation only · no real enforcement' : value?.enforced ? 'Application enforcement verified at execution; view current block record' : 'Enforcement not verified' }] : []), { key: kind === 'blocks' ? 'expires_at' : 'created_at', label: kind === 'blocks' ? 'Block expiry · PKT' : 'Created · PKT', render: at }]
  const act = name => action.run(signal => kind === 'blocks' ? agent.revoke(selectedRow.id, reason, user.csrf_token, signal) : agent.decide(selectedRow.id, name, reason, user.csrf_token, signal), () => { setSelected(null); setReason(''); setConfirmed(false); resource.refresh() })
  return <div className={`response-workspace ${selectedRow ? "has-selection" : ""}`}><Card className="response-register" title={kind === 'audit' ? 'Recorded audit trail' : 'Human response authorization'} subtitle="Recommended, approved, executed, failed and simulated states remain distinct."><div className="agent-controls"><Select label="Agent response records" value={kind} onChange={event => switchKind(event.target.value)}><option value="approvals">Approval requests</option><option value="executions">Execution receipts</option><option value="blocks">Application blocklist</option><option value="audit">Audit events</option></Select><Select label="Response asset" value={asset} onChange={event => { setAsset(event.target.value); setPage(1); setSelected(null) }}><option value="">All authorized assets</option>{user.assets.map(item => <option key={item.id}>{item.id}</option>)}</Select>{kind !== 'audit' && <Select label="Response status" value={status} onChange={event => { setStatus(event.target.value); setPage(1); setSelected(null) }}><option value="">All stored states</option>{(kind === 'approvals' ? ['PENDING', 'APPROVED', 'REJECTED', 'EXPIRED', 'EXECUTED'] : kind === 'executions' ? ['SIMULATED', 'VERIFYING', 'EXECUTED', 'FAILED'] : ['ACTIVE', 'EXPIRED', 'REVOKED']).map(value => <option key={value}>{value}</option>)}</Select>}<Button disabled={resource.loading} onClick={resource.refresh} icon={RefreshCw}>Refresh response records</Button></div><WorkflowResourceState resource={resource}><DataTable columns={columns} rows={items} empty={<EmptyState icon={ShieldCheck} title="No matching response records" description="Only persisted records within your authorized asset scope are shown." />} /></WorkflowResourceState><Pagination {...pagination(resource)} onPageChange={setPage} /></Card>
    {action.error && <ErrorState message={action.error} />}
    {selectedRow && kind !== 'audit' && <Card className="response-selection" title="Selected response record" action={badge(selectedRow.status)}><div className="agent-detail"><TechnicalData value={selectedRow} label="Complete selected record" /><p className="mono">{selectedRow.id}</p><p>Asset {selectedRow.asset_id} · Target <span className="mono">{selectedRow.target_ip}</span></p>{selectedRow.reason && <p>{selectedRow.reason}</p>}{selectedRow.actor && <p>Decided by {selectedRow.actor} · {pktTimestamp(selectedRow.decided_at)}</p>}{selectedRow.expires_at && <p>Expires {pktTimestamp(selectedRow.expires_at)}</p>}{kind === 'executions' && <Link className="text-link" to={`/blocks/${selectedRow.id}`}>Open block lifecycle</Link>}{selectedRow.investigation_id && <ApprovalEvidence id={selectedRow.investigation_id} />}
      {((kind === 'approvals' && ['PENDING', 'APPROVED'].includes(selectedRow.status)) || (kind === 'blocks' && selectedRow.status === 'ACTIVE')) && <div className="agent-response-actions"><label>Analyst reason<textarea maxLength={2000} value={reason} onChange={event => setReason(event.target.value)} /></label>
        {kind === 'approvals' && selectedRow.status === 'PENDING' && <div className="agent-summary"><Button disabled={action.busy || !reason.trim() || !has(user, 'approver')} onClick={() => act('approve')}>Approve Request</Button><Button disabled={action.busy || !reason.trim() || !has(user, 'approver')} onClick={() => act('reject')}>Reject Request</Button></div>}
        {kind === 'approvals' && selectedRow.status === 'APPROVED' && <><p>{adapter === 'simulation' ? 'This adapter records a simulation receipt. It does not enforce a real block.' : 'This applies a block only within the explicitly authorized local application asset.'}</p><label className="agent-confirm"><input type="checkbox" checked={confirmed} onChange={event => setConfirmed(event.target.checked)} />I confirm this approved target and asset scope.</label><Button variant="primary" disabled={action.busy || !confirmed || !has(user, 'enforcer')} onClick={() => act('execute')}>{adapter === 'simulation' ? 'Execute approved simulation' : 'Execute Approved Block'}</Button></>}
        {kind === 'blocks' && <label className="agent-confirm"><input type="checkbox" checked={confirmed} onChange={event => setConfirmed(event.target.checked)} />I confirm this IP and target asset.</label>}{kind === 'blocks' && <Button disabled={action.busy || !confirmed || !reason.trim() || !has(user, 'enforcer')} onClick={() => act('revoke')}>Revoke authorized block</Button>}
      </div>}</div></Card>}
  </div>
}
