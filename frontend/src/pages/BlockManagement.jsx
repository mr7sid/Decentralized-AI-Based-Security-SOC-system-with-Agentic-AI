import { WorkflowResourceState, ActionFeedback, TechnicalData } from '../components/ResponsePrimitives'
import RecordFacts from '../components/RecordFacts'
import { pktInput, pktInputToUtc } from '../services/time'
import { useCallback, useRef, useState } from 'react'
import { Link, useParams, useSearchParams } from 'react-router-dom'
import { ArrowLeft, Ban, RefreshCw, ShieldCheck } from 'lucide-react'
import { Badge, Button, Card, DataTable, Dialog, EmptyState, Pagination, Select } from '../components/ui'
import useReadOnlyResource from '../hooks/useReadOnlyResource'
import useAgentAction from '../hooks/useAgentAction'
import { agent } from '../services/agent'
import { pktTimestamp } from '../services/incidents'

const permission = user => user.roles.includes('admin') || user.roles.includes('enforcer')
const at = value => value ? pktTimestamp(value) : 'Not recorded'
const status = value => <Badge tone={['ACTIVE', 'VERIFYING', 'UNBLOCK_VERIFYING'].includes(value) ? 'warning' : value === 'FAILED' ? 'critical' : value === 'UNBLOCKED' ? 'success' : 'neutral'}>{value}</Badge>
const mode = row => <Badge tone={row.simulated ? 'accent' : row.enforced ? 'warning' : 'neutral'}>{row.enforcement_status}</Badge>
const pagination = resource => ({ page: resource.data?.meta?.pagination?.page, pageSize: resource.data?.meta?.pagination?.page_size, total: resource.data?.meta?.pagination?.total_items ?? null })

export default function BlockManagement({ user }) {
  const { blockId } = useParams()
  return blockId ? <BlockDetail id={blockId} user={user} /> : <BlockList user={user} />
}

function BlockList({ user }) {
  const [params, setParams] = useSearchParams(), query = params.toString()
  const [search, setSearch] = useState(params.get('q') || '')
  const update = values => { const next = new URLSearchParams(params); Object.entries(values).forEach(([key, value]) => value ? next.set(key, value) : next.delete(key)); if (!('page' in values)) next.set('page', '1'); setParams(next) }
  const loader = useCallback(signal => agent.blocks(Object.fromEntries(new URLSearchParams(query)), signal), [query])
  const resource = useReadOnlyResource(loader, query, { interval: 5000 })
  return <><div className="enforcement-boundary"><ShieldCheck size={18} /><div><strong>Asset-scoped enforcement</strong><p>Real application blocks and simulations have separate outcomes. Open a record to review verification and authorize removal.</p></div></div><Card className="block-register" title="IP block register" subtitle="Asset-scoped enforcement cycles and their stored outcomes. Simulation is separate from real enforcement." action={<Button icon={RefreshCw} disabled={resource.loading || resource.refreshing} onClick={resource.refresh}>Refresh blocks</Button>}>
    <form className="agent-controls" aria-label="Block filters" onSubmit={event => { event.preventDefault(); update({ q: search }) }}>
      <label>Search blocks<input maxLength={200} value={search} onChange={event => setSearch(event.target.value)} placeholder="IP, incident, classification or reason" /></label>
      <Select label="Block asset" value={params.get('asset_id') || ''} onChange={event => update({ asset_id: event.target.value })}><option value="">All authorized assets</option>{user.assets.map(asset => <option key={asset.id}>{asset.id}</option>)}</Select>
      <Select label="Block status" value={params.get('status') || ''} onChange={event => update({ status: event.target.value })}><option value="">All lifecycle states</option>{['ACTIVE', 'VERIFYING', 'UNBLOCK_VERIFYING', 'UNBLOCKED', 'EXPIRED', 'FAILED', 'UNKNOWN', 'SUPERSEDED'].map(value => <option key={value}>{value}</option>)}</Select>
      <Select label="Enforcement adapter" value={params.get('adapter') || ''} onChange={event => update({ adapter: event.target.value })}><option value="">All mechanisms</option><option value="simulation">Simulation</option><option value="application_blocklist">Local application blocklist</option><option value="paynova">PayNova application enforcement</option><option value="unknown">Unknown legacy mechanism</option></Select>
      <Select label="Block sorting" value={`${params.get('sort') || 'created_at'}:${params.get('order') || 'desc'}`} onChange={event => { const [sort, order] = event.target.value.split(':'); update({ sort, order }) }}><option value="created_at:desc">Newest first</option><option value="created_at:asc">Oldest first</option><option value="source_ip:asc">Source IP</option><option value="asset_id:asc">Target asset</option></Select>
      <label>From PKT<input type="datetime-local" value={pktInput(params.get('from'))} onChange={event => update({ from: event.target.value ? pktInputToUtc(event.target.value) : '' })} /></label>
      <label>To PKT<input type="datetime-local" value={pktInput(params.get('to'))} onChange={event => update({ to: event.target.value ? pktInputToUtc(event.target.value) : '' })} /></label>
      <Button type="submit" variant="primary">Search</Button><Button type="button" onClick={() => { setSearch(''); setParams({}) }}>Clear filters</Button>
    </form>
    <WorkflowResourceState resource={resource}><DataTable rows={resource.data?.data.items || []} columns={[
      { key: 'source_ip', label: 'Source IP', render: (value, row) => <Link className="text-link mono" to={`/blocks/${row.id}`}>{value}</Link> },
      { key: 'asset_id', label: 'Target asset', mono: true }, { key: 'incident_id', label: 'Incident', render: value => value ? <Link className="text-link" to={`/incidents/${value}`}>INC-{value}</Link> : 'Not recorded' },
      { key: 'attack_types', label: 'Stored classification', render: value => value.length ? value.join(', ') : 'Not recorded' },
      { key: 'recommendation', label: 'AI recommendation' }, { key: 'approved_by', label: 'Approved by' },
      { key: 'approval_reason', label: 'Analyst reason' }, { key: 'status', label: 'Lifecycle', render: status },
      { key: 'enforcement_status', label: 'Enforcement', render: (_, row) => mode(row) }, { key:'adapter',label:'Adapter' }, { key:'applied_at',label:'Applied PKT',render:at }, { key:'expires_at',label:'Expiry PKT',render:at }, { key:'verification',label:'Verification',render:(_,row) => row.verification?.http_status != null ? `HTTP ${row.verification.http_status}` : row.simulated ? 'Simulation only' : 'No HTTP receipt' }, { key: 'created_at', label: 'Recorded PKT', render: at },
    ]} empty={<EmptyState icon={Ban} title="No matching block records" description="Only stored execution and legacy block records in your asset scope are shown." />} /></WorkflowResourceState>
    <Pagination {...pagination(resource)} onPageChange={page => update({ page })} />
  </Card><p className="agent-notice">BLOCK_SIMULATED records describe simulated state only. No SOC-wide block, host firewall change or external enforcement is implied.</p></>
}

function BlockDetail({ id, user }) {
  const [page, setPage] = useState(1), [confirming, setConfirming] = useState(false), [reason, setReason] = useState(''), [confirmed, setConfirmed] = useState(false)
  const requestId = useRef(null), action = useAgentAction(), trigger = useRef(null)
  const [success, setSuccess] = useState('')
  const load = useCallback(signal => agent.block(id, signal), [id])
  const loadHistory = useCallback(signal => agent.blockHistory(id, { page, page_size: 25 }, signal), [id, page])
  const resource = useReadOnlyResource(load, id, { interval: 5000 }), history = useReadOnlyResource(loadHistory, `${id}:${page}`, { interval: 5000 })
  const row = resource.data?.data
  const open = event => { trigger.current = event.currentTarget; action.clearError(); requestId.current = crypto.randomUUID(); setReason(''); setConfirmed(false); setConfirming(true) }
  const submit = event => {
    event.preventDefault()
    action.run(async signal => {
      try { return await agent.unblock(id, { reason, confirmed, request_id: requestId.current }, user.csrf_token, signal) }
      catch (error) { if (error.status === 502) requestId.current = crypto.randomUUID(); resource.invalidate(); history.invalidate(); throw error }
    }, result => { resource.commit(previous => ({ ...previous,data:result.data.record })); setSuccess(result.data.result?.status === 'VERIFYING' ? 'Unblock requested. Verification is still pending.' : `Unblock verified successfully.${result.data.result?.verification?.http_status ? ` Application returned HTTP ${result.data.result.verification.http_status}.` : ''}`); trigger.current = document.getElementById('block-record-heading'); setConfirming(false); history.invalidate() })
  }
  return <><ActionFeedback action={action} success={success} /><h2 id="block-record-heading" className="sr-only" tabIndex={-1}>Block record</h2><Link className="text-link" to="/blocks"><ArrowLeft size={14} />Back to block register</Link><WorkflowResourceState resource={resource}>{row && <>
    <Card className="block-lifecycle" title={`Block lifecycle: ${row.source_ip}`} subtitle={`Target asset ${row.asset_id} · all timestamps PKT`} action={<div className="agent-summary" style={{ marginBottom: 0 }}>{status(row.status)}{mode(row)}</div>}><div className="agent-detail">
      {row.status === 'FAILED' && <p className="response-feedback failure" role="alert">Approval was saved, but the application could not confirm enforcement. No successful block was recorded. {row.approval_id && <Link className="text-link" to={`/approvals?request=${row.approval_id}`}>Review guarded retry options</Link>}</p>}
      {row.simulated && <p>This is simulated enforcement state. It has never represented a real firewall rule.</p>}
      {row.adapter === 'paynova' && <p>PayNova application access only. BLOCK_APPLIED requires a verified HTTP 403 from the dedicated local test client; no operating-system firewall rule is created.</p>}
      {['VERIFYING', 'UNBLOCK_VERIFYING'].includes(row.status) && <p role="status">HTTP verification is pending. This state is not a confirmed block or completed unblock.</p>}
      {row.legacy_notice && <p role="note">{row.legacy_notice}</p>}
      <div className="block-record-layout"><div><div className="block-target"><span className="section-kicker">ENFORCEMENT TARGET</span><strong className="mono">{row.source_ip}</strong><span>Protected asset <code>{row.asset_id}</code></span></div><RecordFacts items={[
        ['Mechanism', row.adapter, true], ['Stored classification', row.attack_types.length ? row.attack_types.join(', ') : 'Not recorded'],
        ['AI recommendation', row.recommendation], ['Policy result', row.policy_action],
      ]} /></div><div className="block-authorization"><h3>Authorization & verification</h3><RecordFacts items={[
        ['Approved by', row.approved_by], ['Approval time · PKT', at(row.approved_at), true],
        ['Applied by', row.applied_by], ['Applied · PKT', at(row.applied_at), true], ['Expiry · PKT', at(row.expires_at), true],
      ]} /><div className="record-reason"><span>Analyst reason</span><p>{row.approval_reason || 'Not recorded'}</p></div></div></div>
      <RecordFacts items={[["Verified block response", row.verification?.http_status != null ? `HTTP ${row.verification.http_status}` : 'No HTTP verification recorded'],["Verified unblock response",row.unblock_result?.verification?.http_status != null ? `HTTP ${row.unblock_result.verification.http_status}` : 'No HTTP verification recorded']]} /><TechnicalData value={row.execution_detail} label="Complete enforcement receipt and technical details" />
      {row.status === 'UNBLOCKED' && <><p>Unblocked by: {row.unblocked_by || 'Not recorded'} · {at(row.unblocked_at)}</p><p>Unblock reason: {row.unblock_reason || 'Not recorded'}</p></>}
      {row.last_unblock_attempt?.status === 'FAILED' && <p role="alert">Last unblock attempt failed verification. The block was not marked removed. Review the audit record before retrying.</p>}
      <div className="agent-links">{row.incident_id && <Link className="text-link" to={`/incidents/${row.incident_id}`}>Open incident INC-{row.incident_id}</Link>}{row.investigation_id && <Link className="text-link" to={`/ai-operations/${row.investigation_id}`}>Open agent investigation</Link>}</div>
      {row.can_unblock && <Button variant="primary" disabled={!permission(user)} onClick={open}>Unblock</Button>}
      {row.can_unblock && !permission(user) && <p>Your analyst role can view this record but cannot unblock it.</p>}
    </div></Card>
    <Card title="Recorded block and unblock history" subtitle="Newest stored events first. Persisted approvals and adapter outcomes; no missing history is reconstructed."><WorkflowResourceState resource={history}><DataTable rows={history.data?.data.items || []} columns={[
      { key: 'event', label: 'Recorded event' }, { key: 'actor', label: 'Actor' }, { key: 'created_at', label: 'Recorded PKT', render: at },
      { key: 'detail', label: 'Recorded reason / outcome', render: value => [value?.reason, value?.outcome].filter(Boolean).join(' · ') || 'No additional detail recorded' },
      { key:'technical',label:'Complete audit event',render:(_,event) => <TechnicalData value={event} label={`Audit event ${event.event}`} /> },
    ]} empty={<EmptyState icon={ShieldCheck} title="No audit records returned" description="Older records may not contain every lifecycle detail." />} /></WorkflowResourceState><Pagination {...pagination(history)} onPageChange={setPage} /></Card>
  </>}</WorkflowResourceState>
  {confirming && row && <Dialog className="agent-page" restoreFocusTo={trigger} title={row.simulated ? 'Confirm simulated unblock' : 'Confirm application unblock'} onClose={() => { if (!action.busy) setConfirming(false) }}>
    <form className="agent-detail agent-response-actions" onSubmit={submit}><p>Remove {row.source_ip} from the {row.simulated ? 'simulated state' : 'local application blocklist'} for asset {row.asset_id}?</p><p>{row.simulated ? 'No firewall or real enforcement will be changed.' : 'Only the original recorded application adapter will be used.'}</p>
      <label>Unblock reason<input required maxLength={2000} disabled={action.busy} value={reason} onChange={event => { setReason(event.target.value); requestId.current = crypto.randomUUID() }} /></label>
      <label className="agent-confirm"><input type="checkbox" checked={confirmed} disabled={action.busy} onChange={event => setConfirmed(event.target.checked)} />I confirm this IP and target asset.</label>
      <ActionFeedback action={action} /><Button type="submit" variant="primary" disabled={action.busy || !confirmed || !reason.trim()}>{action.busy ? 'Verifying removal...' : 'Confirm Unblock'}</Button><Button type="button" disabled={action.busy} onClick={() => setConfirming(false)}>Cancel</Button>
    </form>
  </Dialog>}</>
}
