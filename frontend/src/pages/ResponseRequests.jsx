import { useCallback, useEffect, useRef, useState } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { RefreshCw, ShieldCheck } from 'lucide-react'
import { Badge, Button, Card, DataTable, Dialog, EmptyState, Pagination, Select, SeverityBadge } from '../components/ui'
import RecordFacts from '../components/RecordFacts'
import { WorkflowResourceState, ActionFeedback, EnforcementFacts, ResponseBadge, ResponseProgress, TechnicalData } from '../components/ResponsePrimitives'
import useReadOnlyResource from '../hooks/useReadOnlyResource'
import useAgentAction from '../hooks/useAgentAction'
import { agent } from '../services/agent'
import { pktTimestamp } from '../services/incidents'
import { displayStatus, reinvestigationUrl, workflowMessage } from '../services/responseWorkflow'

const allowed = (user,role) => user.roles.includes('admin') || user.roles.includes(role)
const at = value => value ? pktTimestamp(value) : 'Not recorded'
export default function ResponseRequests({ user }) {
  const [params,setParams] = useSearchParams(), navigate = useNavigate()
  const asset = params.get('asset_id') || '', status = params.has('status') ? params.get('status') : 'PENDING', page = Number(params.get('page') || 1), selected = params.get('request')
  const update = values => setParams(previous => { const next = new URLSearchParams(previous); Object.entries(values).forEach(([key,value]) => value == null ? next.delete(key) : next.set(key,String(value))); return next })
  const loader = useCallback(signal => agent.responses({ asset_id:asset,status,page,page_size:25 },signal),[asset,status,page])
  const summaryLoader = useCallback(signal => agent.responseSummary(asset,signal),[asset])
  const resource = useReadOnlyResource(loader,`${asset}:${status}:${page}`,{ interval:5000 }), summary = useReadOnlyResource(summaryLoader,asset,{ interval:5000 })
  const refresh = () => { resource.invalidate(); summary.invalidate() }
  const counts = summary.data?.data
  return <div className="response-console"><div className="response-counts" aria-label="Response totals"><p>Current authorized scope - request counts and verified real active blocks</p>{[
    ['needs_decision','Needs decision','PENDING'],['approved_ready','Approved and ready to apply','APPROVED'],['blocked','Blocked',null],['rejected','Rejected','REJECTED'],['expired','Expired','EXPIRED'],['failed','Failed',null],
  ].map(([key,label,value]) => <button key={key} onClick={() => key === 'blocked' ? navigate('/blocks?status=ACTIVE') : key === 'failed' ? update({ records:'executions',status:'FAILED',page:1 }) : update({ status:value,page:1 })}><span>{label}</span><strong className="mono">{counts?.[key] ?? 'Unavailable'}</strong></button>)}</div>
    {summary.error && <p className="response-feedback failure" role="alert">Response totals are unavailable. No cached count is presented as current.</p>}
    {selected && <SelectedRequest key={selected} id={selected} user={user} filterStatus={status} listed={resource.status === 'ready' ? (resource.data?.data.items || []).some(item => item.id === selected) : null} onChanged={storedStatus => { if (storedStatus) update({ status:storedStatus,page:1 }); refresh() }} />}
    <Card className="response-register" title="Response request register" subtitle="Approval authorizes a separate protected execution step. Stored states and current enforcement are distinct." action={<Button icon={RefreshCw} disabled={resource.loading || resource.refreshing} onClick={refresh}>Refresh response records</Button>}>
      <div className="agent-controls"><Select label="Agent response records" value="approvals" onChange={event => update({ records:event.target.value,status:'',page:1,request:null })}><option value="approvals">Response requests</option><option value="executions">Execution receipts</option><option value="blocks">Application blocklist</option><option value="audit">Audit events</option></Select><Select label="Response asset" value={asset} onChange={event => update({ asset_id:event.target.value,page:1 })}><option value="">All authorized assets</option>{user.assets.map(item => <option key={item.id}>{item.id}</option>)}</Select><Select label="Response status" value={status} onChange={event => update({ status:event.target.value,page:1 })}><option value="">All stored states</option>{['PENDING','APPROVED','EXECUTED','REJECTED','EXPIRED'].map(value => <option key={value} value={value}>{displayStatus(value)}</option>)}</Select></div>
      <WorkflowResourceState resource={resource}><DataTable rows={resource.data?.data.items || []} columns={[
        { key:'id',label:'Incident / request',render:(value,row) => <button className="text-link agent-record" onClick={() => update({ request:value })}>{value.slice(0,8)} - INC-{row.incident_id}</button> },
        { key:'target_ip',label:'Target / asset',render:(value,row) => <div className="response-table-stack"><span className="mono">{value}</span><span>{row.asset_id}</span></div> },
        { key:'incident',label:'Severity / assessment',render:value => <div className="response-table-stack"><SeverityBadge severity={value?.severity} /><span>Score {value?.correlation_risk_score ?? 'Not recorded'}</span></div> },
        { key:'analysis',label:'AI / policy',render:(value,row) => <div className="response-table-stack"><span>AI: {value?.recommended_action || 'Not recorded'}</span><span>Policy: {row.policy_action || 'Not recorded'}</span></div> },
        { key:'status',label:'Request state',render:(value,row) => <div className="response-table-stack"><ResponseBadge value={row.effective_status || value} />{row.effective_status && row.effective_status !== value && <small>Stored: {value}</small>}</div> },
        { key:'enforcement',label:'Current enforcement',render:value => <ResponseBadge value={value?.status || 'UNKNOWN'} /> },
        { key:'created_at',label:'Created / expires - PKT',render:(value,row) => <div className="response-table-stack"><span>{at(value)}</span><span>Expiry {at(row.expires_at)}</span></div> },
        { key:'next',label:'Required next action',render:(_,row) => <span>{workflowMessage(row)}</span> },
      ]} empty={<EmptyState icon={ShieldCheck} title="No matching response records" description="Try another stored state or asset. A selected record stays available independently of these filters." />} /><Pagination page={resource.data?.meta?.pagination?.page} pageSize={25} total={resource.data?.meta?.pagination?.total_items ?? null} onPageChange={value => update({ page:value })} /></WorkflowResourceState>
    </Card>
  </div>
}
function SelectedRequest({ id,user,onChanged,filterStatus,listed }) {
  const loader = useCallback(signal => agent.response(id,signal),[id])
  const resource = useReadOnlyResource(loader,id,{ interval:5000 }), action = useAgentAction()
  const [dialog,setDialog] = useState(null), [reason,setReason] = useState(''), [confirmed,setConfirmed] = useState(false), [success,setSuccess] = useState('')
  const trigger = useRef(null), heading = useRef(null), row = resource.data?.data
  const open = (name,event) => { trigger.current = event.currentTarget; action.clearError(); setDialog(name); setConfirmed(false) }
  const focused = useRef(false)
  useEffect(() => { if (row?.id && !focused.current) { focused.current = true; heading.current?.focus() } }, [row?.id])
  const expired = row && (row.freshness?.expired || row.status === 'EXPIRED' || Date.parse(row.expires_at) <= Date.now())
  const stale = row?.freshness && (!row.freshness.evidence_matches || !row.freshness.asset_matches)
  const live = resource.status === 'ready' && !resource.refreshing, scope = row && user.assets.some(asset => asset.id === row.asset_id && asset.authorized)
  const disabled = action.busy || !live || !scope || expired || stale || row?.enforcement?.enforced === true
  const commitExecution = result => resource.commit(previous => {
    const receipt = result.data, applied = receipt.status === 'EXECUTED' && receipt.detail?.enforced === true, simulated = receipt.status === 'SIMULATED'
    return { ...previous,data:{ ...previous.data,execution:receipt,status:applied || simulated ? 'EXECUTED' : previous.data.status,
      enforcement:receipt.status === 'FAILED' ? previous.data.enforcement : { ...previous.data.enforcement,
        status:applied ? 'BLOCK_APPLIED' : simulated ? 'BLOCK_SIMULATED' : 'VERIFYING', enforced:applied, simulated,execution:receipt,
        verification:receipt.detail?.verification,checked_at:result.meta?.generated_at } } }
  })
  const submit = event => {
    event.preventDefault()
    if (!row || !dialog || !confirmed || (!reason.trim() && dialog !== 'execute')) return
    const name = dialog
    action.run(async signal => {
      try { return await agent.decide(row.id,name,reason,user.csrf_token,signal) }
      catch (error) { if (name === 'execute' && error.result?.data?.id) commitExecution(error.result); else resource.invalidate(); onChanged(); throw error }
    },result => {
      if (name === 'execute') {
        commitExecution(result)
        const receipt = result.data
        setSuccess(receipt.status === 'SIMULATED' ? 'Simulation saved successfully. No real block was applied.' : receipt.status === 'VERIFYING' ? 'Execution saved. Application verification is still pending.' : 'Block successfully applied.')
        onChanged(['EXECUTED','SIMULATED'].includes(receipt.status) ? 'EXECUTED' : 'APPROVED')
      } else {
        resource.commit(previous => ({ ...previous,data:{ ...previous.data,...result.data } }))
        setSuccess(name === 'approve' ? 'Approval saved successfully. This request moved to Approved and ready to apply. Approval does not apply the block.' : 'Request rejected. The record and audit history are preserved.')
        onChanged(result.data.status)
      }
      trigger.current = heading.current
      setDialog(null); setConfirmed(false)
    })
  }
  return <section className="response-selected" aria-label="Selected response request"><div className="response-selected-heading"><h2 ref={heading} tabIndex={-1}>Selected response request</h2><Button disabled={resource.loading || resource.refreshing || action.busy} onClick={resource.invalidate}>Refresh selected request</Button></div><ActionFeedback action={action} row={row} success={success} /><WorkflowResourceState resource={resource}>{row && <>
    <div className="response-selected-identity"><div><span className="section-kicker">INC-{row.incident_id} / {row.asset_id}</span><h3 className="mono">{row.target_ip}</h3><p>{row.incident?.alert_name || 'Stored incident response'}</p></div><div className="agent-summary"><ResponseBadge value={row.effective_status || row.status} /><ResponseBadge value={row.enforcement?.status || 'UNKNOWN'} /></div></div>
    <div className="response-next"><span className="section-kicker">NEXT ACTION</span><strong>{workflowMessage(row)}</strong><p>{row.status === 'APPROVED' ? 'Approval is saved. Apply the approved block only after reviewing current evidence and confirming the exact target.' : 'Use the recorded assessment and current target state below to guide the next protected action.'}</p></div>
    {listed === false && <p className="response-feedback" role="note">{filterStatus && row.status !== filterStatus ? `This selected request is outside the ${displayStatus(filterStatus)} filter. Its current stored state is ${displayStatus(row.status)}.` : 'This selected request is not on the current register page.'} It remains open here so you can review its current state.</p>}
    <div className="response-action-bar">{row.status === 'PENDING' && !expired && <><Button variant="primary" disabled={disabled || !allowed(user,'approver')} onClick={event => open('approve',event)}>Review and Approve</Button><Button disabled={action.busy || !live || !allowed(user,'approver') || !scope || expired || stale || row.enforcement?.enforced === true} onClick={event => open('reject',event)}>Reject Request</Button></>}{row.status === 'APPROVED' && !expired && <Button variant="primary" disabled={disabled || !allowed(user,'enforcer') || row.execution?.status === 'VERIFYING' || (row.execution?.detail?.attempt_count || 0) >= 3 || row.enforcement?.enforced === true} onClick={event => open('execute',event)}>{row.execution?.status === 'FAILED' ? 'Retry approved block' : user.assets.find(asset => asset.id === row.asset_id)?.adapter === 'simulation' ? 'Apply approved simulation' : 'Apply Approved Block'}</Button>}<Link className="text-link" to={reinvestigationUrl(row)}>Reinvestigate current evidence</Link><Link className="text-link" to={`/ai-operations/${row.investigation_id}`}>Open full investigation</Link><Link className="text-link" to={`/incidents/${row.incident_id}`}>Open Incident</Link>{row.execution?.id && <Link className="text-link" to={`/blocks/${row.execution.id}`}>View Block Record</Link>}</div>
    <ResponseProgress row={row} />
    <div className="response-review-grid"><section><h3>Captured security context</h3><RecordFacts items={[["Incident",`INC-${row.incident_id}`],["Severity",<SeverityBadge severity={row.incident?.severity} />],["Correlation score",row.incident?.correlation_risk_score],["Protected asset",row.asset_id],["AI recommendation",row.analysis?.recommended_action],["Deterministic policy result",row.policy_action]]} /><p className="response-reason">{row.analysis?.reasoning || 'Reasoning was not recorded.'}</p></section><section><h3>Authorization record</h3><RecordFacts items={[["Stored state",row.status],["Decided by",row.actor],["Analyst reason",row.reason],["Created - PKT",at(row.created_at)],["Approval expiry - PKT",at(row.expires_at)],["Block duration",row.block_seconds == null ? 'Not recorded' : `${row.block_seconds} seconds`],["Current evidence status",row.freshness ? row.freshness.evidence_matches && row.freshness.asset_matches ? 'Evidence and asset scope match at last read; execution rechecks' : 'Changed; new investigation required' : 'Revalidated by the server before execution']]} /></section></div>

    {(expired || stale) && <p className="response-feedback failure">{expired ? 'This approval expired and cannot be applied. Start a new investigation using the latest evidence.' : 'New security evidence or authorization changes require a new investigation.'}</p>}
    <details className="response-section" open><summary>Current enforcement and execution receipt</summary><EnforcementFacts value={row.enforcement} execution={row.execution} />{row.execution && <TechnicalData value={row.execution} label="Complete execution receipt" />}</details>
    <TechnicalData value={row} label="All response request technical information" />
  </>}</WorkflowResourceState>
  {dialog && row && <Dialog className="agent-page response-dialog" title={dialog === 'approve' ? 'Review and approve response' : dialog === 'reject' ? 'Reject response request' : 'Confirm approved execution'} restoreFocusTo={trigger} onClose={() => { if (!action.busy) setDialog(null) }}><form className="agent-detail" onSubmit={submit}><RecordFacts items={[["Source IP",row.target_ip,true],["Protected asset",row.asset_id],["Incident",`INC-${row.incident_id}`],["AI recommendation",row.analysis?.recommended_action],["Policy result",row.policy_action],["Approval expiry - PKT",at(row.expires_at)],["Block duration",`${row.block_seconds} seconds`],["Stored analyst reason",row.reason],["Current evidence",row.freshness?.evidence_matches && row.freshness?.asset_matches ? 'Matches at last read; server rechecks on submit' : 'Review current evidence'],["Current enforcement",displayStatus(row.enforcement?.status)]]} /><h3>Why this action was proposed</h3><p>{row.analysis?.reasoning || 'No reasoning recorded.'}</p><p className="response-safety">Approval does not apply the block. Execution is a separate protected step.</p>{dialog !== 'execute' && <label>Analyst reason<textarea required maxLength={2000} disabled={action.busy} value={reason} onChange={event => setReason(event.target.value)} /></label>}<label className="agent-confirm"><input type="checkbox" checked={confirmed} disabled={action.busy} onChange={event => setConfirmed(event.target.checked)} />I confirm this target, protected asset and {dialog === 'execute' ? 'approved execution' : 'analyst decision'}.</label><ActionFeedback action={action} row={row} /><div className="response-action-bar"><Button type="submit" variant="primary" disabled={disabled || !confirmed || (dialog !== 'execute' && !reason.trim())}>{action.busy ? 'Saving protected action...' : dialog === 'approve' ? 'Approve Request' : dialog === 'reject' ? 'Confirm Rejection' : 'Confirm Apply Block'}</Button><Button type="button" disabled={action.busy} onClick={() => setDialog(null)}>Cancel</Button></div></form></Dialog>}
  </section>
}
