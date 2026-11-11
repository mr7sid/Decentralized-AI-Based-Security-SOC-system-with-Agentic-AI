import RecordFacts from '../components/RecordFacts'
import RelatedActivity from '../components/RelatedActivity'
import { pktInput, pktInputToUtc } from '../services/time'
import { useCallback, useState } from 'react'
import { Link, useLocation, useParams, useSearchParams } from 'react-router-dom'
import { ArrowLeft, ChevronDown, Database, Fingerprint, RefreshCw, ScanLine, ShieldCheck } from 'lucide-react'
import { Badge, Button, Card, EmptyState, Pagination, RiskIndicator, Select, SeverityBadge } from '../components/ui'
import { FilterSubmit, NodeLabel, PageHeading, ReadStatus, ResourceState, StatusBadge, TimeRangeFields } from '../components/IncidentControls'
import useReadOnlyResource from '../hooks/useReadOnlyResource'
import { api } from '../services/api'
import { incidentQuery, NODE_NAMES, pktTimestamp, validateIncident, validatePage } from '../services/incidents'
import '../styles/incidents.css'

function Tokens({ values, empty = 'None recorded' }) {
  return values?.length ? <div className="incident-tokens">{values.map(value => <span className="mono" key={value}>{value}</span>)}</div> : <p className="incident-muted">{empty}</p>
}

function EvidenceFilters({ params, update }) {
  const [node, setNode] = useState(params.get('node') || '')
  const [prediction, setPrediction] = useState(params.get('prediction') || '')
  const [range, setRange] = useState(params.get('range') || 'all')
  const [from, setFrom] = useState(pktInput(params.get('from')))
  const [to, setTo] = useState(pktInput(params.get('to')))
  return <form className="evidence-filter-form" aria-label="Evidence filters" onSubmit={event => { event.preventDefault(); update({ node, prediction, range, from: range === 'custom' ? pktInputToUtc(from) : '', to: range === 'custom' ? pktInputToUtc(to) : '' }) }}>
    <Select label="Evidence node" value={node} onChange={event => setNode(event.target.value)}><option value="">All evidence nodes</option>{Object.entries(NODE_NAMES).map(([key, name]) => <option key={key} value={key}>{name}</option>)}{node && !NODE_NAMES[node] && <option>{node}</option>}</Select>
    <Select label="Stored node prediction" value={prediction} onChange={event => setPrediction(event.target.value)}><option value="">All predictions</option><option value="0">Prediction 0</option><option value="1">Prediction 1</option></Select>
    <TimeRangeFields {...{ range, setRange, from, setFrom, to, setTo }} /><Button type="button" variant="ghost" onClick={() => { setNode(''); setPrediction(''); setRange('all'); setFrom(''); setTo(''); update({ node: '', prediction: '', range: 'all', from: '', to: '' }) }}>Reset</Button><FilterSubmit />
  </form>
}

function DetectionEvidence({ detection }) {
  return <details className="detection-evidence"><summary><span className="detection-evidence-id mono">DET-{detection.id}</span><div className="detection-evidence-main"><NodeLabel node={detection.node} /><strong>{detection.attack_type}</strong></div><span className="detection-evidence-ip mono">{detection.source_ip}</span><span className="detection-evidence-risk"><small>Stored risk</small><RiskIndicator score={detection.risk_score} /></span><ChevronDown size={16} className="evidence-chevron" aria-hidden="true" /></summary>
    <div className="detection-evidence-expanded"><dl className="evidence-field-grid"><div><dt>Event timestamp · PKT</dt><dd className="mono"><time dateTime={detection.timestamp}>{pktTimestamp(detection.timestamp)}</time></dd></div><div><dt>Source IP</dt><dd className="mono">{detection.source_ip}</dd></div><div><dt>Event UUID</dt><dd className="mono">{detection.event_id || 'Not supplied (legacy record)'}</dd></div><div><dt>Stored node prediction</dt><dd className="mono">{detection.prediction ?? 'Not available'}</dd></div><div><dt>ML confidence · stored value</dt><dd className="mono">{detection.ml_confidence ?? 'Not available'}</dd></div><div><dt>Detection risk score · stored value</dt><dd className="mono">{detection.risk_score ?? 'Not available'}</dd></div></dl><h3>Triggered detection rules</h3><Tokens values={detection.triggered_rules} /><p className="evidence-model-note">Prediction is the stored node assessment and may include detection rules. ML confidence is a separate stored value, not a confirmed attack or analyst decision.</p></div>
  </details>
}

function EvidenceBrowser({ incidentId, counts }) {
  const [params, setParams] = useSearchParams()
  const location = useLocation()
  const search = params.toString()
  const loader = useCallback(async signal => validatePage(await api.incidentDetections(incidentId, incidentQuery(new URLSearchParams(search), new Date(), true), { signal })), [incidentId, search])
  const resource = useReadOnlyResource(loader, incidentId + ':' + search)
  const page = resource.data?.meta.pagination
  function update(values, resetPage = true) {
    const next = new URLSearchParams(search)
    Object.entries(values).forEach(([key, value]) => { if (value === '') next.delete(key); else next.set(key, String(value)) })
    if (resetPage) next.set('page', '1')
    setParams(next, { state: location.state })
  }
  return <Card title="Contributing detections" subtitle="Linked by the incident’s stored detection IDs · newest event first" action={<Badge>{counts.available_count} available</Badge>} className="incident-evidence-panel">
    <EvidenceFilters key={search} params={params} update={update} /><div className="evidence-toolbar"><ReadStatus resource={resource} /><Button icon={RefreshCw} onClick={resource.refresh} disabled={resource.loading || resource.status === 'offline'}>Refresh evidence</Button></div>
    <ResourceState resource={resource}><RelatedActivity items={resource.data?.data.items} />{resource.data?.data.items.length ? <div className="evidence-ledger">{resource.data.data.items.map(detection => <DetectionEvidence key={detection.id} detection={detection} />)}</div> : <EmptyState icon={Fingerprint} title="No contributing detections match" description="No linked records match this evidence filter or page. This does not change the incident’s stored assessment." action={<Button onClick={() => setParams({}, { state: location.state })}>Reset evidence filters</Button>} />}</ResourceState>
    <div className="incident-pagination"><Select label="Detections per page" value={params.get('page_size') || '25'} onChange={event => update({ page_size: event.target.value })}><option value="10">10 per page</option><option value="25">25 per page</option><option value="50">50 per page</option><option value="100">100 per page</option></Select><Pagination page={page?.page} pageSize={page?.page_size} total={page?.total_items ?? null} onPageChange={value => update({ page: value }, false)} /></div>
    <p className="incident-panel-footnote">{counts.referenced_count} referenced · {counts.available_count} available · {counts.missing_count} missing. Counts describe stored links, not live node health.</p>
  </Card>
}

function RecordedIncident({ data, incidentId }) {
  const incident = data.incident
  const counts = data.related_detections
  return <>
    <section className="incident-overview panel" aria-label="Stored incident overview"><div className="incident-overview-main"><span className="incident-reference mono">INC-{incident.id}</span><h2>{incident.alert_name}</h2><div className="incident-overview-badges"><SeverityBadge severity={incident.severity} /><StatusBadge status={incident.status} /><Badge>{incident.verdict}</Badge>{incident.multi_stage_attack && <Badge tone="warning">Multi-stage evidence recorded</Badge>}</div><p className="incident-overview-source">Source IP <span className="mono">{incident.source_ip}</span></p></div><div className="incident-score"><span>Stored correlation score</span><strong className="mono">{incident.correlation_risk_score}<small>/100</small></strong><RiskIndicator score={incident.correlation_risk_score} /><p>Current incident state</p></div></section>
    <div className="incident-case-layout"><aside className="incident-case-rail"><span className="section-kicker">CASE CONTEXT</span><RecordFacts items={[["Source IP", incident.source_ip, true], ["Affected asset", "Not exposed by incident API"], ["Verdict", incident.verdict], ["Evidence", `${counts.available_count} linked detections`], ["Multi-stage evidence", incident.multi_stage_attack ? "Recorded" : "Not recorded"]]} /><Link className="button button-primary" to={`/ai-operations?incident_id=${incidentId}`}>Investigate with AI</Link><Link className="text-link case-approval-link" to="/approvals">Review human approvals</Link><p className="case-boundary">Asset scope is verified in the authenticated agent workflow.</p></aside><div className="incident-context-grid"><Card title="Stored correlation assessment" subtitle="Evidence recorded by the existing correlation engine"><div className="incident-assessment"><p>{incident.description || 'No description was stored for this incident.'}</p><h3>Contributing nodes</h3><div className="incident-node-list">{incident.nodes_involved.length ? incident.nodes_involved.map(node => <NodeLabel key={node} node={node} />) : <span className="incident-muted">None recorded</span>}</div><h3>Recorded attack types</h3><Tokens values={incident.attack_types} /><h3>Correlated rule evidence</h3><Tokens values={incident.triggered_rules} /><div className="incident-assessment-note"><ShieldCheck size={15} /><p>This is the stored correlation assessment. Inspect the linked detections below; the interface does not add conclusions, analyst notes, or response decisions.</p></div></div></Card>
      <Card title="Recorded timestamps" subtitle="Distinct stored fields · all times PKT"><dl className="incident-timestamps">{[['event_time', 'Event time', 'Earliest triggering event retained by the incident manager.'], ['alert_time', 'Incident created', 'When the incident record was first created.'], ['last_updated', 'Last updated', 'Latest incident-processing update; not a health heartbeat.']].map(([key, name, meaning]) => <div key={key}><dt>{name}</dt><dd><time className="mono" dateTime={incident[key]}>{pktTimestamp(incident[key])}</time><p>{meaning}</p></dd></div>)}</dl><div className="incident-history-note"><Database size={15} /><p>Incident change history is not stored by the current backend. No timeline or audit history is reconstructed.</p></div></Card>
    </div>
    </div>{counts.missing_count > 0 && <div className="incident-missing-note" role="status">{counts.missing_count} linked detection reference(s) are unavailable. The stored incident is shown unchanged; missing evidence is not reconstructed.</div>}
    <EvidenceBrowser incidentId={incidentId} counts={counts} />
  </>
}

export default function IncidentInvestigation() {
  const { incidentId } = useParams()
  const location = useLocation()
  const candidate = location.state?.returnTo
  const back = typeof candidate === 'string' && (candidate === '/incidents' || candidate.startsWith('/incidents?')) ? candidate : '/incidents'
  const loader = useCallback(async signal => validateIncident(await api.incident(incidentId, { signal })), [incidentId])
  const resource = useReadOnlyResource(loader, incidentId || 'missing', { enabled: Boolean(incidentId) })
  const missing = resource.error?.status === 404 || resource.error?.code === 'INVALID_ID'
  return <div className="page incident-page investigation-page"><PageHeading title="Incident investigation" description="Examine the stored assessment and the detection records that support it." action={<><Link className="button button-secondary" to={back}><ArrowLeft size={14} /> Back to incidents</Link>{incidentId && <Button icon={RefreshCw} onClick={resource.refresh} disabled={resource.loading || resource.status === 'offline'}>Refresh incident</Button>}</>} />
    {!incidentId ? <Card><EmptyState icon={ScanLine} title="Select an incident to investigate" description="Open a stored incident from the incident register to review its assessment and contributing detections." action={<Link className="button button-primary" to={back}>Browse incidents</Link>} /></Card>
      : <><ReadStatus resource={resource} />{missing ? <Card><EmptyState icon={ScanLine} title={resource.error.code === 'INVALID_ID' ? 'Invalid incident ID' : 'Incident not found'} description="This address does not identify an available incident record. No evidence has been inferred." action={<Link className="button button-primary" to={back}>Browse incidents</Link>} /></Card>
        : <ResourceState resource={resource}>{resource.data && <RecordedIncident data={resource.data.data} incidentId={incidentId} />}</ResourceState>}</>}
  </div>
}
