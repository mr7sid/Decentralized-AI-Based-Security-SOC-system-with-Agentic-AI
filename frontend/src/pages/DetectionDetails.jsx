import { useCallback } from 'react'
import { Link, useLocation, useParams } from 'react-router-dom'
import { ArrowLeft, Database, Fingerprint, RefreshCw, ScanLine, ShieldCheck } from 'lucide-react'
import { Badge, Button, Card, EmptyState, RiskIndicator, SeverityBadge } from '../components/ui'
import { NodeLabel, PageHeading, ReadStatus, ResourceState } from '../components/IncidentControls'
import useReadOnlyResource from '../hooks/useReadOnlyResource'
import { api } from '../services/api'
import { pktTimestamp } from '../services/incidents'
import { snapshotView, storedValue, validateDetection } from '../services/detections'
import '../styles/incidents.css'
import '../styles/detections.css'

function StringValues({ values, empty = 'None returned', limit = 50 }) {
  const strings = Array.isArray(values) ? values.filter(value => typeof value === 'string') : []
  return strings.length ? <><div className="incident-tokens">{strings.slice(0, limit).map((value, index) => <span key={index} className="mono">{value}</span>)}</div>{strings.length > limit && <p className="detection-limit">{strings.length - limit} additional values are not displayed.</p>}</> : <p className="incident-muted">{empty}</p>
}
function Snapshot({ value, detectionId, returnTo }) {
  const snapshot = snapshotView(value)
  return <Card title="Saved correlation snapshot" subtitle="Historical context saved during ingestion · not current incident state" className="detection-snapshot">
    {!snapshot ? <EmptyState compact icon={Database} title="No saved correlation snapshot" description="The API returned no saved correlation context for this record. The dashboard does not reconstruct evidence or rerun correlation." /> : <div className="detection-snapshot-content">
      <div className="snapshot-heading"><span>Stored correlation severity</span>{snapshot.severity ? <SeverityBadge severity={snapshot.severity} /> : <span className="incident-muted">Not available</span>}</div>
      <dl className="detection-assessment-grid">{[['correlation_risk_score', 'Correlation score'], ['event_count', 'Meaningful events'], ['node_count', 'Contributing node count'], ['active_window_minutes', 'Active window · minutes'], ['history_window_minutes', 'Historical window · minutes']].map(([key, label]) => <div key={key}><dt>{label}</dt><dd className="mono">{storedValue(snapshot[key])}</dd></div>)}
        <div><dt>Stored correlated flag</dt><dd>{snapshot.correlated === null ? 'Not available' : String(snapshot.correlated)}</dd></div><div><dt>Stored multi-stage flag</dt><dd>{snapshot.multi_stage_attack === null ? 'Not available' : String(snapshot.multi_stage_attack)}</dd></div>
      </dl><h3>Recorded correlation reasons</h3>{snapshot.reasons.length ? <ul className="snapshot-reasons">{snapshot.reasons.slice(0, 30).map((reason, index) => <li key={index}>{reason}</li>)}</ul> : <p className="incident-muted">No reasons returned</p>}{snapshot.reasons.length > 30 && <p className="detection-limit">{snapshot.reasons.length - 30} additional reasons are not displayed.</p>}
      <h3>Recorded attack types</h3><StringValues values={snapshot.attack_types} /><h3>Recorded correlation rules</h3><StringValues values={snapshot.triggered_rules} />
      <h3>Contributing nodes</h3><div className="incident-node-list">{snapshot.nodes_involved.slice(0, 30).map((node, index) => <NodeLabel node={node} key={index} />)}{!snapshot.nodes_involved.length && <p className="incident-muted">No node names returned</p>}</div>{snapshot.nodes_involved.length > 30 && <p className="detection-limit">{snapshot.nodes_involved.length - 30} additional node names are not displayed.</p>}
      {snapshot.node_summaries.length > 0 && <><h3>Saved per-node evidence</h3><div className="snapshot-node-summaries">{snapshot.node_summaries.slice(0, 20).map(item => <section key={item.node} aria-label={`${item.node} saved evidence`}><NodeLabel node={item.node} /><dl><div><dt>Event count</dt><dd className="mono">{storedValue(item.event_count)}</dd></div><div><dt>Strongest stored risk</dt><dd className="mono">{storedValue(item.strongest_risk_score)}</dd></div><div><dt>Strongest detection</dt><dd>{item.strongest_detection_id ? item.strongest_detection_id === detectionId ? <span className="mono">DET-{item.strongest_detection_id} · this record</span> : <Link className="text-link mono" to={`/detections/${item.strongest_detection_id}`} state={{ returnTo }}>DET-{item.strongest_detection_id}</Link> : 'Not available'}</dd></div></dl><StringValues values={item.rules} /></section>)}</div>{snapshot.node_summaries.length > 20 && <p className="detection-limit">{snapshot.node_summaries.length - 20} additional node summaries are not displayed.</p>}</>}
      <details className="snapshot-references"><summary>Referenced detection records ({snapshot.detection_ids.length})</summary><div className="snapshot-reference-links">{snapshot.detection_ids.slice(0, 50).map((id, index) => id === detectionId ? <span className="mono" key={index}>DET-{id} · this record</span> : <Link className="text-link mono" key={index} to={`/detections/${id}`} state={{ returnTo }}>DET-{id}</Link>)}</div>{snapshot.detection_ids.length > 50 && <p className="detection-limit">{snapshot.detection_ids.length - 50} additional references are not displayed.</p>}</details>
      <div className="incident-assessment-note"><Database size={15} /><p>This is a saved ingestion snapshot, not a newly computed score or a current incident record. The API does not expose an incident ID or ingestion timestamp here.</p></div>
    </div>}
  </Card>
}
function DetectionRecord({ data, returnTo }) {
  const record = data.detection
  return <><section className="incident-overview panel detection-overview" aria-label="Stored detection overview"><div className="incident-overview-main"><span className="incident-reference mono">DET-{record.id}</span><h2>{storedValue(record.attack_type)}</h2><div className="incident-overview-badges"><NodeLabel node={record.node} /><Badge>{record.prediction == null ? 'Prediction unavailable' : `Stored prediction ${record.prediction}`}</Badge><Badge>{record.event_id ? 'Event UUID present' : 'Event UUID not supplied'}</Badge></div><p className="detection-overview-note">Stored classification label. This observation is not a confirmed attack or analyst verdict.</p></div><div className="incident-score"><span>Stored detection risk</span><strong className="mono">{storedValue(record.risk_score)}</strong><RiskIndicator score={record.risk_score} /><p>Separate from model confidence</p></div></section>
    <div className="detection-case-layout"><div className="detection-details-grid"><Card title="Event metadata" subtitle="Fields returned by the detection record · no raw request payload"><dl className="detection-metadata"><div><dt>Detection ID</dt><dd className="mono">{record.id}</dd></div><div><dt>Detection node</dt><dd><NodeLabel node={record.node} /></dd></div>{Object.hasOwn(record, 'source_ip') && <div><dt>Source IP · stored value</dt><dd className="mono">{storedValue(record.source_ip)}</dd></div>}<div><dt>Event timestamp · PKT</dt><dd className="mono"><time dateTime={record.timestamp}>{pktTimestamp(record.timestamp)}</time></dd></div><div className="detection-uuid"><dt>Original event UUID</dt><dd className="mono">{record.event_id || 'Not supplied (legacy-compatible record)'}</dd></div></dl><div className="incident-history-note"><Fingerprint size={15} /><p>Detection ID identifies this database record. Event UUID is optional sender-provided identity. No UUID is generated by this interface.</p></div></Card>
      <Card title="Stored node assessment" subtitle="Persisted outputs · no frontend reclassification"><dl className="detection-metadata"><div><dt>Stored prediction</dt><dd className="mono">{storedValue(record.prediction)}</dd></div><div><dt>Model confidence · raw value</dt><dd className="mono">{storedValue(record.ml_confidence)}</dd></div><div><dt>Stored risk score</dt><dd className="mono">{storedValue(record.risk_score)}</dd></div><div><dt>Stored classification / attack type</dt><dd>{storedValue(record.attack_type)}</dd></div></dl><div className="incident-history-note"><ShieldCheck size={15} /><p>Prediction and risk can reflect node rules as well as ML. Confidence is a separate stored field. No detection severity is derived; zero-valued outputs are preserved.</p></div></Card>
    </div><Card title="Detection rule evidence" subtitle="Triggered rule identifiers stored with this detection" className="detection-rules"><StringValues values={record.triggered_rules} empty={Array.isArray(record.triggered_rules) ? 'No triggered rules recorded' : 'Rule evidence not available'} /></Card>
    </div><Snapshot value={data.correlation_at_ingestion} detectionId={record.id} returnTo={returnTo} />
    <div className="detection-relationship-note"><ShieldCheck size={16} /><div><strong>Incident association is not exposed by this API</strong><p>No incident link is inferred from a shared IP address, timestamp, classification, or correlation score. Only explicitly returned detection references are linked above.</p></div></div>
  </>
}

export default function DetectionDetails() {
  const { detectionId } = useParams()
  const location = useLocation()
  const candidate = location.state?.returnTo
  const back = typeof candidate === 'string' && (candidate === '/detections' || candidate.startsWith('/detections?')) ? candidate : '/detections'
  const loader = useCallback(async signal => validateDetection(await api.detection(detectionId, { signal })), [detectionId])
  const resource = useReadOnlyResource(loader, detectionId || 'missing', { enabled: Boolean(detectionId) })
  const missing = resource.error?.status === 404 || resource.error?.code === 'INVALID_ID'
  return <div className="page incident-page detection-page detection-details-page"><PageHeading title="Detection details" description="Inspect the stored event, model outputs, and available correlation context." action={<><Link to={back} className="button button-secondary"><ArrowLeft size={14} /> Back to detections</Link><Button icon={RefreshCw} onClick={resource.refresh} disabled={!detectionId || resource.loading || resource.status === 'offline'}>Refresh detection</Button></>} /><ReadStatus resource={resource} />
    {missing || !detectionId ? <Card><EmptyState icon={ScanLine} title={resource.error?.code === 'INVALID_ID' ? 'Invalid detection ID' : 'Detection not found'} description="This address does not identify an available detection record. No metadata or model output is inferred." action={<Link className="button button-primary" to={back}>Browse detections</Link>} /></Card> : <ResourceState resource={resource}>{resource.data && <DetectionRecord data={resource.data.data} returnTo={back} />}</ResourceState>}
  </div>
}
