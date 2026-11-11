import { useCallback, useState } from 'react'
import { Link } from 'react-router-dom'
import { ArrowUpRight, Database, Fingerprint, Network, Radio, RefreshCw, Shield, Server } from 'lucide-react'
import { Badge, Button, Card, Select } from '../components/ui'
import { PageHeading, ResourceState } from '../components/IncidentControls'
import useReadOnlyResource from '../hooks/useReadOnlyResource'
import { api } from '../services/api'
import { TIME_RANGES } from '../services/commandCenter'
import { pktTimestamp } from '../services/incidents'
import { HEALTH_STATES, nodeWindow, validateNodes } from '../services/nodes'
import '../styles/incidents.css'
import '../styles/operations.css'

const NODE_CONTEXT = {
  authentication_node: { title: 'Authentication detection node', description: 'Login activity & identity signals', Icon: Fingerprint },
  network_node: { title: 'Network detection node', description: 'Traffic patterns & flow behavior', Icon: Network },
  web_node: { title: 'Web / application detection node', description: 'Request patterns & web behavior', Icon: Shield },
}
export default function NodeMonitoring() {
  const [range, setRange] = useState('24h')
  const [interval, setIntervalValue] = useState(10000)
  const loader = useCallback(async signal => validateNodes(await api.nodes(nodeWindow(range), { signal })), [range])
  const resource = useReadOnlyResource(loader, range, { interval })
  const items = resource.data?.data.items || []
  const filters = resource.data?.meta?.filters
  return <div className="page incident-page monitoring-page"><PageHeading title="Node Monitoring" description="Point-in-time service checks alongside stored detection history." action={<><Badge tone="accent">Read-only monitoring</Badge><Button icon={RefreshCw} disabled={resource.loading || resource.status === 'offline'} onClick={resource.refresh}>Refresh nodes</Button></>} />
    <div className="monitoring-controls"><label>Stored activity window<Select label="Node activity window" value={range} onChange={event => setRange(event.target.value)}>{Object.entries(TIME_RANGES).map(([key, value]) => <option key={key} value={key}>{value.label}</option>)}</Select></label><label>Refresh schedule<Select label="Node refresh interval" value={interval} onChange={event => setIntervalValue(Number(event.target.value))}><option value="0">Manual refresh</option><option value="5000">Every 5 seconds</option><option value="10000">Every 10 seconds</option><option value="60000">Every minute</option><option value="300000">Every 5 minutes</option></Select></label><p>Health checks run now. The activity window applies only to stored events.</p></div>
    <div className="incident-read-status" role="status"><span className={`status-dot read-${resource.status}`} />{resource.status === 'ready' ? 'Monitoring response received' : resource.status === 'offline' ? 'Offline · monitoring unavailable' : resource.loading ? 'Checking services and reading history…' : 'Monitoring unavailable'}{resource.status === 'ready' && <time dateTime={resource.checkedAt} className="mono">Fetched {pktTimestamp(resource.checkedAt)}</time>}</div>
    <ResourceState resource={resource}><div className="node-grid">{items.map(item => {
      const { title, description, Icon } = NODE_CONTEXT[item.node], state = HEALTH_STATES[item.health.status]
      return <Card className="node-card monitoring-card" key={item.node}><div className="node-card-top"><span className="node-icon"><Icon size={22} aria-hidden="true" /></span><Badge dot tone={state.tone}>{state.label}</Badge></div><h2>{title}</h2><p className="node-description">{description}</p><code>{item.node}</code>
        <div className="monitoring-health"><span className="eyebrow">SERVICE HEALTH · POINT-IN-TIME</span><p>{state.description}</p><dl><div><dt>Probe checked · PKT</dt><dd><time dateTime={item.health.checked_at}>{pktTimestamp(item.health.checked_at)}</time></dd></div><div><dt>HTTP response</dt><dd>{item.health.http_status ?? 'No response'}</dd></div></dl></div>
        <div className="monitoring-history"><span className="eyebrow">STORED EVENT HISTORY</span><strong className="monitoring-count mono">{item.stored_activity.detection_count.toLocaleString()}<small> detections in range</small></strong><dl><div><dt>Latest event in range · PKT</dt><dd>{item.stored_activity.latest_event_timestamp ? <time dateTime={item.stored_activity.latest_event_timestamp}>{pktTimestamp(item.stored_activity.latest_event_timestamp)}</time> : 'No stored events in this range'}</dd></div></dl><Link className="text-link" to={`/detections?node=${item.node}&range=${range}`}>Explore stored detections <ArrowUpRight size={13} /></Link></div>
        <div className="node-footnote"><Server size={13} aria-hidden="true" /> Resource and collector telemetry unavailable</div></Card>
    })}</div>{filters?.from && filters?.to && <p className="monitoring-window mono">Activity interval · {pktTimestamp(filters.from)} → {pktTimestamp(filters.to)} · end exclusive</p>}</ResourceState>
    <Card title="Availability and activity are separate signals" subtitle="Health probes do not establish collector coverage or detection accuracy."><div className="node-explanation"><div><Radio size={19} aria-hidden="true" /><h3>Service health</h3><p>The backend checks each configured local health endpoint with a bounded timeout. A healthy response is a point-in-time check, not continuous uptime.</p></div><div><Database size={19} aria-hidden="true" /><h3>Stored event activity</h3><p>Counts and latest timestamps describe events in the selected time interval. Zero events does not mean a service is down; a recent event is not a heartbeat.</p></div><div><Server size={19} aria-hidden="true" /><h3>Telemetry boundaries</h3><p>CPU, memory, throughput, latency, accuracy, model performance, and collector status are not supplied by this API.</p></div></div></Card>
  </div>
}
