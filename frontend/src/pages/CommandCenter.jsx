import { Link } from 'react-router-dom'
import { Activity, ArrowUpRight, CalendarDays, Database, Fingerprint, Network, Radio, RefreshCw, ScanLine, Shield, ShieldCheck, WifiOff } from 'lucide-react'
import { Area, AreaChart, CartesianGrid, Cell, Pie, PieChart, XAxis, YAxis } from 'recharts'
import { Badge, Button, Card, DataTable, EmptyState, ErrorState, RiskIndicator, Select, SeverityBadge, Skeleton } from '../components/ui'
import ChartFrame, { chartTheme, SocTooltip } from '../components/ChartFrame'
import useCommandCenter from '../hooks/useCommandCenter'
import { TIME_RANGES } from '../services/commandCenter'
import '../styles/command-center.css'

const NODE_META = {
  authentication_node: { name: 'Authentication', icon: Fingerprint, color: 'var(--accent)' },
  network_node: { name: 'Network', icon: Network, color: '#A5B4FC' },
  web_node: { name: 'Web', icon: Shield, color: '#5EEAD4' },
}
const SEVERITY_COLORS = { CRITICAL: 'var(--critical)', HIGH: 'var(--high)', MEDIUM: 'var(--warning)', LOW: 'var(--success)' }
const HEALTH = {
  healthy: { label: 'Healthy', tone: 'success' }, unreachable: { label: 'Unreachable', tone: 'critical' },
  invalid_response: { label: 'Invalid response', tone: 'warning' }, not_configured: { label: 'Not configured', tone: 'neutral' },
}
const number = value => value === null || value === undefined ? '—' : value.toLocaleString()
function timestamp(value) {
  if (!value || !Number.isFinite(Date.parse(value))) return 'Not available'
  return new Date(value).toISOString().replace('T', ' ').replace(/\.\d+Z$/, ' UTC')
}
const clock = value => new Date(value).toLocaleString('en-GB', { timeZone: 'UTC', day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit', hour12: false })

function PanelContent({ panel, loading, icon, title, empty, children }) {
  if (loading) return <div className="cc-loading"><Skeleton lines={4} /></div>
  if (panel?.error || !panel?.data) return <div className="cc-panel-error"><ErrorState message={panel?.error || 'Data is unavailable. Refresh when the connection is restored.'} /></div>
  if (empty) return <EmptyState icon={icon} title={title} description="No stored records fall within the selected time range." compact />
  return children
}

function ExecutiveMetrics({ panel, loading }) {
  const data = panel?.data
  const metrics = [
    { label: 'Stored detections', value: data?.detections.total, icon: Fingerprint, note: data ? `${number(data.detections.with_triggered_rules)} with rule evidence` : 'Stored event history' },
    { label: 'Unresolved incidents', value: data?.incidents.unresolved, icon: ShieldCheck, note: data ? `Of ${number(data.incidents.total)} incidents created in range` : 'Current incident state' },
    { label: 'Observed sources', value: data?.detections.distinct_source_ips, icon: ScanLine, note: 'Distinct source IPs in stored events' },
    { label: 'Positive ML predictions', value: data?.detections.prediction_1, icon: Activity, note: 'Prediction = 1 · separate from rule evidence' },
  ]
  return <><div className="metric-strip cc-metrics" aria-label="Executive statistics">{metrics.map(({ label, value, icon: Icon, note }) => <div className="metric" key={label}>
    <div className="metric-label">{label}<Icon size={16} aria-hidden="true" /></div>
    {loading ? <Skeleton lines={1} /> : <span className={`metric-value ${data ? 'has-value' : ''}`}>{number(value)}</span>}
    <p>{note}</p><span className="metric-state">{loading ? 'Loading selected range' : data ? 'Selected time range' : 'Unavailable'}</span>
  </div>)}</div>{panel?.error && <div className="cc-inline-error" role="alert">Overview unavailable: {panel.error}</div>}</>
}

function DetectionActivity({ panel, loading }) {
  const items = panel?.data?.items || []
  const series = items.map(item => ({ at: item.bucket_start, ...Object.fromEntries(Object.keys(NODE_META).map(key => [key, item.detections.by_node[key] || 0])), total: item.detections.total }))
  const total = items.reduce((sum, item) => sum + item.detections.total, 0)
  // Preserve totals for any legacy/other sender names without inventing attribution.
  const other = items.some(item => Object.keys(item.detections.by_node).some(key => !NODE_META[key]))
  if (other) series.forEach((row, index) => { row.other = Object.entries(items[index].detections.by_node).reduce((sum, [node, count]) => sum + (NODE_META[node] ? 0 : count), 0) })
  return <Card title="Detection activity" subtitle="Stored event history · event timestamps in UTC" action={<span className="cc-chart-total mono">{loading ? 'Loading' : panel?.data ? `${number(total)} events` : 'Unavailable'}</span>}>
    <PanelContent panel={panel} loading={loading} icon={Activity} title="No detection activity" empty={!total}>
      <div className="cc-chart-legend">{Object.entries(NODE_META).map(([key, node]) => <span key={key}><i style={{ background: node.color }} />{node.name}</span>)}{other && <span><i style={{ background: 'var(--text-secondary)' }} />Other stored nodes</span>}</div>
      <ChartFrame><AreaChart data={series} margin={{ top: 12, right: 8, left: -20, bottom: 4 }} accessibilityLayer>
        <CartesianGrid stroke={chartTheme.grid} strokeDasharray="3 5" vertical={false} opacity={.55} />
        <XAxis dataKey="at" tick={chartTheme.tick} tickLine={false} axisLine={false} minTickGap={38} tickFormatter={value => panel.data.interval === 'day' ? new Date(value).toLocaleDateString('en-GB', { timeZone: 'UTC', day: '2-digit', month: 'short' }) : `${new Date(value).getUTCHours().toString().padStart(2, '0')}:00`} dy={10} />
        <YAxis tick={chartTheme.tick} tickLine={false} axisLine={false} allowDecimals={false} />
        <SocTooltip labelFormatter={clock} />
        {Object.entries(NODE_META).map(([key, node]) => <Area key={key} name={node.name} type="linear" dataKey={key} stackId="events" stroke={node.color} fill={node.color} fillOpacity={.11} strokeWidth={1.8} isAnimationActive={false} />)}
        {other && <Area name="Other stored nodes" dataKey="other" stackId="events" stroke="var(--text-secondary)" fill="var(--text-secondary)" fillOpacity={.1} isAnimationActive={false} />}
      </AreaChart></ChartFrame><div className="cc-chart-caption">Counts use stored event timestamps. This is not live network traffic.</div>
    </PanelContent>
  </Card>
}

function SeverityDistribution({ panel, loading }) {
  const items = panel?.data?.items || []
  const total = panel?.data?.total || 0
  const populated = items.filter(item => item.count > 0)
  return <Card title="Incident severity" subtitle="Current severity · incidents created in range" action={<Badge>Stored state</Badge>}>
    <PanelContent panel={panel} loading={loading} icon={ShieldCheck} title="No incidents in this range" empty={!total}>
      <div className="cc-severity"><div className="cc-donut" aria-hidden="true" inert><ChartFrame><PieChart accessibilityLayer={false}><Pie data={populated} dataKey="count" nameKey="severity" innerRadius="72%" outerRadius="92%" paddingAngle={populated.length > 1 ? 4 : 0} stroke="none" isAnimationActive={false}>
        {populated.map(item => <Cell key={item.severity} fill={SEVERITY_COLORS[item.severity] || 'var(--text-secondary)'} />)}</Pie></PieChart></ChartFrame><div className="cc-donut-center"><strong>{number(total)}</strong><span>incidents</span></div></div>
        <ul className="cc-severity-legend" aria-label="Incident severity counts">{items.map(item => <li key={item.severity}><span><i style={{ background: SEVERITY_COLORS[item.severity] || 'var(--text-secondary)' }} />{item.severity}</span><strong className="mono">{number(item.count)}</strong><small>{total ? Math.round(item.count / total * 100) : 0}%</small></li>)}</ul>
      </div><p className="cc-chart-caption">Current values, not reconstructed severity history.</p>
    </PanelContent>
  </Card>
}

const columns = [
  { key: 'alert_name', label: 'Incident', render: (value, row) => <Link className="cc-incident-link" to={`/incidents/${row.id}`}><span className="cc-record-id mono">INC-{row.id}</span><strong>{value}<ArrowUpRight size={12} /></strong></Link> },
  { key: 'severity', label: 'Severity', render: value => <SeverityBadge severity={value} /> },
  { key: 'source_ip', label: 'Source IP', mono: true },
  { key: 'correlation_risk_score', label: 'Risk score', render: value => <RiskIndicator score={value} /> },
  { key: 'status', label: 'Status', render: value => <Badge>{value}</Badge> },
  { key: 'alert_time', label: 'Created · UTC', mono: true, render: value => <time dateTime={value}>{timestamp(value)}</time> },
]

function RecentIncidents({ panel, loading }) {
  return <Card title="Recent incidents" subtitle="Latest five by creation time · current severity and status" action={<Link to="/incidents" className="text-link">Incident register <ArrowUpRight size={14} /></Link>} className="cc-incidents">
    <PanelContent panel={panel} loading={loading} icon={ShieldCheck} title="No incidents in this range" empty={!panel?.data?.items.length}>
      <DataTable columns={columns} rows={panel?.data?.items || []} />
    </PanelContent><div className="panel-bottom"><span><Database size={13} /> Stored incident records · read-only</span><span>Investigation detail view connects in a later step</span></div>
  </Card>
}

function NodeHealth({ panel, loading }) {
  const items = panel?.data?.items || []
  return <Card title="Detection node health" subtitle="Point-in-time health probes · stored activity uses the selected range" action={<Link to="/nodes" className="text-link">Node workspace <ArrowUpRight size={14} /></Link>}>
    <PanelContent panel={panel} loading={loading} icon={Radio} title="No node information returned" empty={!items.length}>
      <div className="cc-nodes">{Object.entries(NODE_META).map(([key, { name, icon: Icon }]) => {
        const item = items.find(node => node.node === key)
        const health = HEALTH[item?.health.status] || { label: 'Unknown', tone: 'neutral' }
        return <article className="cc-node" key={key}><div className="cc-node-heading"><span className="cc-node-symbol"><Icon size={19} /></span><h3>{name}<small className="mono">{key}</small></h3><Badge tone={health.tone} dot>{health.label}</Badge></div>
          <dl><div><dt>Stored detections</dt><dd className="mono">{number(item?.stored_activity.detection_count)}</dd></div><div><dt>Latest stored event · UTC</dt><dd className="mono">{timestamp(item?.stored_activity.latest_event_timestamp)}</dd></div></dl>
          <div className="cc-node-checked"><Radio size={11} /><span>Health checked <time className="mono" dateTime={item?.health.checked_at}>{timestamp(item?.health.checked_at)}</time></span></div>
        </article>
      })}</div><div className="panel-bottom"><span>Health is not continuous monitoring. Event recency is not a heartbeat.</span><span>Resource telemetry unavailable</span></div>
    </PanelContent>
  </Card>
}

export default function CommandCenter() {
  const dashboard = useCommandCenter()
  const { status, panels, bounds, updatedAt } = dashboard
  const loading = status === 'loading'
  const issue = ['partial', 'error', 'offline'].includes(status)
  return <div className="page cc-page"><div className="page-header"><div><div className="page-eyebrow"><span />SECURITY OPERATIONS</div><h1>SOC command center</h1><p>Your security posture, grounded in evidence.</p></div><div className="page-actions"><Badge tone="accent">Read-only console</Badge><Button icon={RefreshCw} onClick={dashboard.refresh} disabled={loading || status === 'offline'}>{loading ? 'Refreshing…' : 'Refresh data'}</Button></div></div>
    <div className="cc-controls"><div className="cc-range-controls"><CalendarDays size={15} /><Select label="Dashboard time range" value={dashboard.range} onChange={event => dashboard.setRange(event.target.value)}>{Object.entries(TIME_RANGES).map(([key, value]) => <option key={key} value={key}>{value.label}</option>)}</Select><span className="cc-timezone mono">UTC</span></div>
      <div className="cc-refresh-controls"><span>Auto-refresh</span><Select label="Auto-refresh interval" value={dashboard.interval} onChange={event => dashboard.setInterval(Number(event.target.value))}><option value="0">Off</option><option value="30000">30 seconds</option><option value="60000">1 minute</option><option value="300000">5 minutes</option></Select></div>
    </div>
    <div className="cc-sync-line" role="status"><span className={`cc-sync-dot ${status}`} />{loading ? 'Retrieving current API results…' : status === 'ready' ? 'Dashboard APIs responding' : status === 'partial' ? 'Some data sources are unavailable' : status === 'offline' ? 'Browser is offline' : 'Dashboard data is unavailable'}
      <span className="cc-updated mono">{updatedAt ? `Last completed check ${timestamp(updatedAt)}` : 'No completed check'}</span></div>
    {issue && <div className="cc-connectivity-alert" role="alert"><WifiOff size={18} /><div><strong>{status === 'partial' ? 'Partial results — check unavailable panels' : 'Connection interrupted'}</strong><p>{status === 'offline' ? 'Reconnect to resume updates. Previously loaded values are hidden.' : 'Unavailable panels show no previous values. Successful panels show their latest response; refresh to retry.'}</p></div>{status !== 'offline' && <Button onClick={dashboard.refresh}>Retry</Button>}</div>}
    <ExecutiveMetrics panel={panels.overview} loading={loading} />
    <div className="cc-analytics-grid"><DetectionActivity panel={panels.trends} loading={loading} /><SeverityDistribution panel={panels.severity} loading={loading} /></div>
    <RecentIncidents panel={panels.incidents} loading={loading} />
    <NodeHealth panel={panels.nodes} loading={loading} />
    <div className="cc-data-note"><Database size={13} /><p>Detections use event time; incidents use creation time. Range <span className="mono">{bounds ? `${timestamp(bounds.from)} → ${timestamp(bounds.to)}` : 'pending'}</span>. Each API response is a separate database snapshot.</p></div>
  </div>
}
