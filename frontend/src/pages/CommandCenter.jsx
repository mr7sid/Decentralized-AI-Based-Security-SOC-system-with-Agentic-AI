import useResponseSummary from '../hooks/useResponseSummary'
import { pktTimestamp, pktClock, parsedTime } from '../services/time'
import { NodeLabel } from '../components/IncidentControls'
import { Link } from 'react-router-dom'
import { Activity, ArrowUpRight, CalendarDays, Database, Fingerprint, Network, Radio, RefreshCw, ScanLine, Shield, ShieldCheck, WifiOff } from 'lucide-react'
import { Area, AreaChart, CartesianGrid, Cell, Pie, PieChart, XAxis, YAxis } from 'recharts'
import { Badge, Button, Card, DataTable, EmptyState, ErrorState, RiskIndicator, Select, SeverityBadge, Skeleton } from '../components/ui'
import ChartFrame, { chartTheme, SocTooltip } from '../components/ChartFrame'
import useCommandCenter from '../hooks/useCommandCenter'
import { TIME_RANGES, scopedRecordsPath, criticalIncidentCount } from '../services/commandCenter'
import '../styles/command-center.css'

const NODE_META = {
  authentication_node: { name: 'Authentication', icon: Fingerprint, color: 'var(--accent)' },
  network_node: { name: 'Network', icon: Network, color: 'var(--series-network)' },
  web_node: { name: 'Web', icon: Shield, color: 'var(--series-web)' },
}
const SEVERITY_COLORS = { CRITICAL: 'var(--critical)', HIGH: 'var(--high)', MEDIUM: 'var(--warning)', LOW: 'var(--success)' }
const HEALTH = {
  healthy: { label: 'Healthy', tone: 'success' }, unreachable: { label: 'Unreachable', tone: 'critical' },
  invalid_response: { label: 'Invalid response', tone: 'warning' }, not_configured: { label: 'Not configured', tone: 'neutral' },
}
const number = value => value === null || value === undefined ? '—' : value.toLocaleString()
const timestamp = pktTimestamp
const clock = pktTimestamp

function PanelContent({ panel, loading, icon, title, empty, children }) {
  if (loading) return <div className="cc-loading"><Skeleton lines={4} /></div>
  if (panel?.error || !panel?.data) return <div className="cc-panel-error"><ErrorState message={panel?.error || 'Data is unavailable. Refresh when the connection is restored.'} /></div>
  if (empty) return <EmptyState icon={icon} title={title} description="No stored records fall within the selected time range." compact />
  return children
}

function ExecutiveMetrics({ panel, nodes, response, loading }) {
  const data = panel?.data
  const healthy = nodes?.data?.items?.filter(item => item.health.status === 'healthy').length
  const metrics = [
    { label: 'Total detections', value: data?.detections.total, icon: Fingerprint, note: 'Stored events · selected range', to: '/detections' },
    { label: 'Active incidents', value: data?.incidents.unresolved, icon: ShieldCheck, note: 'Current status · created in range', to: '/incidents' },
    { label: 'Critical threats', value: criticalIncidentCount(data), icon: Shield, note: 'Current severity · created in range', to: '/incidents?severity=CRITICAL', tone: 'critical' },
    { label: 'Pending approvals', value: response.authenticated ? response.data?.approvals?.total : null, icon: ScanLine, note: response.authenticated ? 'Current · authorized assets' : 'Analyst sign in required', to: '/approvals', tone: 'warning' },
    { label: 'Active IP blocks', value: response.authenticated ? response.data?.blocks?.total : null, icon: ShieldCheck, note: response.authenticated ? 'Current · includes simulated records' : 'Analyst sign in required', to: '/blocks' },
    { label: 'Detection nodes online', value: healthy, icon: Network, note: 'Reachable health endpoints · not traffic coverage', to: '/nodes', tone: 'success' },
  ]
  return <><div className="metric-strip cc-metrics" aria-label="Executive statistics">{metrics.map(({ label, value, icon: Icon, note, to, tone }) => <Link className={`metric metric-${tone || 'neutral'}`} to={to.startsWith('/incidents') || to.startsWith('/detections') ? scopedRecordsPath(to, response.bounds) : to} key={label}>
    <div className="metric-label">{label}<Icon size={16} aria-hidden="true" /></div>
    {loading ? <Skeleton lines={1} /> : <span className={`metric-value ${value != null ? "has-value" : ""}`}>{number(value)}</span>}<p>{note}</p>
  </Link>)}</div>{panel?.error && <div className="cc-inline-error" role="alert">Overview unavailable: {panel.error}</div>}</>
}
function ActionRequired({ response, loading }) {
  const critical = response.data?.critical
  return <Card className="action-required" title="Requires Attention" subtitle="Current security priorities">
    <div className="action-grid"><Link to={scopedRecordsPath('/incidents?severity=CRITICAL&status=NEW', response.bounds)} className="action-item"><span className="action-symbol critical"><Shield size={18} /></span><div><strong>Critical new incidents</strong><p>{critical?.total === null || !critical ? 'Count unavailable' : `${number(critical.total)} in selected range`} · review stored evidence</p></div><span className="action-link">Review incidents <ArrowUpRight size={13} /></span></Link>
    <Link to="/approvals" className="action-item"><span className="action-symbol warning"><ScanLine size={18} /></span><div><strong>Pending block approvals</strong><p>{response.authenticated ? response.data?.approvals?.total == null ? 'Count unavailable' : `${number(response.data.approvals.total)} requests · authorized assets` : 'Sign in to read your authorized queue'}</p></div><span className="action-link">{response.authenticated ? 'Review' : 'Sign in'}</span></Link>
    <Link to="/approvals?records=executions&status=FAILED" className="action-item"><span className="action-symbol critical"><ShieldCheck size={18} /></span><div><strong>Failed enforcement</strong><p>{response.authenticated ? response.data?.failures?.total == null ? 'Count unavailable' : `${number(response.data.failures.total)} stored failures · inspect before retry` : 'Analyst access required · status not inferred'}</p></div><span className="action-link">Inspect</span></Link></div>
    {loading && <p className="action-loading" role="status">Reading operational queues…</p>}
  </Card>
}

function DetectionActivity({ panel, loading }) {
  const items = panel?.data?.items || []
  const series = items.map(item => ({ at: item.bucket_start, ...Object.fromEntries(Object.keys(NODE_META).map(key => [key, item.detections.by_node[key] || 0])), total: item.detections.total }))
  const total = items.reduce((sum, item) => sum + item.detections.total, 0)
  // Preserve totals for any legacy/other sender names without inventing attribution.
  const other = items.some(item => Object.keys(item.detections.by_node).some(key => !NODE_META[key]))
  if (other) series.forEach((row, index) => { row.other = Object.entries(items[index].detections.by_node).reduce((sum, [node, count]) => sum + (NODE_META[node] ? 0 : count), 0) })
  return <Card title="Detection activity" subtitle="Stored event history · event timestamps in PKT" action={<span className="cc-chart-total mono">{loading ? 'Loading' : panel?.data ? `${number(total)} events` : 'Unavailable'}</span>}>
    <PanelContent panel={panel} loading={loading} icon={Activity} title="No detection activity" empty={!total}>
      <div className="cc-chart-legend">{Object.entries(NODE_META).map(([key, node]) => <span key={key}><i style={{ background: node.color }} />{node.name}</span>)}{other && <span><i style={{ background: 'var(--text-secondary)' }} />Other stored nodes</span>}</div>
      <ChartFrame><AreaChart data={series} margin={{ top: 12, right: 8, left: -20, bottom: 4 }} accessibilityLayer>
        <CartesianGrid stroke={chartTheme.grid} strokeDasharray="3 5" vertical={false} opacity={.55} />
        <XAxis dataKey="at" tick={chartTheme.tick} tickLine={false} axisLine={false} minTickGap={38} tickFormatter={value => panel.data.interval === 'day' ? new Date(value).toLocaleDateString('en-GB', { timeZone: 'Asia/Karachi', day: '2-digit', month: 'short' }) : pktClock(value)} dy={10} />
        <YAxis tick={chartTheme.tick} tickLine={false} axisLine={false} allowDecimals={false} />
        <SocTooltip labelFormatter={clock} />
        {Object.entries(NODE_META).map(([key, node]) => <Area type="stepAfter" key={key} name={node.name} dataKey={key} stroke={node.color} fill={node.color} fillOpacity={.07} strokeWidth={2} dot={series.length === 1 ? { r: 3 } : false} activeDot={{ r: 4 }} isAnimationActive={false} />)}
        {other && <Area type="stepAfter" name="Other stored nodes" dataKey="other" stroke="var(--text-secondary)" fill="var(--text-secondary)" fillOpacity={.04} isAnimationActive={false} />}
      </AreaChart></ChartFrame><div className="cc-chart-caption">Hourly or daily bucket counts · step lines preserve sparse activity; empty buckets are zero. Not live traffic.</div>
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
      </div><p className="cc-chart-caption">Current incident severity, not severity at creation. No history is reconstructed.</p>
    </PanelContent>
  </Card>
}

const columns = [
  { key: 'id', label: 'ID', mono: true, render: value => <Link className="cc-record-id" to={`/incidents/${value}`}>INC-{value}</Link> },
  { key: 'alert_name', label: 'Threat type', render: (value, row) => <Link className="cc-incident-link" to={`/incidents/${row.id}`}><strong>{value}<ArrowUpRight size={12} /></strong></Link> },
  { key: 'severity', label: 'Severity', render: value => <SeverityBadge severity={value} /> },
  { key: 'source_ip', label: 'Source IP', mono: true },
  { key: 'correlation_risk_score', label: 'Score', render: value => <RiskIndicator score={value} /> },
  { key: 'nodes_involved', label: 'Nodes', render: value => <div className="incident-node-list">{value?.map(node => <NodeLabel key={node} node={node} compact />)}</div> },
  { key: 'status', label: 'Status', render: value => <Badge>{value}</Badge> },
  { key: 'last_updated', label: 'Time · PKT', mono: true, render: value => <time dateTime={value} title={timestamp(value)}>{pktClock(value)}<small className="record-date">{parsedTime(value)?.toLocaleDateString("en-GB", { timeZone: "Asia/Karachi", day: "2-digit", month: "short" }) || "Not available"}</small></time> },
  { key: 'action', label: 'Action', render: (_, row) => <Link className="record-open" aria-label={`Investigate incident ${row.id}`} to={`/incidents/${row.id}`}><ArrowUpRight size={15} /></Link> },
]

function RecentIncidents({ panel, loading, bounds }) {
  return <Card title="Recent incidents" subtitle="Latest five by creation time · current severity and status" action={<Link to={scopedRecordsPath('/incidents', bounds)} className="text-link">Incident register <ArrowUpRight size={14} /></Link>} className="cc-incidents">
    <PanelContent panel={panel} loading={loading} icon={ShieldCheck} title="No incidents in this range" empty={!panel?.data?.items.length}>
      <DataTable columns={columns} rows={panel?.data?.items || []} />
    </PanelContent><div className="panel-bottom"><span><Database size={13} /> Stored incident records · read-only</span><span>Open an incident to investigate stored evidence</span></div>
  </Card>
}

function NodeHealth({ panel, loading }) {
  const items = panel?.data?.items || []
  return <Card title="Detection node health" subtitle="Point-in-time health probes · stored activity uses the selected range" action={<Link to="/nodes" className="text-link">Node workspace <ArrowUpRight size={14} /></Link>}>
    <PanelContent panel={panel} loading={loading} icon={Radio} title="No node information returned" empty={!items.length}>
      <div className="cc-nodes">{Object.entries(NODE_META).map(([key, { name, icon: Icon }]) => {
        const item = items.find(node => node.node === key)
        const health = HEALTH[item?.health.status] || { label: 'Unknown', tone: 'neutral' }
        return <article className="cc-node" key={key}><div className="cc-node-heading"><span className="cc-node-symbol"><Icon size={19} /></span><h3>{name} ML Node<small className="mono">{key}</small></h3><Badge tone={health.tone} dot>{health.label}</Badge></div>
          <dl><div><dt>Stored detections</dt><dd className="mono">{number(item?.stored_activity.detection_count)}</dd></div><div><dt>Latest stored event · PKT</dt><dd className="mono">{timestamp(item?.stored_activity.latest_event_timestamp)}</dd></div></dl>
          <p className="node-availability-note">Model load state: not supplied · Live collector: not supplied</p><div className="cc-node-checked"><Radio size={11} /><span>Health checked <time className="mono" dateTime={item?.health.checked_at}>{timestamp(item?.health.checked_at)}</time></span></div>
        </article>
      })}</div><div className="panel-bottom"><span>Health is not continuous monitoring. Event recency is not a heartbeat.</span><span>Resource telemetry unavailable</span></div>
    </PanelContent>
  </Card>
}

export default function CommandCenter() {
  const dashboard = useCommandCenter()
  const response = useResponseSummary(dashboard.bounds)
  const { status, panels, bounds, updatedAt } = dashboard
  const loading = status === 'loading'
  const issue = ['partial', 'error', 'offline'].includes(status)
  return <div className="page cc-page"><section className="overview-heading" aria-label="Overview controls"><div className="overview-title"><h1>Overview</h1><p>AI-Powered Security Monitoring</p></div><div className="overview-tools"><div className="cc-range-controls"><CalendarDays size={15} /><Select label="Dashboard time range" value={dashboard.range} onChange={event => dashboard.setRange(event.target.value)}>{Object.entries(TIME_RANGES).map(([key, value]) => <option key={key} value={key}>{value.label}</option>)}</Select><Button icon={RefreshCw} onClick={dashboard.refresh} disabled={loading || status === 'offline'}>{loading ? 'Refreshing…' : 'Refresh data'}</Button></div><div className="cc-refresh-controls"><span>Auto-refresh</span><Select label="Auto-refresh interval" value={dashboard.interval} onChange={event => dashboard.setInterval(Number(event.target.value))}><option value="0">Off</option><option value="5000">5 seconds</option><option value="10000">10 seconds</option><option value="30000">30 seconds</option><option value="60000">1 minute</option><option value="300000">5 minutes</option></Select></div></div></section>
    <div className="cc-sync-line" role="status"><span className={`cc-sync-dot ${status}`} />{loading ? 'Retrieving current API results…' : status === 'ready' ? 'Dashboard APIs responding' : status === 'partial' ? 'Some data sources are unavailable' : status === 'offline' ? 'Browser is offline' : 'Dashboard data is unavailable'}<span className="cc-timezone">PKT (UTC+05:00)</span><span className="cc-updated mono">{updatedAt ? `Last successful refresh ${timestamp(updatedAt)}` : 'No completed check'}</span></div>
    {issue && <div className="cc-connectivity-alert" role="alert"><WifiOff size={18} /><div><strong>{status === 'partial' ? 'Partial results — check unavailable panels' : 'Connection interrupted'}</strong><p>{status === 'offline' ? 'Reconnect to resume updates. Previously loaded values are hidden.' : 'Unavailable panels show no previous values. Successful panels show their latest response; refresh to retry.'}</p></div>{status !== 'offline' && <Button onClick={dashboard.refresh}>Retry</Button>}</div>}
    <ExecutiveMetrics panel={panels.overview} nodes={panels.nodes} response={response} loading={loading} /><div className="overview-workbench"><ActionRequired response={response} loading={response.loading} /><RecentIncidents panel={panels.incidents} loading={loading} bounds={bounds} /></div>
    <div className="cc-analytics-grid"><DetectionActivity panel={panels.trends} loading={loading} /><SeverityDistribution panel={panels.severity} loading={loading} /></div>

    <NodeHealth panel={panels.nodes} loading={loading} />
    <div className="cc-data-note"><Database size={13} /><p>Detections use event time; incidents use creation time. Range <span className="mono">{bounds ? `${timestamp(bounds.from)} → ${timestamp(bounds.to)}` : 'pending'}</span>. Each API response is a separate database snapshot.</p></div>
  </div>
}
