import { useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import { Activity, ArrowRight, ArrowUpRight, Boxes, CalendarDays, CircleDot, Database, FileSearch, Fingerprint,
  GitPullRequestArrow, Layers, LockKeyhole, Network, Radio, RefreshCw, ScanLine, Search, Server, Shield, ShieldCheck, Sparkles, Workflow } from 'lucide-react'
import { Badge, Button, Card, DataTable, EmptyState, ErrorState, Pagination, SearchInput, Select, Skeleton } from '../components/ui'
import ChartFrame from '../components/ChartFrame'
import { useConnection } from '../hooks/useConnection'

function PageHeader({ eyebrow = 'Security operations', title, description, children }) {
  return <div className="page-header"><div><div className="page-eyebrow"><span />{eyebrow}</div><h1>{title}</h1><p>{description}</p></div><div className="page-actions">{children}</div></div>
}

function FoundationNote() {
  return <div className="foundation-note"><CircleDot size={14} /><span>Interface foundation <span className="note-dot">·</span> Stored-data views connect in Step 3. No sample security data is shown.</span></div>
}

function ConnectionButton() {
  const connection = useConnection()
  return <Button icon={RefreshCw} onClick={connection.check} disabled={connection.status === 'checking'} className={connection.status === 'checking' ? 'is-checking' : ''}>
    {connection.status === 'checking' ? 'Checking…' : 'Check connection'}</Button>
}

function ConnectionPanel() {
  const connection = useConnection()
  const checked = connection.status !== 'idle' && connection.status !== 'checking'
  return <Card title="Workspace readiness" subtitle="An explicit check of the central backend." className="readiness-panel">
    <div className="readiness-content">{connection.status === 'checking' ? <Skeleton lines={2} /> : <>
      <div className="readiness-row"><span><Database size={15} /> Database connectivity</span><Badge tone={connection.database === 'Connected' ? 'success' : 'neutral'} dot>{connection.database}</Badge></div>
      <div className="readiness-row"><span><Layers size={15} /> Schema readiness</span><Badge tone={connection.schema === 'Ready' ? 'success' : 'neutral'} dot>{connection.schema}</Badge></div>
    </>}
      {connection.error && <ErrorState message={connection.error} onRetry={connection.check} />}
      <p className="readiness-footnote">{checked ? <>Checked <time className="mono" dateTime={connection.checkedAt}>{new Date(connection.checkedAt).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}</time>. Detection-node health is checked separately.</> : 'No automatic polling. Your services stay under your control.'}</p>
    </div>
  </Card>
}

function ArchitectureMap() {
  const sources = [
    { icon: Fingerprint, title: 'Authentication', detail: 'Identity & login signals' },
    { icon: Network, title: 'Network', detail: 'Traffic & flow signals' },
    { icon: Shield, title: 'Web', detail: 'Request & behavior signals' },
  ]
  return <div className="architecture-map"><div className="source-stack">{sources.map(({ icon: Icon, title, detail }) => <div className="source-tile" key={title}>
    <span className="source-icon"><Icon size={18} strokeWidth={1.6} /></span><div><strong>{title}</strong><small>{detail}</small></div><span className="source-port" role="img" aria-label="Connection not checked" />
  </div>)}</div><div className="map-connectors" aria-hidden="true"><i /><i /><i /><b /></div><div className="soc-core"><div className="soc-core-icon"><ShieldCheck size={28} strokeWidth={1.3} /></div><span className="eyebrow">CENTRAL SOC</span><strong>One security picture</strong><p>Correlation & incident management</p><div className="core-tags"><span>Flask</span><span>PostgreSQL</span></div></div></div>
}

export function CommandCenter() {
  return <div className="page"><PageHeader title="SOC command center" description="A unified workspace for distributed security operations.">
    <Badge>Local workspace</Badge><ConnectionButton /></PageHeader><FoundationNote />
    <div className="metric-strip" aria-label="Metrics awaiting integration">{[
      ['Stored detections', 'Event records across all nodes', Fingerprint], ['Unresolved incidents', 'Correlated security evidence', ShieldCheck],
      ['Observed sources', 'Distinct event source addresses', ScanLine], ['Node availability', 'Explicit service health checks', Radio],
    ].map(([title, subtitle, Icon]) => <div className="metric" key={title}><div className="metric-label">{title}<Icon size={15} /></div><span className="metric-value">—</span><p>{subtitle}</p><span className="metric-state">Not loaded</span></div>)}</div>
    <div className="command-grid"><Card eyebrow="Distributed detection" title="Connected by architecture" subtitle="Independent detection. Centralized context." action={<Badge tone="accent">System topology</Badge>}><ArchitectureMap />
      <div className="panel-bottom"><span><LockKeyhole size={13} /> Architecture view · not a live status map</span><Link to="/nodes" className="text-link">Explore nodes <ArrowUpRight size={14} /></Link></div>
    </Card><ConnectionPanel /></div>
    <div className="overview-lower"><Card title="Detection activity" subtitle="Stored events over time" action={<span className="quiet-label mono">UTC</span>}><ChartFrame /></Card>
      <Card title="Investigation workspace" subtitle="From a signal to a clearer picture."><div className="investigation-preview"><span className="investigation-symbol"><FileSearch size={29} strokeWidth={1.2} /></span><h3>Evidence, in context.</h3><p>Review incident severity, contributing detections, triggered rules, and timestamps in one focused view.</p><Link className="button button-secondary" to="/investigation">Open investigation <ArrowRight size={14} /></Link></div></Card>
    </div>
  </div>
}

const incidentColumns = [{ key: 'id', label: 'Incident', mono: true }, { key: 'severity', label: 'Severity' }, { key: 'source_ip', label: 'Source IP', mono: true }, { key: 'nodes', label: 'Nodes involved' }, { key: 'status', label: 'Status' }, { key: 'alert_time', label: 'Created · UTC', mono: true }]
const detectionColumns = [{ key: 'id', label: 'Event ID', mono: true }, { key: 'node', label: 'Detection node' }, { key: 'source_ip', label: 'Source IP', mono: true }, { key: 'attack_type', label: 'Attack type' }, { key: 'risk_score', label: 'Risk score', align: 'right' }, { key: 'timestamp', label: 'Event time · UTC', mono: true }]

export function RecordExplorer({ kind }) {
  const incident = kind === 'incidents'
  const [query, setQuery] = useState('')
  const [filter, setFilter] = useState('all')
  const [range, setRange] = useState('24h')
  return <div className="page"><PageHeader title={incident ? 'Incident management' : 'Detection explorer'} description={incident ? 'Prioritize correlated threats. Investigate the evidence behind every alert.' : 'A clear record of security signals across authentication, network, and web.'}>
    <Badge tone="accent">Read-only workspace</Badge></PageHeader><FoundationNote />
    <Card className="explorer-panel"><div className="explorer-toolbar"><div className="explorer-title"><h2>{incident ? 'Incident register' : 'Detection history'}</h2><span className="quiet-label">Stored records</span></div><span className="quiet-label">Filters apply when data is connected</span></div>
      <div className="filter-bar"><SearchInput label={incident ? 'Search incidents' : 'Search detections'} placeholder={incident ? 'Search incident or source IP…' : 'Search attack type or source IP…'} value={query} onChange={e => setQuery(e.target.value)} />
        <Select label={incident ? 'Severity' : 'Detection node'} value={filter} onChange={e => setFilter(e.target.value)}><option value="all">{incident ? 'All severities' : 'All nodes'}</option>
          {incident ? ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map(value => <option key={value}>{value}</option>) : ['Authentication', 'Network', 'Web'].map(value => <option key={value}>{value}</option>)}</Select>
        <div className="date-filter"><CalendarDays size={14} /><Select label="Time range" value={range} onChange={e => setRange(e.target.value)}><option value="24h">Last 24 hours</option><option value="7d">Last 7 days</option><option value="all">All time</option></Select></div>
        {(query || filter !== 'all' || range !== '24h') && <Button variant="ghost" onClick={() => { setQuery(''); setFilter('all'); setRange('24h') }}>Reset</Button>}
      </div>
      <DataTable columns={incident ? incidentColumns : detectionColumns} empty={<EmptyState icon={incident ? ShieldCheck : Fingerprint} title={incident ? 'Your incident workspace is ready' : 'A focused view of every signal'}
        description={incident ? 'Stored incidents will appear here once the data view is connected. No incident records have been requested.' : 'Explore real detections, rule evidence, and model scores when the data view is connected in Step 3.'} action={<span className="empty-tag"><Database size={12} /> Awaiting data integration</span>} />} />
      <Pagination />
    </Card><div className="context-note"><LockKeyhole size={14} /><p>This workspace is read-only. Status changes, response actions, and enforcement are not available.</p></div>
  </div>
}

export function Investigation() {
  const { incidentId } = useParams()
  return <div className="page"><PageHeader title="Incident investigation" description="Follow the evidence across your distributed detection layers."><Link to="/incidents" className="button button-secondary">Incident register <ArrowUpRight size={14} /></Link></PageHeader><FoundationNote />
    <div className="investigation-grid"><Card title="Investigation canvas" subtitle={incidentId ? `Incident reference: ${incidentId.slice(0, 32)}` : 'Select an incident to begin'}>
      <EmptyState icon={ScanLine} title={incidentId ? 'Incident data is not loaded' : 'Every investigation starts with evidence.'} description="The investigation view will bring together stored incident context, linked detections, rules, and event timestamps. Select a real record after Step 3 integration."
        action={<Link to="/incidents" className="button button-primary">Browse incidents <ArrowRight size={14} /></Link>} />
    </Card><Card title="Evidence context" subtitle="The record remains the source of truth."><div className="evidence-sections">{[[ShieldCheck, 'Incident context', 'Stored severity, score, and status'], [Fingerprint, 'Related detections', 'Linked evidence across the three nodes'], [Activity, 'Event timestamps', 'Event, creation, and last-update times']].map(([Icon, title, desc]) => <div className="info-line" key={title}><Icon size={17} /><div><strong>{title}</strong><p>{desc}</p></div></div>)}
      <div className="honesty-note">A historical change log is not stored by the backend. The interface will not reconstruct one.</div></div></Card></div>
  </div>
}

export function NodeMonitoring() {
  return <div className="page"><PageHeader title="Node monitoring" description="Independent detection services. A shared operational context."><Badge tone="accent">Distributed architecture</Badge></PageHeader><FoundationNote />
    <div className="node-grid">{[[Fingerprint, 'Authentication node', 'authentication_node', 'Login activity & identity signals'], [Network, 'Network node', 'network_node', 'Traffic patterns & flow behavior'], [Shield, 'Web node', 'web_node', 'Request patterns & web behavior']].map(([Icon, title, id, desc]) => <Card key={id} className="node-card"><div className="node-card-top"><span className="node-icon"><Icon size={22} strokeWidth={1.5} /></span><Badge dot>Not checked</Badge></div>
      <h2>{title}</h2><p className="node-description">{desc}</p><code>{id}</code><div className="node-values"><div><span>Service health</span><span>Not checked</span></div><div><span>Stored detections</span><span className="mono">—</span></div><div><span>Latest event</span><span className="mono">—</span></div></div>
      <div className="node-footnote"><Server size={13} /> Health and stored activity connect in Step 3</div>
    </Card>)}</div><Card title="Availability is not activity" subtitle="Two different signals, clearly separated."><div className="node-explanation"><div><Radio size={19} /><h3>Service health</h3><p>A health check tells you whether the node responds. It is an explicit, time-bounded check of the service.</p></div><div><Database size={19} /><h3>Stored event activity</h3><p>Event counts and timestamps come from saved detections. A recent event is not a heartbeat or proof of availability.</p></div><div><Boxes size={19} /><h3>Only available information</h3><p>CPU, memory, uptime, packet rates, and collector telemetry are not provided by the current backend.</p></div></div></Card>
  </div>
}

export function FutureCapability({ approval = false }) {
  const Icon = approval ? GitPullRequestArrow : Sparkles
  return <div className="page"><PageHeader eyebrow="Intelligence workspace" title={approval ? 'Human approval center' : 'Agentic AI operations'} description={approval ? 'A deliberate checkpoint for future analyst-governed actions.' : 'A dedicated workspace for future agent-assisted security operations.'}><Badge tone="warning" dot>Not implemented</Badge></PageHeader>
    <section className="capability-panel"><div className="capability-overline"><span className="capability-line" /><span>RESERVED CAPABILITY</span><span className="capability-line" /></div><div className="capability-icon"><Icon size={32} strokeWidth={1.3} /></div>
      <h2>{approval ? 'Human judgment. By design.' : 'Intelligence, with oversight.'}</h2><p>{approval ? 'An approval workflow will belong here when the backend supports it. There are currently no approval records, pending requests, or action endpoints.' : 'This workspace is reserved for agentic AI capabilities. The backend does not yet provide AI decisions, agent runs, or LangGraph orchestration.'}</p>
      <Badge><LockKeyhole size={11} /> Backend capability unavailable</Badge>
      <div className="capability-principles">{(approval ? [[ShieldCheck, 'Explicit authorization', 'No action without an approved workflow.'], [FileSearch, 'Traceable decisions', 'Only real, persisted approval records.']] : [[Workflow, 'Connected to evidence', 'Future decisions must reference real signals.'], [ShieldCheck, 'Analyst oversight', 'No autonomous response is enabled.']]).map(([ItemIcon, title, desc]) => <div key={title}><ItemIcon size={18} /><strong>{title}</strong><span>{desc}</span></div>)}</div>
      <Link to="/command-center" className="text-link">Return to command center <ArrowRight size={14} /></Link>
    </section>
  </div>
}

export function NotFound() {
  return <div className="page"><PageHeader title="Page not found" description="This address does not belong to the current workspace." /><Card><EmptyState icon={Search} title="Let’s get you back to operations." description="Use the navigation to open an available workspace." action={<Link className="button button-primary" to="/command-center">Command center <ArrowRight size={14} /></Link>} /></Card></div>
}
