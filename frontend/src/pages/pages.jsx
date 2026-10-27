
import { Link } from 'react-router-dom'
import { Activity, ArrowRight, ArrowUpRight, Boxes, CalendarDays, CircleDot, Database, FileSearch, Fingerprint,
  GitPullRequestArrow, Layers, LockKeyhole, Network, Radio, RefreshCw, ScanLine, Search, Server, Shield, ShieldCheck, Sparkles, Workflow } from 'lucide-react'
import { Badge, Button, Card, DataTable, EmptyState, ErrorState, Pagination, SearchInput, Select, Skeleton } from '../components/ui'



function PageHeader({ eyebrow = 'Security operations', title, description, children }) {
  return <div className="page-header"><div><div className="page-eyebrow"><span />{eyebrow}</div><h1>{title}</h1><p>{description}</p></div><div className="page-actions">{children}</div></div>
}

function FoundationNote() {
  return <div className="foundation-note"><CircleDot size={14} /><span>Interface foundation <span className="note-dot">·</span> Stored-data views connect in Step 3. No sample security data is shown.</span></div>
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
