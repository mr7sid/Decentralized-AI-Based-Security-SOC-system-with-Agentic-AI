import { useAnalyst } from '../hooks/useAnalyst'
import useAgentAction from '../hooks/useAgentAction'
import { agent } from '../services/agent'
import { pktClock } from '../services/time'
import { useEffect, useId, useRef, useState } from 'react'
import { Link, NavLink, Outlet, useLocation } from 'react-router-dom'
import { Activity, ArrowUpRight, ChevronRight, ChevronsLeft, ChevronsRight, CircleHelp, Command, Database,
  Fingerprint, GitPullRequestArrow, Globe, LayoutDashboard, LockKeyhole, Menu, Network, Radio, RefreshCw, ScanLine, Shield, ShieldCheck, Sparkles } from 'lucide-react'
import { Badge, Button, Dialog, IconButton } from '../components/ui'
import { useConnection } from '../hooks/useConnection'
import { HEALTH_STATES } from '../services/nodes'
import { NODE_NAMES, pktTimestamp } from '../services/incidents'
import '../styles/refinement.css'
import '../styles/final-layout.css'

export const navigation = [
  { label: 'Overview', items: [{ to: '/command-center', label: 'Overview', context: 'Overview', icon: LayoutDashboard }] },
  { label: 'Security', items: [
    { to: '/incidents', label: 'Incidents', context: 'Incidents', icon: ShieldCheck },
    { to: '/detections', label: 'Detections', context: 'Detections', icon: Fingerprint },
    { to: '/nodes', label: 'Node Monitoring', context: 'Node Monitoring', icon: Network },
  ] },
  { label: 'AI & response', items: [
    { to: '/ai-operations', label: 'AI Investigations', context: 'AI Investigations', icon: Sparkles },
    { to: '/approvals', label: 'Human Approvals', context: 'Human Approvals', icon: GitPullRequestArrow },
    { to: '/blocks', label: 'IP Block Management', context: 'IP Block Management', icon: Shield },
  ] },
  { label: 'System', items: [{ to: '/approvals?records=audit', label: 'Audit History', context: 'Audit History', icon: ScanLine }] },
]
function activeLink(to, route) {
  const [path, query] = to.split('?')
  if (path === '/approvals') return route.pathname === path && (query ? new URLSearchParams(route.search).get('records') === 'audit' : new URLSearchParams(route.search).get('records') !== 'audit')
  return route.pathname === path || route.pathname.startsWith(path + '/') || (path === '/incidents' && route.pathname === '/investigation')
}

function Sidebar({ collapsed = false, onNavigate, onToggle }) {
  const route = useLocation()
  const connection = useConnection()
  const monitoring = connection.nodes
  const [healthOpen, setHealthOpen] = useState(false)
  const healthId = useId()
  const healthExpanded = healthOpen && !collapsed
  const rows = monitoring.status === 'ready' ? monitoring.data?.data.items : null
  const healthyCount = Object.keys(NODE_NAMES).filter(key => rows?.some(row => row.node === key && row.health.status === 'healthy')).length
  const healthSummary = rows ? `${healthyCount}/3 Healthy` : monitoring.status === 'offline' ? 'Offline' : monitoring.loading ? 'Checking' : 'Unavailable'
  const healthTone = rows ? healthyCount === 3 ? 'success' : 'warning' : 'neutral'
  return <aside className={`sidebar ${collapsed ? 'is-collapsed' : ''}`} aria-label="Application sidebar">
    <Link to="/command-center" className="brand" aria-label="SOC Dashboard" onClick={onNavigate}>
      <span className="brand-copy"><strong>SOC Dashboard</strong><small>AI-Powered Security Monitoring</small></span><span className="brand-compact" aria-hidden="true">SOC</span>
    </Link>
    <nav aria-label="Main navigation">{navigation.map(group => <div className="nav-group" key={group.label}>
      <p className="nav-label">{group.label}</p>{group.items.map(({ to, label, icon: Icon, future }) => <NavLink key={to} to={to} end={!['/detections', '/ai-operations', '/blocks'].includes(to)}
        className={() => `nav-link ${activeLink(to, route) ? 'active' : ''}`}
        aria-current={activeLink(to, route) ? 'page' : false} aria-label={label} title={collapsed ? label : undefined} onClick={onNavigate}>
        <Icon size={18} strokeWidth={1.65} aria-hidden="true" /><span className="nav-text">{label}</span>{future && <span className="nav-future" aria-label="Not yet implemented"><LockKeyhole size={11} /></span>}
      </NavLink>)}</div>)}</nav>
    <div className="sidebar-bottom"><section className={`sidebar-health sidebar-health-compact summary-${healthTone}`} aria-label="Detection service health"><div className="sidebar-health-heading">
      <button type="button" className="sidebar-health-toggle" aria-expanded={healthExpanded} aria-controls={healthId} aria-label={`Node Health, ${healthSummary}${healthTone === 'warning' ? ', attention required' : ''}`} title={`Node Health: ${healthSummary}`} onClick={() => { if (collapsed) { onToggle?.(); setHealthOpen(true) } else setHealthOpen(value => !value) }}>
        <span className="status-dot" aria-hidden="true" /><span className="sidebar-health-summary"><strong>Node Health</strong><small aria-live="polite">{healthSummary}{healthTone === 'warning' && <span> · Attention required</span>}</small></span><ChevronRight size={14} className="health-chevron" aria-hidden="true" />
      </button><IconButton label="Refresh sidebar node health" onClick={monitoring.refresh} disabled={monitoring.loading || monitoring.refreshing || monitoring.status === 'offline'}><RefreshCw size={13} /></IconButton></div>
      <div id={healthId} className={`sidebar-health-disclosure ${healthExpanded ? 'is-open' : ''}`} aria-hidden={!healthExpanded} inert={!healthExpanded ? true : undefined}><div className="sidebar-health-details">
      {Object.entries(NODE_NAMES).map(([key, name]) => {
        const item = rows?.find(row => row.node === key)
        const state = item ? HEALTH_STATES[item.health.status] : { label: monitoring.loading ? 'Checking' : monitoring.status === 'offline' ? 'Offline' : 'Unavailable', tone: 'neutral' }
        return <Link key={key} to="/nodes" onClick={onNavigate} className={`sidebar-health-row health-${state.tone}`} title={`${name}: ${state.label}${item ? ` · checked ${pktTimestamp(item.health.checked_at)}` : ''}`} aria-label={`${name} service health: ${state.label}`}><span className="status-dot" aria-hidden="true" /><span className="sidebar-node-name">{name}</span><span className="sidebar-node-state">{state.label}</span></Link>
      })}<p className="sidebar-health-note">{monitoring.status === 'ready' ? 'Point-in-time probes · refresh every minute' : monitoring.loading ? 'Checking configured services…' : 'Health data unavailable · no previous status shown'}</p></div></div></section>
      {onToggle && <button className="sidebar-toggle" onClick={onToggle} aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'} aria-expanded={!collapsed}>
        {collapsed ? <ChevronsRight size={17} /> : <><ChevronsLeft size={17} /><span>Collapse navigation</span><kbd>[</kbd></>}
      </button>}
    </div>
  </aside>
}

export default function AppLayout() {
  const [collapsed, setCollapsed] = useState(false)
  const [mobileOpen, setMobileOpen] = useState(false)
  const [helpOpen, setHelpOpen] = useState(false)
  const dialogTrigger = useRef(null)
  const openDialog = setter => event => { dialogTrigger.current = event.currentTarget; setter(true) }
  const route = useLocation()
  const connection = useConnection()
  const { resource: sessionResource, user } = useAnalyst()
  const accountAction = useAgentAction()
  const [now, setNow] = useState(() => new Date().toISOString())
  useEffect(() => { const timer = setInterval(() => setNow(new Date().toISOString()), 30000); return () => clearInterval(timer) }, [])
  useEffect(() => { connection.check() }, [])
  const current = navigation.flatMap(group => group.items).find(item => route.pathname === item.to && activeLink(item.to, route)) || navigation.flatMap(group => group.items).find(item => activeLink(item.to, route))
  const context = (route.pathname.startsWith('/incidents/') ? 'Incident Investigation' : route.pathname.startsWith('/detections/') ? 'Detection Details' : route.pathname.startsWith('/ai-operations/') ? 'Agent Investigation' : route.pathname.startsWith('/blocks/') ? 'Block History' : current?.context || (route.pathname === '/investigation' ? 'Incident Investigation' : 'Page not found'))
  const group = route.pathname.startsWith('/ai-operations') || (route.pathname === '/approvals' || route.pathname.startsWith('/blocks')) ? 'Intelligence' : 'Operations'
  useEffect(() => { document.title = 'Decentralized AI SOC' }, [])
  useEffect(() => {
    const toggle = event => {
      if (event.key === '[' && !['INPUT', 'TEXTAREA', 'SELECT'].includes(event.target.tagName) && !event.target.isContentEditable) setCollapsed(value => !value)
    }
    document.addEventListener('keydown', toggle)
    return () => document.removeEventListener('keydown', toggle)
  }, [])
  const status = { idle: group === 'Intelligence' ? 'Analyst workspace' : 'Read-only console', checking: 'Checking backend', ready: 'Backend verified', unavailable: 'Backend unavailable' }[connection.status]
  const dashboardStatus = route.pathname === '/command-center' && connection.dashboard
  const dashboardLabel = { loading: 'Loading dashboard', ready: 'Dashboard connected', partial: 'Partial data', error: 'Data unavailable', offline: 'Browser offline' }[dashboardStatus]
  return <div className={`app-layout ${collapsed ? 'sidebar-collapsed' : ''}`}>
    <a href="#main-content" className="skip-link">Skip to content</a>
    <div className="desktop-sidebar" inert={mobileOpen || helpOpen ? true : undefined}><Sidebar collapsed={collapsed} onToggle={() => setCollapsed(value => !value)} /></div>
    <div className="app-body" inert={mobileOpen || helpOpen ? true : undefined}>
      <header className="topbar"><div className="topbar-left"><span className="mobile-menu"><IconButton label="Open navigation" onClick={openDialog(setMobileOpen)}><Menu size={20} /></IconButton></span>
        {route.pathname.match(/^\/(incidents|detections|ai-operations|blocks)\//) ? <Link className="detail-ancestor" to={'/' + route.pathname.split('/')[1]}>{current?.label || 'Back to records'} /</Link> : null}
        {route.pathname !== "/command-center" && <span className="breadcrumb-current">{context}</span>}
      </div><div className="topbar-right"><span className={`connection-state connection-${dashboardStatus === 'ready' ? 'ready' : ['partial', 'error', 'offline'].includes(dashboardStatus) ? 'unavailable' : connection.status}`} role="status"><span className="status-dot" />{dashboardLabel || status}</span>
        <time className="shell-clock mono" dateTime={now} title="Pakistan Standard Time · UTC+05:00">{pktClock(now)} PKT</time>
        {user?.authenticated ? <div className="account-controls"><span>{user.username}</span><Button disabled={accountAction.busy} onClick={() => accountAction.run(signal => agent.logout(user.csrf_token, signal), sessionResource.invalidate)}>Sign out</Button></div> : <Link className="account-link" to="/ai-operations">Analyst sign in</Link>}
        <IconButton label="Workspace information" onClick={openDialog(setHelpOpen)}><CircleHelp size={18} /></IconButton>
      </div></header>
      {accountAction.error && <div className="account-error" role="alert">{accountAction.error}</div>}<main id="main-content" tabIndex={-1}><Outlet /></main>
      <footer className="app-footer"><span><Shield size={12} /> SOC Dashboard<span className="footer-separator">/</span>Decentralized AI SOC System with Agentic AI</span><span className="mono">LOCAL ACCESS · PKT <span className="footer-separator">·</span> v0.1</span></footer>
    </div>
    {mobileOpen && <Dialog title="Navigation" className="navigation-dialog" restoreFocusTo={dialogTrigger} onClose={() => setMobileOpen(false)}><Sidebar onNavigate={() => setMobileOpen(false)} /></Dialog>}
    {helpOpen && <Dialog title="About this workspace" restoreFocusTo={dialogTrigger} onClose={() => setHelpOpen(false)}>
      <div className="dialog-content"><Badge tone="accent">Evidence-led SOC workspace</Badge><h3>A workspace grounded in security evidence.</h3>
        <p>Decentralized AI SOC System with Agentic AI. The operational pages read dashboard APIs. Agent investigations and human approvals require configured analyst authentication, asset permissions, and the authorized test database.</p>
        <div className="info-line"><Globe size={17} /><div><strong>Local access only</strong><p>Operational data is local-only. Agent workflows require analyst authentication, asset authorization and CSRF protection. Shared deployment needs a separately reviewed access policy.</p></div></div>
        <div className="info-line"><Activity size={17} /><div><strong>Evidence and authorization</strong><p>Operational pages remain read-only. Agent responses require authenticated roles and explicit human approval. Simulation receipts are distinct from local application enforcement.</p></div></div>
        <section className="help-connectivity" aria-label="Backend verification"><h3><Database size={16} aria-hidden="true" /> Backend connectivity</h3><dl><div><dt>PostgreSQL connectivity</dt><dd>{connection.database}</dd></div><div><dt>Schema readiness</dt><dd>{connection.schema}</dd></div></dl>{connection.checkedAt && <p className="mono">Checked {pktTimestamp(connection.checkedAt)}</p>}{connection.error && <p role="alert">{connection.error}</p>}<Button icon={RefreshCw} disabled={connection.status === 'checking'} onClick={connection.check}>{connection.status === 'checking' ? 'Checking backend…' : 'Verify backend connection'}</Button><p>Reads /health and /ready independently. A successful node probe does not verify PostgreSQL.</p></section>
        <div className="help-guide"><h3>Reading the workspace</h3><p>Dates display in PKT (UTC+05:00). Incident severity is stored current state; detection risk is separate from model confidence. Choose All time in the record registers to inspect older evidence. Agent capabilities remain unavailable until their secure backend configuration is complete.</p></div>
        <p className="keyboard-note"><kbd>[</kbd> Collapse or expand desktop navigation</p>
        <Button onClick={() => setHelpOpen(false)}>Back to workspace <ArrowUpRight size={14} /></Button>
      </div></Dialog>}
  </div>
}
