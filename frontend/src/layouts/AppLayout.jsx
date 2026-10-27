import { useEffect, useRef, useState } from 'react'
import { Link, NavLink, Outlet, useLocation } from 'react-router-dom'
import { Activity, ArrowUpRight, Boxes, ChevronRight, ChevronsLeft, ChevronsRight, CircleHelp, Command,
  Fingerprint, GitPullRequestArrow, Globe, LayoutDashboard, LockKeyhole, Menu, Network, ScanLine, Shield, ShieldCheck, Sparkles, Terminal } from 'lucide-react'
import { Badge, Button, Dialog, IconButton } from '../components/ui'
import { useConnection } from '../hooks/useConnection'

export const navigation = [
  { label: 'Operations', items: [
    { to: '/command-center', label: 'Command center', context: 'SOC Command Center', icon: LayoutDashboard },
    { to: '/incidents', label: 'Incident management', context: 'Incident Management', icon: ShieldCheck },
    { to: '/investigation', label: 'Investigation', context: 'Incident Investigation', icon: ScanLine },
    { to: '/detections', label: 'Detection explorer', context: 'Detection Explorer', icon: Fingerprint },
    { to: '/nodes', label: 'Node monitoring', context: 'Node Monitoring', icon: Network },
  ] },
  { label: 'Intelligence', items: [
    { to: '/ai-operations', label: 'Agentic AI operations', context: 'Agentic AI Operations', icon: Sparkles, future: true },
    { to: '/approvals', label: 'Human approval center', context: 'Human Approval Center', icon: GitPullRequestArrow, future: true },
  ] },
]

function Sidebar({ collapsed = false, onNavigate, onToggle }) {
  const route = useLocation()
  return <aside className={`sidebar ${collapsed ? 'is-collapsed' : ''}`} aria-label="Application sidebar">
    <Link to="/command-center" className="brand" aria-label="SOC Dashboard" onClick={onNavigate}>
      <span className="brand-copy"><strong>SOC Dashboard</strong><small>SECURITY OPERATIONS</small></span><span className="brand-compact" aria-hidden="true">SOC</span>
    </Link>
    <div className="workspace-marker"><span className="workspace-icon"><Boxes size={16} /></span><span>Local workspace<small>Development environment</small></span><LockKeyhole size={13} className="muted" /></div>
    <nav aria-label="Main navigation">{navigation.map(group => <div className="nav-group" key={group.label}>
      <p className="nav-label">{group.label}</p>{group.items.map(({ to, label, icon: Icon, future }) => <NavLink key={to} to={to} end={to !== '/detections'}
        className={({ isActive }) => `nav-link ${isActive || (to === '/investigation' && route.pathname.startsWith('/incidents/')) ? 'active' : ''}`}
        aria-label={label} title={collapsed ? label : undefined} onClick={onNavigate}>
        <Icon size={18} strokeWidth={1.65} aria-hidden="true" /><span className="nav-text">{label}</span>{future && <span className="nav-future" aria-label="Not yet implemented"><LockKeyhole size={11} /></span>}
      </NavLink>)}</div>)}</nav>
    <div className="sidebar-bottom"><div className="architecture-label"><Shield size={15} /><span>Decentralized by design<small>Three nodes. One security picture.</small></span></div>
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
  const current = navigation.flatMap(group => group.items).find(item => route.pathname === item.to)
  const context = current?.context || (route.pathname.startsWith('/incidents/') ? 'Incident Investigation' : route.pathname.startsWith('/detections/') ? 'Detection Details' : 'Page not found')
  const group = current?.future ? 'Intelligence' : 'Operations'
  useEffect(() => { document.title = 'Decentralized AI SOC' }, [])
  useEffect(() => {
    const toggle = event => {
      if (event.key === '[' && !['INPUT', 'TEXTAREA', 'SELECT'].includes(event.target.tagName) && !event.target.isContentEditable) setCollapsed(value => !value)
    }
    document.addEventListener('keydown', toggle)
    return () => document.removeEventListener('keydown', toggle)
  }, [])
  const status = { idle: 'Not checked', checking: 'Checking backend', ready: 'Backend ready', unavailable: 'Backend unavailable' }[connection.status]
  const dashboardStatus = route.pathname === '/command-center' && connection.dashboard
  const dashboardLabel = { loading: 'Loading dashboard', ready: 'Dashboard connected', partial: 'Partial data', error: 'Data unavailable', offline: 'Browser offline' }[dashboardStatus]
  return <div className={`app-layout ${collapsed ? 'sidebar-collapsed' : ''}`}>
    <a href="#main-content" className="skip-link">Skip to content</a>
    <div className="desktop-sidebar" inert={mobileOpen || helpOpen ? true : undefined}><Sidebar collapsed={collapsed} onToggle={() => setCollapsed(value => !value)} /></div>
    <div className="app-body" inert={mobileOpen || helpOpen ? true : undefined}>
      <header className="topbar"><div className="topbar-left"><span className="mobile-menu"><IconButton label="Open navigation" onClick={openDialog(setMobileOpen)}><Menu size={20} /></IconButton></span>
        <span className="breadcrumb-root"><Command size={14} /><span>Workspace</span><ChevronRight size={13} /></span>
        <span className="breadcrumb-group">{group}<ChevronRight size={13} /></span><span className="breadcrumb-current">{context}</span>
      </div><div className="topbar-right"><span className={`connection-state connection-${dashboardStatus === 'ready' ? 'ready' : ['partial', 'error', 'offline'].includes(dashboardStatus) ? 'unavailable' : connection.status}`} role="status"><span className="status-dot" />{dashboardLabel || status}</span>
        <span className="topbar-divider" /><IconButton label="Workspace information" onClick={openDialog(setHelpOpen)}><CircleHelp size={18} /></IconButton><span className="local-avatar" title="Local development workspace"><Terminal size={15} /></span>
      </div></header>
      <main id="main-content" tabIndex={-1}><Outlet /></main>
      <footer className="app-footer"><span><Shield size={12} /> SOC Dashboard<span className="footer-separator">/</span>Decentralized AI security</span><span className="mono">LOCAL DEVELOPMENT <span className="footer-separator">·</span> v0.1</span></footer>
    </div>
    {mobileOpen && <Dialog title="Navigation" className="navigation-dialog" restoreFocusTo={dialogTrigger} onClose={() => setMobileOpen(false)}><Sidebar onNavigate={() => setMobileOpen(false)} /></Dialog>}
    {helpOpen && <Dialog title="About this workspace" restoreFocusTo={dialogTrigger} onClose={() => setHelpOpen(false)}>
      <div className="dialog-content"><Badge tone="accent">Command Center · Step 3</Badge><h3>A workspace grounded in security evidence.</h3>
        <p>Decentralized AI SOC System with Agentic AI. The Command Center, incident workspaces, and Detection Explorer read real dashboard APIs. Node Monitoring remains a foundation shell.</p>
        <div className="info-line"><Globe size={17} /><div><strong>Local access only</strong><p>Authentication is not implemented. Do not publish, share, or expose this development console through a tunnel.</p></div></div>
        <div className="info-line"><Activity size={17} /><div><strong>Read-only dashboard updates</strong><p>The Command Center fetches on entry and refreshes at your chosen interval while visible. Other page shells do not request records. No security action is enabled.</p></div></div>
        <p className="keyboard-note"><kbd>[</kbd> Collapse or expand desktop navigation</p>
        <Button onClick={() => setHelpOpen(false)}>Back to workspace <ArrowUpRight size={14} /></Button>
      </div></Dialog>}
  </div>
}
