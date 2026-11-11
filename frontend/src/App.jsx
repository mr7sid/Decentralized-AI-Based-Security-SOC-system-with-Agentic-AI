import { Component, lazy, Suspense } from 'react'
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom'
import { AnalystProvider } from './hooks/useAnalyst'
import AppLayout from './layouts/AppLayout'
import { ConnectionProvider } from './hooks/useConnection'
import { NotFound } from './pages/pages'
import { Skeleton } from './components/ui'
const CommandCenter = lazy(() => import('./pages/CommandCenter'))
const IncidentManagement = lazy(() => import('./pages/IncidentManagement'))
const IncidentInvestigation = lazy(() => import('./pages/IncidentInvestigation'))
const DetectionExplorer = lazy(() => import('./pages/DetectionExplorer'))
const DetectionDetails = lazy(() => import('./pages/DetectionDetails'))
const NodeMonitoring = lazy(() => import('./pages/NodeMonitoring'))
const AgentWorkspace = lazy(() => import('./pages/AgentWorkspace'))
const loadingPage = <div className="page"><Skeleton lines={4} /></div>

class ErrorBoundary extends Component {
  state = { failed: false }
  static getDerivedStateFromError() { return { failed: true } }
  render() {
    if (this.state.failed) return <main className="fatal-error"><h1>Unable to open the workspace</h1><p>Reload the console to try again. No security action has been performed.</p><button className="button button-primary" onClick={() => window.location.reload()}>Reload console</button></main>
    return this.props.children
  }
}

export default function App() {
  return <ErrorBoundary><BrowserRouter><ConnectionProvider><AnalystProvider><Routes><Route element={<AppLayout />}>
    <Route index element={<Navigate to="/command-center" replace />} />
    <Route path="command-center" element={<Suspense fallback={<div className="page"><Skeleton lines={4} /></div>}><CommandCenter /></Suspense>} />
    <Route path="incidents" element={<Suspense fallback={loadingPage}><IncidentManagement /></Suspense>} />
    <Route path="incidents/:incidentId" element={<Suspense fallback={loadingPage}><IncidentInvestigation /></Suspense>} />
    <Route path="investigation" element={<Suspense fallback={loadingPage}><IncidentInvestigation /></Suspense>} />
    <Route path="detections" element={<Suspense fallback={loadingPage}><DetectionExplorer /></Suspense>} />
    <Route path="detections/:detectionId" element={<Suspense fallback={loadingPage}><DetectionDetails /></Suspense>} />
    <Route path="nodes" element={<Suspense fallback={loadingPage}><NodeMonitoring /></Suspense>} />
    <Route path="ai-operations" element={<Suspense fallback={loadingPage}><AgentWorkspace /></Suspense>} />
    <Route path="ai-operations/:investigationId" element={<Suspense fallback={loadingPage}><AgentWorkspace /></Suspense>} />
    <Route path="blocks" element={<Suspense fallback={loadingPage}><AgentWorkspace blockManagement /></Suspense>} />
    <Route path="blocks/:blockId" element={<Suspense fallback={loadingPage}><AgentWorkspace blockManagement /></Suspense>} />
    <Route path="approvals" element={<Suspense fallback={loadingPage}><AgentWorkspace approval /></Suspense>} />
    <Route path="*" element={<NotFound />} />
  </Route></Routes></AnalystProvider></ConnectionProvider></BrowserRouter></ErrorBoundary>
}
