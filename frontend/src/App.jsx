import { Component } from 'react'
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom'
import AppLayout from './layouts/AppLayout'
import { ConnectionProvider } from './hooks/useConnection'
import { CommandCenter, RecordExplorer, Investigation, NodeMonitoring, FutureCapability, NotFound } from './pages/pages'

class ErrorBoundary extends Component {
  state = { failed: false }
  static getDerivedStateFromError() { return { failed: true } }
  render() {
    if (this.state.failed) return <main className="fatal-error"><img src="/favicon.svg" alt="" width="48" /><h1>Unable to open the workspace</h1><p>Reload the console to try again. No security action has been performed.</p><button className="button button-primary" onClick={() => window.location.reload()}>Reload console</button></main>
    return this.props.children
  }
}

export default function App() {
  return <ErrorBoundary><BrowserRouter><ConnectionProvider><Routes><Route element={<AppLayout />}>
    <Route index element={<Navigate to="/command-center" replace />} />
    <Route path="command-center" element={<CommandCenter />} />
    <Route path="incidents" element={<RecordExplorer key="incidents" kind="incidents" />} />
    <Route path="incidents/:incidentId" element={<Investigation />} />
    <Route path="investigation" element={<Investigation />} />
    <Route path="detections" element={<RecordExplorer key="detections" kind="detections" />} />
    <Route path="nodes" element={<NodeMonitoring />} />
    <Route path="ai-operations" element={<FutureCapability />} />
    <Route path="approvals" element={<FutureCapability approval />} />
    <Route path="*" element={<NotFound />} />
  </Route></Routes></ConnectionProvider></BrowserRouter></ErrorBoundary>
}
