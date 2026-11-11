import { Link } from 'react-router-dom'
import { ArrowRight, FileSearch, GitPullRequestArrow, LockKeyhole, Search, ShieldCheck, Sparkles } from 'lucide-react'
import { Badge, Card, EmptyState } from '../components/ui'
import { PageHeading } from '../components/IncidentControls'
import '../styles/operations.css'

export function FutureCapability({ approval = false }) {
  const Icon = approval ? GitPullRequestArrow : Sparkles
  const stages = approval ? [
    ['01 · Evidence review', 'A future REQUEST_BLOCK decision must reference actual security evidence and explain the proposed scope. No requests are available today.'],
    ['02 · Analyst authorization', 'An authenticated analyst must explicitly approve or reject the proposed action. No analyst accounts or authorization workflow exist yet.'],
    ['03 · Controlled response', 'Only an approved request may proceed to future enforcement, with recorded outcome and audit history. Blocking is not implemented.'],
  ] : [
    ['MONITOR', 'Planned: retain observation context for continued monitoring. This is a future agent decision, not a current operating mode.'],
    ['ALERT', 'Planned: surface evidence-backed findings for analyst attention. No agent alerts or reasoning are currently generated.'],
    ['REQUEST_BLOCK', 'Planned: request analyst authorization for a proposed blocking action. Human approval is required before any future enforcement.'],
  ]
  return <div className="page future-workspace"><PageHeading title={approval ? 'Human approval center' : 'Agentic AI operations'} description={approval ? 'A reserved workspace for evidence-led analyst authorization.' : 'A reserved workspace for future evidence-led agent decisions.'} action={<Badge tone="warning" dot>Not implemented</Badge>} />
    <section className="capability-panel"><div className="capability-overline"><span className="capability-line" /><span>FUTURE INTEGRATION</span><span className="capability-line" /></div><div className="capability-icon"><Icon size={25} aria-hidden="true" /></div><h2>{approval ? 'Human oversight before action.' : 'Evidence first. Decisions with oversight.'}</h2><p>{approval ? 'The approval backend is not available. This page explains the intended human-in-the-loop workflow; it contains no pending requests, analyst decisions, or enforcement history.' : 'LangGraph orchestration and agent backend APIs are not implemented. This workspace describes the planned decisions; it contains no agent runs, reasoning, action history, or operational metrics.'}</p><Badge><LockKeyhole size={11} aria-hidden="true" /> Backend capability unavailable</Badge></section>
    <Card className="future-plan" title={approval ? 'Planned authorization workflow' : 'Planned decision vocabulary'} subtitle="Design intent only · no operational actions or API contracts are available."><div className="future-plan-grid">{stages.map(([title, text]) => <section key={title}><h3>{approval ? title : <code>{title}</code>}</h3><p>{text}</p></section>)}</div><div className="future-boundary"><ShieldCheck size={18} aria-hidden="true" /><p>REQUEST_BLOCK requires human approval before enforcement. IP blocking, firewall changes, and automated response are not enabled.</p></div></Card>
    <Card title={approval ? 'Approval records unavailable' : 'Agent activity unavailable'}><EmptyState icon={FileSearch} title={approval ? 'No approval service is connected' : 'No agent service is connected'} description={approval ? 'This is an unavailable capability, not an empty operational queue. Approval requests will be shown only after the backend stores and exposes real records.' : 'Decisions and reasoning will appear only after the agent backend provides real, persisted results tied to security evidence.'} action={<Link className="text-link" to={approval ? '/ai-operations' : '/incidents'}>{approval ? 'View planned agent operations' : 'Explore stored incidents'}<ArrowRight size={14} /></Link>} /></Card>
  </div>
}

export function NotFound() {
  return <div className="page"><PageHeading title="Page not found" description="This address does not belong to the current workspace." /><Card><EmptyState icon={Search} title="Let’s get you back to operations." description="Use the navigation to open an available workspace." action={<Link className="button button-primary" to="/command-center">Overview <ArrowRight size={14} /></Link>} /></Card></div>
}
