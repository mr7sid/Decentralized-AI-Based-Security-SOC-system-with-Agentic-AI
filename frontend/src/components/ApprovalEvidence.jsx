import { useCallback } from 'react'
import { Link } from 'react-router-dom'
import useReadOnlyResource from '../hooks/useReadOnlyResource'
import { agent } from '../services/agent'
export default function ApprovalEvidence({ id }) {
  const loader = useCallback(signal => agent.detail(id, signal), [id])
  const resource = useReadOnlyResource(loader, id, { enabled: Boolean(id) })
  const data = resource.data?.data, decision = data?.decision, analysis = decision?.result?.analysis
  return <section className="approval-evidence" aria-label="Response decision context"><h3>Why this response was proposed</h3>{resource.loading ? <p>Reading the stored investigation…</p> : resource.error ? <p role="alert">The investigation context is unavailable. Review it before authorizing.</p> : <>
    <p>{analysis?.reasoning || 'No stored reasoning was returned.'}</p>
    <dl><div><dt>AI recommendation</dt><dd>{analysis?.recommended_action || 'Not recorded'}</dd></div><div><dt>Deterministic policy result</dt><dd>{decision?.action || 'Not recorded'}</dd></div></dl>
    <p>Approval authorizes a separate execution step. It does not apply a block. Execution rechecks current policy and scope.</p>
    {decision?.result?.policy?.reasons?.length > 0 && <ul>{decision.result.policy.reasons.map(reason => <li key={reason}>{reason}</li>)}</ul>}
  </>}{id && <Link className="text-link" to={`/ai-operations/${id}`}>Open full investigation</Link>}</section>
}
