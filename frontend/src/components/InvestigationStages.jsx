import { Check } from 'lucide-react'
const stages = [
  ['receive_incident', 'Receive incident'], ['retrieve_evidence', 'Retrieve evidence'],
  ['investigate_ip_history', 'Investigate IP history'], ['check_enforcement_status', 'Check enforcement status'],
  ['analyze_with_groq', 'Analyze with Groq'], ['validate_policy', 'Validate policy'], ['choose_action', 'Choose action'],
  ['persist_decision', 'Persist decision'], ['finish_or_wait_for_approval', 'Finish or await approval'],
]
export default function InvestigationStages({ completed = [], error }) {
  return <section className="workflow" aria-label="Stored investigation workflow"><div className="workflow-intro"><h3>Investigation workflow</h3><span>{stages.filter(([id]) => completed.includes(id)).length} of 9 stages recorded complete</span></div>
    <ol className="workflow-stages">{stages.map(([id, label], index) => {
      const done = completed.includes(id), failed = error?.stage === id
      return <li key={id} className={done ? 'stage-complete' : failed ? 'stage-failed' : 'stage-unrecorded'} title={id}><span className="stage-number" aria-hidden="true">{done ? <Check size={14} /> : String(index + 1).padStart(2, '0')}</span><div><strong>{label}</strong><small>{done ? 'Completed' : failed ? 'Failed' : 'Completion not recorded'}</small></div></li>
    })}</ol></section>
}
