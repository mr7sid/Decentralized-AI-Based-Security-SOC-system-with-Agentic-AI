import { Link } from 'react-router-dom'
import { pktTimestamp, utcTooltip } from '../services/time'
export default function RelatedActivity({ items = [] }) {
  const rows = items.filter(row => Number.isFinite(Date.parse(row.timestamp))).slice().sort((a, b) => Date.parse(a.timestamp) - Date.parse(b.timestamp))
  if (!rows.length) return null
  return <details className="evidence-timeline"><summary>Related activity · {rows.length} detections on this evidence page</summary><p>Stored event times, earliest first. This is not incident status history.</p><ol>{rows.map(row => <li key={row.id}><time dateTime={row.timestamp} title={utcTooltip(row.timestamp)}>{pktTimestamp(row.timestamp)}</time><Link className="text-link" to={`/detections/${row.id}`}>DET-{row.id} · {row.attack_type || row.node}</Link></li>)}</ol></details>
}
