import { CalendarDays, Fingerprint, Network, Shield, WifiOff } from 'lucide-react'
import { Badge, Button, ErrorState, Select, Skeleton } from './ui'
import { NODE_NAMES, nodeName, utcTimestamp } from '../services/incidents'
import { TIME_RANGES } from '../services/commandCenter'

export function StatusBadge({ status }) {
  return <Badge tone={status === 'NEW' ? 'accent' : status === 'RESOLVED' ? 'success' : 'neutral'}>{status || 'Unknown'}</Badge>
}
export function NodeLabel({ node }) {
  const known = Object.hasOwn(NODE_NAMES, node)
  const Icon = known ? { authentication_node: Fingerprint, network_node: Network, web_node: Shield }[node] : Shield
  return <span className={`incident-node node-${known ? node : 'other'}`}><Icon size={13} aria-hidden="true" />{nodeName(node)}</span>
}
export function TimeRangeFields({ range, setRange, from, setFrom, to, setTo }) {
  return <><span className="incident-date"><CalendarDays size={14} /><Select label="Time range" name="range" value={range} onChange={event => setRange(event.target.value)}>
    <option value="all">All time</option>{Object.entries(TIME_RANGES).map(([key, item]) => <option key={key} value={key}>{item.label}</option>)}<option value="custom">Custom · UTC</option>
  </Select></span>{range === 'custom' && <><label className="incident-field">From · UTC<input type="datetime-local" aria-label="From UTC" value={from} onChange={event => setFrom(event.target.value)} required /></label><label className="incident-field">To · UTC<input type="datetime-local" aria-label="To UTC" value={to} onChange={event => setTo(event.target.value)} required /></label></>}</>
}
export function ResourceState({ resource, children }) {
  if (resource.loading || resource.status === 'idle') return <div className="incident-loading"><Skeleton lines={5} /></div>
  if (resource.status === 'offline') return <div className="incident-offline" role="alert"><WifiOff size={22} /><h2>Browser is offline</h2><p>Previously loaded records are hidden. Reading resumes when the connection returns.</p></div>
  if (resource.error) return <div className="incident-error"><ErrorState message={resource.error.message} onRetry={resource.refresh} /></div>
  return children
}
export function ReadStatus({ resource }) {
  return <div className="incident-read-status" role="status"><span className={`status-dot read-${resource.status}`} />{resource.loading ? 'Reading stored records…' : resource.status === 'ready' ? 'Stored records loaded' : resource.status === 'offline' ? 'Offline · records unavailable' : 'Records unavailable'}
    {resource.status === 'ready' && <time className="mono" dateTime={resource.checkedAt}>Checked {utcTimestamp(resource.checkedAt)}</time>}</div>
}
export function PageHeading({ title, description, action }) {
  return <div className="page-header"><div><div className="page-eyebrow"><span />SECURITY OPERATIONS</div><h1>{title}</h1><p>{description}</p></div><div className="page-actions">{action}</div></div>
}
export function FilterSubmit() { return <Button type="submit" variant="primary">Apply filters</Button> }

export function RecordTime({ value }) {
  const formatted = utcTimestamp(value)
  if (formatted === 'Not available') return formatted
  const [date, clock, zone] = formatted.split(' ')
  return <time className="incident-table-time" dateTime={value}><span>{date}</span><small>{clock} {zone}</small></time>
}
