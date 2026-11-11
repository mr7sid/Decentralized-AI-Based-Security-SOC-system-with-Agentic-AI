import { pktInput, pktInputToUtc } from '../services/time'
import { useCallback, useState } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { ArrowDown, ArrowUp, ArrowUpRight, Database, Fingerprint, RefreshCw } from 'lucide-react'
import { Badge, Button, Card, DataTable, EmptyState, Pagination, RiskIndicator, SearchInput, Select } from '../components/ui'
import { FilterSubmit, NodeLabel, PageHeading, ReadStatus, RecordTime, ResourceState, TimeRangeFields } from '../components/IncidentControls'
import useReadOnlyResource from '../hooks/useReadOnlyResource'
import { api } from '../services/api'
import { NODE_NAMES } from '../services/incidents'
import { detectionQuery, storedValue, validateDetectionPage } from '../services/detections'
import '../styles/incidents.css'
import '../styles/detections.css'

function RulePreview({ values }) {
  if (!Array.isArray(values)) return 'Not available'
  const identifiers = values.filter(value => typeof value === 'string')
  return <span className="detection-rule-preview"><span className="mono">{values.length} recorded</span>
    {identifiers.slice(0, 2).map((rule, index) => <code key={index}>{rule}</code>)}
    {identifiers.length > 2 && <small>+{identifiers.length - 2} more in details</small>}
    {identifiers.length < values.length && <small>Some identifiers unavailable</small>}
  </span>
}

function DetectionFilters({ params, apply, reset }) {
  const fields = ['q', 'node', 'prediction', 'source_ip', 'attack_type', 'event_id', 'risk_min', 'risk_max']
  const [draft, setDraft] = useState(() => Object.fromEntries(fields.map(key => [key, params.get(key) || ''])))
  const [range, setRange] = useState(params.get('range') || '24h')
  const [from, setFrom] = useState(pktInput(params.get('from')))
  const [to, setTo] = useState(pktInput(params.get('to')))
  const change = key => event => setDraft(previous => ({ ...previous, [key]: event.target.value }))
  function clear() { setDraft(Object.fromEntries(fields.map(key => [key, '']))); setRange('24h'); setFrom(''); setTo(''); reset() }
  return <form className="incident-filter-form" aria-label="Detection filters" onSubmit={event => { event.preventDefault(); apply({ ...draft, range, from: range === 'custom' ? pktInputToUtc(from) : '', to: range === 'custom' ? pktInputToUtc(to) : '' }) }}>
    <div className="incident-filter-primary"><SearchInput label="Search detections" placeholder="Search stored attack type or source IP…" maxLength={200} value={draft.q} onChange={change('q')} />
      <Select label="Detection node" value={draft.node} onChange={change('node')}><option value="">All nodes</option>{Object.entries(NODE_NAMES).map(([key, name]) => <option key={key} value={key}>{name}</option>)}{draft.node && !Object.hasOwn(NODE_NAMES, draft.node) && <option>{draft.node}</option>}</Select>
      <Select label="Stored prediction" value={draft.prediction} onChange={change('prediction')}><option value="">All predictions</option><option value="0">Prediction 0</option><option value="1">Prediction 1</option></Select>
    </div><div className="incident-filter-secondary"><TimeRangeFields {...{ range, setRange, from, setFrom, to, setTo }} />
      <details className="incident-advanced detection-advanced" open={Boolean(draft.source_ip || draft.attack_type || draft.event_id || draft.risk_min || draft.risk_max) || undefined}><summary>Evidence filters</summary><div>
        <label className="incident-field">Minimum stored risk<input type="number" aria-label="Minimum stored risk" min="0" max="100" step="any" value={draft.risk_min} onChange={change('risk_min')} placeholder="0–100" /></label>
        <label className="incident-field">Maximum stored risk<input type="number" aria-label="Maximum stored risk" min="0" max="100" step="any" value={draft.risk_max} onChange={change('risk_max')} placeholder="0–100" /></label>
        <label className="incident-field">Exact source IP<input maxLength={45} value={draft.source_ip} onChange={change('source_ip')} placeholder="IPv4 or IPv6" /></label>
        <label className="incident-field">Exact stored attack type<input maxLength={100} value={draft.attack_type} onChange={change('attack_type')} /></label>
        <label className="incident-field">Exact event UUID<input maxLength={36} value={draft.event_id} onChange={change('event_id')} placeholder="Sender-generated event UUID" /></label>
      </div></details><div className="incident-filter-actions"><Button type="button" variant="ghost" onClick={clear}>Reset</Button><FilterSubmit /></div>
    </div><p className="incident-filter-help">Filtering and search apply to the database, not just this page. Dates display in PKT; queries use UTC event-time boundaries. The API does not provide per-detection severity.</p>
  </form>
}

export default function DetectionExplorer() {
  const [params, setParams] = useSearchParams()
  const search = params.toString()
  const navigate = useNavigate()
  const [interval, setIntervalValue] = useState(0)
  const loader = useCallback(async signal => validateDetectionPage(await api.detections(detectionQuery(new URLSearchParams(search)), { signal })), [search])
  const resource = useReadOnlyResource(loader, search, { interval })
  const page = resource.data?.meta.pagination
  const rows = resource.data?.data.items || []
  const returnTo = '/detections' + (search ? '?' + search : '')
  function update(values, resetPage = true) {
    const next = new URLSearchParams(search)
    Object.entries(values).forEach(([key, value]) => { if (value === '' || value === undefined) next.delete(key); else next.set(key, String(value)) })
    if (resetPage) next.set('page', '1')
    setParams(next)
  }
  const sort = params.get('sort') || 'timestamp', order = params.get('order') || 'desc'
  function sortable(key, label) {
    return { key, label, sortDirection: sort === key ? order === 'asc' ? 'ascending' : 'descending' : 'none', renderHeader: () => <button className="incident-sort" aria-label={`Sort by ${label}`} onClick={() => update({ sort: key, order: sort === key && order === 'desc' ? 'asc' : 'desc' })}>{label}{sort === key && (order === 'desc' ? <ArrowDown size={12} /> : <ArrowUp size={12} />)}</button> }
  }
  const columns = [
    { ...sortable('id', 'Detection'), render: (_, row) => <Link className="incident-record-link detection-record-link" to={`/detections/${row.id}`} state={{ returnTo }}><span className="mono">DET-{row.id}</span><strong>{storedValue(row.attack_type)}<ArrowUpRight size={12} /></strong>{row.event_id == null && <small>Event UUID not supplied</small>}</Link> },
    { key: 'node', label: 'Source node', render: node => <NodeLabel node={node} /> },
    { key: 'prediction', label: 'Prediction', render: value => <Badge>{value == null ? 'Not available' : `Prediction ${value}`}</Badge> },
    { ...sortable('risk_score', 'Stored risk'), render: value => <RiskIndicator score={value} /> },
    { key: 'ml_confidence', label: 'Confidence · raw', mono: true, render: storedValue },
    { key: 'source_ip', label: 'Source IP', mono: true, render: storedValue },
    { key: 'triggered_rules', label: 'Rules', render: value => <RulePreview values={value} /> },
    { ...sortable('timestamp', 'Event time · PKT'), mono: true, render: value => <RecordTime value={value} /> },
  ]
  return <div className="page incident-page detection-page"><PageHeading title="Detections" description="Inspect stored security signals, model outputs, and rule evidence." action={<><Badge tone="accent">Read-only records</Badge><Button icon={RefreshCw} onClick={resource.refresh} disabled={resource.loading || resource.status === 'offline'}>Refresh detections</Button></>} />
    <div className="incident-view-bar"><span><Database size={14} /> Stored detection history</span><Select label="Detection refresh interval" value={interval} onChange={event => setIntervalValue(Number(event.target.value))}><option value="0">Manual refresh</option><option value="5000">Refresh every 5 seconds</option><option value="10000">Refresh every 10 seconds</option><option value="60000">Refresh every minute</option><option value="300000">Refresh every 5 minutes</option></Select></div><ReadStatus resource={resource} />
    <Card className="incident-register detection-register"><div className="incident-register-heading"><div><h2>Detection register</h2><p>{page ? `${page.total_items.toLocaleString()} matching ${page.total_items === 1 ? 'record' : 'records'}` : 'Record count unavailable'}</p></div><span className="incident-scope">Stored node outputs · no attack verdict inferred</span></div>
      <DetectionFilters key={search} params={params} apply={update} reset={() => setParams({})} />
      <ResourceState resource={resource}><DataTable columns={columns} rows={rows} onRowClick={row => navigate(`/detections/${row.id}`, { state: { returnTo } })} empty={<EmptyState icon={Fingerprint} title="No matching detections" description="No stored records match this filter or page. Adjust your filters to explore another slice of event history." action={<Button onClick={() => setParams({})}>Reset filters</Button>} />} /></ResourceState>
      <div className="incident-pagination"><Select label="Detections per page" value={params.get('page_size') || '25'} onChange={event => update({ page_size: event.target.value })}>{[10, 25, 50, 100].map(size => <option key={size} value={size}>{size} per page</option>)}</Select><Pagination page={page?.page} pageSize={page?.page_size} total={page?.total_items ?? null} onPageChange={value => update({ page: value }, false)} /></div>
    </Card><div className="incident-explanation"><Fingerprint size={15} /><p>A detection is a stored observation, not necessarily an attack. Prediction and risk may include node rules; model confidence is separate. Scroll the table horizontally on narrow screens.</p></div>
  </div>
}
