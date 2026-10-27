import { useCallback, useState } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { ArrowDown, ArrowUp, ArrowUpRight, Database, RefreshCw, ShieldCheck } from 'lucide-react'
import { Badge, Button, Card, DataTable, EmptyState, Pagination, RiskIndicator, SearchInput, Select, SeverityBadge } from '../components/ui'
import { FilterSubmit, NodeLabel, PageHeading, ReadStatus, ResourceState, StatusBadge, TimeRangeFields } from '../components/IncidentControls'
import useReadOnlyResource from '../hooks/useReadOnlyResource'
import { api } from '../services/api'
import { incidentQuery, NODE_NAMES, utcTimestamp, validatePage } from '../services/incidents'
import '../styles/incidents.css'

function RecordTime({ value }) {
  const formatted = utcTimestamp(value)
  if (formatted === 'Not available') return formatted
  const [date, clock, zone] = formatted.split(' ')
  return <time className="incident-table-time" dateTime={value}><span>{date}</span><small>{clock} {zone}</small></time>
}

function IncidentFilters({ params, apply, reset }) {
  const [draft, setDraft] = useState(() => Object.fromEntries(['q', 'severity', 'status', 'node', 'source_ip', 'verdict'].map(key => [key, params.get(key) || ''])))
  const [range, setRange] = useState(params.get('range') || '24h')
  const [from, setFrom] = useState(params.get('from')?.slice(0, 16) || '')
  const [to, setTo] = useState(params.get('to')?.slice(0, 16) || '')
  const change = key => event => setDraft(previous => ({ ...previous, [key]: event.target.value }))
  function submit(event) {
    event.preventDefault()
    apply({ ...draft, range, from: range === 'custom' ? from + 'Z' : '', to: range === 'custom' ? to + 'Z' : '' })
  }
  function clear() {
    setDraft({ q: '', severity: '', status: '', node: '', source_ip: '', verdict: '' })
    setRange('24h'); setFrom(''); setTo('')
    reset()
  }
  return <form className="incident-filter-form" onSubmit={submit} aria-label="Incident filters"><div className="incident-filter-primary">
    <SearchInput label="Search incidents" name="q" placeholder="Search alert name or source IP…" maxLength={200} value={draft.q} onChange={change('q')} />
    <Select label="Severity" value={draft.severity} onChange={change('severity')}><option value="">All severities</option>{[...new Set(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', draft.severity].filter(Boolean))].map(value => <option key={value}>{value}</option>)}</Select>
    <Select label="Incident status" value={draft.status} onChange={change('status')}><option value="">All statuses</option>{[...new Set(['NEW', 'RESOLVED', draft.status].filter(Boolean))].map(value => <option key={value}>{value}</option>)}</Select>
    <Select label="Contributing node" value={draft.node} onChange={change('node')}><option value="">All nodes</option>{Object.entries(NODE_NAMES).map(([key, name]) => <option key={key} value={key}>{name}</option>)}{draft.node && !NODE_NAMES[draft.node] && <option>{draft.node}</option>}</Select>
  </div><div className="incident-filter-secondary"><TimeRangeFields {...{ range, setRange, from, setFrom, to, setTo }} />
    <details className="incident-advanced" open={Boolean(draft.source_ip || draft.verdict) || undefined}><summary>More filters</summary><div><label className="incident-field">Exact source IP<input value={draft.source_ip} maxLength={45} onChange={change('source_ip')} placeholder="IPv4 or IPv6" /></label><label className="incident-field">Exact stored verdict<input value={draft.verdict} maxLength={30} onChange={change('verdict')} placeholder="e.g. UNDETERMINED" /></label></div></details>
    <div className="incident-filter-actions"><Button type="button" variant="ghost" onClick={clear}>Reset</Button><FilterSubmit /></div>
  </div><p className="incident-filter-help">Dates filter incident creation time. Search matches alert name or IP; status is the stored incident state, not node health.</p></form>
}

export default function IncidentManagement() {
  const [params, setParams] = useSearchParams()
  const search = params.toString()
  const [interval, setIntervalValue] = useState(0)
  const navigate = useNavigate()
  const loader = useCallback(async signal => validatePage(await api.incidents(incidentQuery(new URLSearchParams(search)), { signal })), [search])
  const resource = useReadOnlyResource(loader, search, { interval })
  const page = resource.data?.meta.pagination
  const rows = resource.data?.data.items || []
  const returnTo = '/incidents' + (search ? '?' + search : '')
  function update(values, resetPage = true) {
    const next = new URLSearchParams(search)
    Object.entries(values).forEach(([key, value]) => { if (value === '' || value === undefined) next.delete(key); else next.set(key, String(value)) })
    if (resetPage) next.set('page', '1')
    setParams(next)
  }
  const sort = params.get('sort') || 'alert_time', order = params.get('order') || 'desc'
  function sortable(key, label) {
    return { key, label, sortDirection: sort === key ? order === 'asc' ? 'ascending' : 'descending' : 'none', renderHeader: () => <button className="incident-sort" aria-label={`Sort by ${label}`} onClick={() => update({ sort: key, order: sort === key && order === 'desc' ? 'asc' : 'desc' })}>{label}{sort === key && (order === 'desc' ? <ArrowDown size={12} /> : <ArrowUp size={12} />)}</button> }
  }
  const columns = [
    { key: 'alert_name', label: 'Incident', render: (value, row) => <Link className="incident-record-link" to={`/incidents/${row.id}`} state={{ returnTo }}><span className="mono">INC-{row.id}</span><strong>{value}<ArrowUpRight size={12} /></strong></Link> },
    { key: 'severity', label: 'Severity', render: value => <SeverityBadge severity={value} /> },
    { ...sortable('correlation_risk_score', 'Threat score'), render: value => <RiskIndicator score={value} /> },
    { key: 'source_ip', label: 'Source IP', mono: true },
    { key: 'nodes_involved', label: 'Evidence nodes', render: value => <div className="incident-node-list">{(value || []).map(node => <NodeLabel key={node} node={node} />)}</div> },
    { key: 'status', label: 'Incident status', render: value => <StatusBadge status={value} /> },
    { ...sortable('alert_time', 'Created · UTC'), mono: true, render: value => <RecordTime value={value} /> },
    { ...sortable('last_updated', 'Updated · UTC'), mono: true, render: value => <RecordTime value={value} /> },
  ]
  return <div className="page incident-page"><PageHeading title="Incident management" description="Prioritize correlated signals. Investigate the evidence behind every incident." action={<><Badge tone="accent">Read-only records</Badge><Button icon={RefreshCw} onClick={resource.refresh} disabled={resource.loading || resource.status === 'offline'}>Refresh incidents</Button></>} />
    <div className="incident-view-bar"><span><Database size={14} /> Stored incident register</span><Select label="Incident refresh interval" value={interval} onChange={event => setIntervalValue(Number(event.target.value))}><option value="0">Manual refresh</option><option value="60000">Refresh every minute</option><option value="300000">Refresh every 5 minutes</option></Select></div><ReadStatus resource={resource} />
    <Card className="incident-register"><div className="incident-register-heading"><div><h2>Incident register</h2><p>{page ? `${page.total_items.toLocaleString()} matching ${page.total_items === 1 ? 'record' : 'records'}` : 'Record count unavailable'}</p></div><span className="incident-scope">Current severity and status · server-side results</span></div>
      <IncidentFilters key={search} params={params} apply={update} reset={() => setParams({})} />
      <ResourceState resource={resource}><DataTable columns={columns} rows={rows} onRowClick={row => navigate(`/incidents/${row.id}`, { state: { returnTo } })} empty={<EmptyState icon={ShieldCheck} title="No matching incidents" description="There are no stored incidents on this page for the applied filters. Adjust the range or filters to explore other records." action={<Button onClick={() => setParams({})}>Reset filters</Button>} />} /></ResourceState>
      <div className="incident-pagination"><Select label="Incidents per page" value={params.get('page_size') || '25'} onChange={event => update({ page_size: event.target.value })}><option value="10">10 per page</option><option value="25">25 per page</option><option value="50">50 per page</option><option value="100">100 per page</option></Select><Pagination page={page?.page} pageSize={page?.page_size} total={page?.total_items ?? null} onPageChange={value => update({ page: value }, false)} /></div>
    </Card><div className="incident-explanation"><ShieldCheck size={15} /><p>Threat scores and classifications are stored correlation results, not confirmed analyst verdicts. Select an incident to inspect its linked evidence. On narrow screens, scroll the table horizontally.</p></div>
  </div>
}
