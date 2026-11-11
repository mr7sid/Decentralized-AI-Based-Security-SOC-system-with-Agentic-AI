// Synthetic browser-test records only. Never imported by src or sent to Flask.
export function responseFor(path, query = new URLSearchParams()) {
  const to = new Date(query.get('to') || Date.now())
  const from = new Date(query.get('from') || to.getTime() - 86400000)
  const names = ['authentication_node', 'network_node', 'web_node']
  const day = query.get('interval') === 'day'
  const steps = day ? Math.round((to - from) / 86400000) : 24
  const step = (to - from) / steps
  const activity = Array.from({ length: steps }, (_, index) => {
    const counts = { authentication_node: [8, 13, 6, 21, 15, 9][index % 6], network_node: [12, 18, 14, 32, 25, 11][index % 6], web_node: [4, 7, 3, 14, 8, 5][index % 6] }
    return { bucket_start: new Date(from.getTime() + index * step).toISOString(), detections: { total: Object.values(counts).reduce((a, b) => a + b, 0), by_node: counts }, incidents_created: index === 0 ? 12 : 0, incidents_by_current_severity: index === 0 ? { CRITICAL: 2, HIGH: 4, MEDIUM: 5, LOW: 1 } : {} }
  })
  const counts = names.map(name => activity.reduce((sum, item) => sum + item.detections.by_node[name], 0))
  const total = counts.reduce((a, b) => a + b, 0)
  let data
  if (path.endsWith('/overview')) data = { detections: { total, prediction_1: Math.floor(total * .3), prediction_0: total - Math.floor(total * .3), with_triggered_rules: Math.floor(total * .25), distinct_source_ips: 24 }, incidents: { total: 12, unresolved: 8, by_status: { NEW: 8, RESOLVED: 4 }, by_severity: { CRITICAL: 2, HIGH: 4, MEDIUM: 5, LOW: 1 } } }
  if (path.endsWith('/analytics/trends')) data = { interval: day ? 'day' : 'hour', timezone: 'UTC', items: activity }
  if (path.endsWith('/analytics/severity')) data = { basis: 'current_incident_severity', time_field: 'alert_time', total: 12, items: [{ severity: 'LOW', count: 1 }, { severity: 'MEDIUM', count: 5 }, { severity: 'HIGH', count: 4 }, { severity: 'CRITICAL', count: 2 }] }
  if (path.endsWith('/incidents')) data = { items: ['Potential Multi-Stage Intrusion', 'Suspicious Authentication Activity', 'Cross-Layer Suspicious Activity', 'Suspicious Web Activity', 'Suspicious Network Activity'].map((alert_name, index) => ({ id: 1042 - index, alert_name, source_ip: `192.0.2.${21 + index}`, severity: ['CRITICAL', 'HIGH', 'HIGH', 'MEDIUM', 'LOW'][index], correlation_risk_score: [92, 74, 68, 45, 18][index], status: ['NEW', 'NEW', 'RESOLVED', 'NEW', 'RESOLVED'][index], verdict: 'UNDETERMINED', nodes_involved: names, attack_types: ['test-only'], multi_stage_attack: index === 0, event_time: new Date(to - (index + 1) * 3600000).toISOString(), alert_time: new Date(to - (index + 1) * 1800000).toISOString(), last_updated: to.toISOString() })) }
  if (path.endsWith('/nodes')) data = { items: names.map((node, index) => ({ node, health: { status: index === 2 ? 'unreachable' : 'healthy', checked_at: to.toISOString(), http_status: index === 2 ? null : 200 }, stored_activity: { detection_count: counts[index], latest_event_timestamp: new Date(to - (index + 1) * 60000).toISOString() }, telemetry_available: false })) }
  if (path.endsWith('/incidents') && query.get('severity')) data.items = data.items.filter(item => item.severity === query.get('severity') && (!query.get('status') || item.status === query.get('status')))
  return { data, meta: { generated_at: to.toISOString(), filters: Object.fromEntries(query), ...(path.endsWith('/incidents') ? { pagination: { page: 1, page_size: 5, total_items: query.get('severity') ? data.items.length : 12, total_pages: query.get('severity') ? 1 : 3 } } : {}) } }
}

export async function installFixtures(page, { empty = false } = {}) {
  await page.route('**/api/agent/status', route => route.fulfill({ json: { data: { enabled: false, authentication_configured: false, automatic_investigation: false }, meta: {} } }))
  await page.route('**/health', route => route.fulfill({ json: { service: 'central_soc_backend', status: 'running', database: 'connected' } }))
  await page.route('**/ready', route => route.fulfill({ json: { service: 'central_soc_backend', status: 'ready', database: 'connected', schema: 'ready', issues: [] } }))
  await page.route('**/api/dashboard/**', route => {
    const url = new URL(route.request().url())
    const body = responseFor(url.pathname, url.searchParams)
    if (empty) {
      if (body.data.items) body.data.items = body.data.items.map(item => item.severity ? { ...item, count: 0 } : item.detections ? { ...item, detections: { total: 0, by_node: {} }, incidents_created: 0 } : item).filter(item => item.severity || item.detections || item.node)
      if (url.pathname.endsWith('/incidents')) body.data.items = []
      if (url.pathname.endsWith('/overview')) body.data = { detections: { total: 0, prediction_1: 0, prediction_0: 0, with_triggered_rules: 0, distinct_source_ips: 0 }, incidents: { total: 0, unresolved: 0, by_status: {}, by_severity: {} } }
      if (url.pathname.endsWith('/analytics/severity')) body.data.total = 0
      if (url.pathname.endsWith('/nodes')) body.data.items.forEach(item => { item.stored_activity = { detection_count: 0, latest_event_timestamp: null } })
    }
    return route.fulfill({ json: body })
  })
}
