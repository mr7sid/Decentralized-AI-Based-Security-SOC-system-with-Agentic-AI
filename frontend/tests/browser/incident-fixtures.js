// Read-only response fixtures for browser tests only; never imported by src.
export function incidentRecords() {
  const now = Date.now()
  return Array.from({ length: 31 }, (_, index) => ({
    id: 1042 - index, source_ip: `192.0.2.${21 + index}`, alert_name: ['Potential Multi-Stage Intrusion', 'Suspicious Authentication Activity', 'Cross-Layer Suspicious Activity'][index % 3],
    severity: ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'][index % 4], correlation_risk_score: [92, 74, 45, 18][index % 4], status: index % 3 ? 'NEW' : 'RESOLVED', verdict: 'UNDETERMINED',
    nodes_involved: index % 2 ? ['authentication_node'] : ['authentication_node', 'network_node', 'web_node'], attack_types: ['authentication', 'network', 'web'],
    triggered_rules: ['A1_BRUTE_FORCE', 'N3_SYN_FLOOD', 'W1_SQLI_OR_XSS_PATTERN'], detection_ids: [...Array.from({ length: 13 }, (_, offset) => 201 + offset), 999999], multi_stage_attack: index % 2 === 0,
    description: 'Stored correlation assessment: security signals from the same source were correlated across three detection nodes.',
    event_time: new Date(now - (index + 3) * 60000).toISOString(), alert_time: new Date(now - (index + 2) * 60000).toISOString(), last_updated: new Date(now - (index + 1) * 60000).toISOString(),
  }))
}
export function evidenceRecords() {
  return Array.from({ length: 13 }, (_, index) => ({ id: 201 + index, event_id: index === 0 ? null : `00000000-0000-4000-8000-${String(index).padStart(12, '0')}`,
    node: ['authentication_node', 'network_node', 'web_node'][index % 3], source_ip: '192.0.2.21', prediction: index % 2,
    attack_type: ['Authentication anomaly', 'Network anomaly', 'Web request anomaly'][index % 3], ml_confidence: .875, risk_score: [82, 74, 32][index % 3],
    triggered_rules: [['A1_BRUTE_FORCE'], ['N3_SYN_FLOOD'], ['W1_SQLI_OR_XSS_PATTERN']][index % 3], timestamp: new Date(Date.now() - (index + 1) * 60000).toISOString(),
  }))
}
export async function installIncidentFixtures(page, { empty = false } = {}) {
  const records = empty ? [] : incidentRecords()
  await page.route('**/api/dashboard/incidents**', route => {
    const url = new URL(route.request().url())
    const params = url.searchParams
    const match = url.pathname.match(/\/incidents\/(\d+)(\/detections)?$/)
    let data, items
    if (match) {
      const incident = records.find(item => item.id === Number(match[1]))
      if (!incident) return route.fulfill({ status: 404, json: { error: { code: 'NOT_FOUND', message: 'Record not found.' } } })
      if (!match[2]) return route.fulfill({ json: { data: { incident, related_detections: { referenced_count: 14, available_count: 13, missing_count: 1 }, history: { available: false, items: [], reason: 'Incident changes are not stored as an audit history.' } }, meta: { generated_at: new Date().toISOString(), filters: {} } } })
      items = evidenceRecords().filter(item => (!params.get('node') || item.node === params.get('node')) && (!params.has('prediction') || item.prediction === Number(params.get('prediction'))))
    } else {
      items = records.filter(item => (!params.get('q') || (item.alert_name + item.source_ip).toLowerCase().includes(params.get('q').toLowerCase())) && ['severity', 'status', 'source_ip', 'verdict'].every(key => !params.get(key) || params.get(key) === item[key]) && (!params.get('node') || item.nodes_involved.includes(params.get('node'))))
      const sort = params.get('sort') || 'alert_time', order = params.get('order') === 'asc' ? 1 : -1
      items.sort((a, b) => (a[sort] > b[sort] ? 1 : a[sort] < b[sort] ? -1 : a.id - b.id) * order)
    }
    const stamp = match ? 'timestamp' : 'alert_time'
    items = items.filter(item => (!params.get('from') || Date.parse(item[stamp]) >= Date.parse(params.get('from'))) && (!params.get('to') || Date.parse(item[stamp]) < Date.parse(params.get('to'))))
    const size = Number(params.get('page_size') || 25), number = Number(params.get('page') || 1), total = items.length
    data = { items: items.slice((number - 1) * size, number * size) }
    return route.fulfill({ json: { data, meta: { generated_at: new Date().toISOString(), filters: Object.fromEntries(params), pagination: { page: number, page_size: size, total_items: total, total_pages: Math.ceil(total / size) } } } })
  })
}
