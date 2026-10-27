// Synthetic DTO fixtures for browser tests only. Nothing is sent to Flask.
export function detectionRecords() {
  const now = Date.now()
  return Array.from({ length: 37 }, (_, index) => ({ id: 301 + index,
    event_id: index % 5 === 0 ? null : `00000000-0000-4000-8000-${String(index).padStart(12, '0')}`,
    node: ['authentication_node', 'network_node', 'web_node'][index % 3], source_ip: `192.0.2.${30 + index}`,
    prediction: index % 2, attack_type: ['Authentication observation', 'Network observation', 'Web observation'][index % 3],
    risk_score: [0, 27.5, 58, 82][index % 4], ml_confidence: [0, .275, .58, .82][index % 4],
    triggered_rules: index % 4 === 0 ? [] : [['A1_BRUTE_FORCE'], ['N3_SYN_FLOOD'], ['W1_SQLI_OR_XSS_PATTERN']][index % 3],
    timestamp: new Date(now - (index + 1) * 60000).toISOString(),
  }))
}

export async function installDetectionFixtures(page, { empty = false, snapshot = true } = {}) {
  const records = empty ? [] : detectionRecords()
  await page.route('**/api/dashboard/detections**', route => {
    const url = new URL(route.request().url()), params = url.searchParams
    const match = url.pathname.match(/\/detections\/(\d+)$/)
    if (match) {
      const detection = records.find(record => record.id === Number(match[1]))
      if (!detection) return route.fulfill({ status: 404, json: { error: { code: 'NOT_FOUND', message: 'Record not found.' } } })
      const correlation = snapshot && detection.event_id ? {
        source_ip: detection.source_ip, correlated: true, correlation_risk_score: 74, severity: 'HIGH', node_count: 3, event_count: 3,
        nodes_involved: ['authentication_node', 'network_node', 'web_node'], attack_types: ['Authentication observation', 'Network observation', 'Web observation'],
        triggered_rules: ['N3_SYN_FLOOD'], multi_stage_attack: false, active_window_minutes: 10, history_window_minutes: 60,
        reasons: ['Stored cross-node evidence was present at ingestion.', 'A triggered rule contributed to the recorded correlation.'], detection_ids: [301, 302, 303],
        node_summaries: { authentication_node: { event_count: 1, strongest_risk_score: 0, strongest_detection_id: 301, rules: [] }, network_node: { event_count: 1, strongest_risk_score: 27.5, strongest_detection_id: 302, rules: ['N3_SYN_FLOOD'] }, web_node: { event_count: 1, strongest_risk_score: 58, strongest_detection_id: 303, rules: [] } },
        // Unexpected private keys must never be surfaced by generic JSON rendering.
        incident_id: 999, canonical_payload: { authorization: 'TEST_SECRET_MUST_NOT_RENDER' },
      } : null
      return route.fulfill({ json: { data: { detection, correlation_at_ingestion: correlation }, meta: { generated_at: new Date().toISOString(), filters: {} } } })
    }
    let items = records.filter(record => ['node', 'source_ip', 'attack_type', 'event_id'].every(key => !params.get(key) || params.get(key) === record[key])
      && (!params.has('prediction') || record.prediction === Number(params.get('prediction')))
      && (!params.get('q') || (record.attack_type + record.source_ip).toLowerCase().includes(params.get('q').toLowerCase()))
      && (!params.has('risk_min') || record.risk_score >= Number(params.get('risk_min')))
      && (!params.has('risk_max') || record.risk_score <= Number(params.get('risk_max')))
      && (!params.get('from') || Date.parse(record.timestamp) >= Date.parse(params.get('from')))
      && (!params.get('to') || Date.parse(record.timestamp) < Date.parse(params.get('to'))))
    const sort = params.get('sort') || 'timestamp', direction = params.get('order') === 'asc' ? 1 : -1
    items.sort((a, b) => (a[sort] > b[sort] ? 1 : a[sort] < b[sort] ? -1 : a.id - b.id) * direction)
    const page = Number(params.get('page') || 1), size = Number(params.get('page_size') || 25), total = items.length
    return route.fulfill({ json: { data: { items: items.slice((page - 1) * size, page * size) }, meta: { generated_at: new Date().toISOString(), filters: Object.fromEntries(params), pagination: { page, page_size: size, total_items: total, total_pages: Math.ceil(total / size) } } } })
  })
}
