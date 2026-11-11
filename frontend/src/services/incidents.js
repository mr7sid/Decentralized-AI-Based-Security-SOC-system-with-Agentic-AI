export { pktTimestamp } from './time.js'
import { ApiError } from './api.js'
import { TIME_RANGES, timeRange } from './commandCenter.js'

export const NODE_NAMES = { authentication_node: 'Authentication', network_node: 'Network', web_node: 'Web' }
export const nodeName = node => Object.hasOwn(NODE_NAMES, node) ? NODE_NAMES[node] : node
export function utcTimestamp(value) {
  if (!value || !Number.isFinite(Date.parse(value))) return 'Not available'
  return new Date(value).toISOString().replace('T', ' ').replace(/\.\d+Z$/, ' UTC')
}
function invalid(message, field) { throw new ApiError(message, { code: 'INVALID_QUERY', status: 400, field }) }
function integer(params, name, fallback, maximum) {
  const value = params.get(name) || String(fallback)
  if (!/^[1-9]\d{0,5}$/.test(value) || Number(value) > maximum) invalid(`Invalid ${name}.`, name)
  return Number(value)
}
export function bounded(params, key, max) {
  const value = params.get(key)?.trim()
  if (value && (value.length > max || value.includes('\0'))) invalid(`${key} must contain at most ${max} characters.`, key)
  return value || undefined
}

export function recordWindowQuery(params, now = new Date(), defaultRange = '24h') {
  const query = { page: integer(params, 'page', 1, 100000), page_size: integer(params, 'page_size', 25, 100) }
  const range = params.get('range') || defaultRange
  if (range === 'custom') {
    for (const [key, maximum] of [['from', params.get('from')], ['to', params.get('to')]]) {
      if (!maximum || maximum.length > 64 || !Number.isFinite(Date.parse(maximum)) || !/(Z|[+-]\d\d:\d\d)$/.test(maximum)) invalid('Custom dates require valid UTC boundaries.', key)
      query[key] = new Date(maximum).toISOString()
    }
    if (Date.parse(query.from) >= Date.parse(query.to)) invalid('Start must be earlier than end.', 'from')
  } else if (range !== 'all') {
    if (!TIME_RANGES[range]) invalid('Choose a supported time range.', 'range')
    Object.assign(query, timeRange(range, now))
  }
  return query
}

export function incidentQuery(params, now = new Date(), evidence = false) {
  const query = recordWindowQuery(params, now, evidence ? 'all' : '24h')
  if (!evidence) {
    for (const [key, max] of [['q', 200], ['severity', 20], ['status', 30], ['verdict', 30], ['source_ip', 45], ['node', 50]]) query[key] = bounded(params, key, max)
    query.sort = params.get('sort') || 'alert_time'
    query.order = params.get('order') || 'desc'
    if (!['alert_time', 'last_updated', 'correlation_risk_score'].includes(query.sort)) invalid('Unsupported incident sort field.', 'sort')
    if (!['asc', 'desc'].includes(query.order)) invalid('Unsupported sort direction.', 'order')
  } else {
    query.node = bounded(params, 'node', 50)
    const prediction = params.get('prediction')
    if (prediction && !['0', '1'].includes(prediction)) invalid('Prediction must be 0 or 1.', 'prediction')
    if (prediction) query.prediction = Number(prediction)
  }
  return query
}

export function validatePage(response) {
  const page = response?.meta?.pagination
  if (!Array.isArray(response?.data?.items) || !page || !Number.isSafeInteger(page.total_items) || page.total_items < 0 || !Number.isInteger(page.page) || page.page < 1 || !Number.isInteger(page.page_size) || page.page_size < 1 || page.page_size > 100) {
    throw new ApiError('The backend returned an incomplete record page.', { code: 'INVALID_RESPONSE' })
  }
  return response
}

export function validateIncident(response) {
  const record = response?.data?.incident
  const evidence = response?.data?.related_detections
  if (!record || !Number.isInteger(record.id) || typeof record.alert_name !== 'string' || !Array.isArray(record.nodes_involved) || !Array.isArray(record.triggered_rules) || !Array.isArray(record.attack_types) || !evidence || !Number.isInteger(evidence.available_count)) {
    throw new ApiError('The backend returned incomplete incident details.', { code: 'INVALID_RESPONSE' })
  }
  return response
}
