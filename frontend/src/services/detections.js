import { ApiError } from './api.js'
import { bounded, recordWindowQuery, validatePage } from './incidents.js'

function invalid(message, field) { throw new ApiError(message, { code: 'INVALID_QUERY', status: 400, field }) }
export function detectionQuery(params, now = new Date()) {
  const query = recordWindowQuery(params, now)
  for (const [key, max] of [['q', 200], ['node', 50], ['source_ip', 45], ['attack_type', 100], ['event_id', 36]]) query[key] = bounded(params, key, max)
  if (query.event_id && !/^(?:[a-f\d]{32}|[a-f\d]{8}-[a-f\d]{4}-[a-f\d]{4}-[a-f\d]{4}-[a-f\d]{12})$/i.test(query.event_id)) invalid('Enter a complete event UUID.', 'event_id')
  const prediction = params.get('prediction')
  if (prediction !== null && prediction !== '') {
    if (!['0', '1'].includes(prediction)) invalid('Prediction must be 0 or 1.', 'prediction')
    query.prediction = Number(prediction)
  }
  for (const key of ['risk_min', 'risk_max']) {
    const value = bounded(params, key, 32)
    if (value !== undefined) {
      if (!Number.isFinite(Number(value)) || Number(value) < 0 || Number(value) > 100) invalid('Risk bounds must be finite numbers between 0 and 100.', key)
      query[key] = Number(value)
    }
  }
  if ((query.risk_min ?? 0) > (query.risk_max ?? 100)) invalid('Minimum risk must not exceed maximum risk.', 'risk_min')
  query.sort = params.get('sort') || 'timestamp'
  query.order = params.get('order') || 'desc'
  if (!['timestamp', 'risk_score', 'id'].includes(query.sort)) invalid('Unsupported detection sort field.', 'sort')
  if (!['asc', 'desc'].includes(query.order)) invalid('Unsupported sort direction.', 'order')
  return query
}

export function isDetection(record) {
  return record && Number.isSafeInteger(record.id) && record.id > 0 && typeof record.node === 'string'
    && [0, 1, null, undefined].includes(record.prediction)
    && (record.risk_score == null || Number.isFinite(record.risk_score))
    && (record.ml_confidence == null || Number.isFinite(record.ml_confidence))
    && (record.triggered_rules == null || Array.isArray(record.triggered_rules))
}
export function validateDetectionPage(response) {
  validatePage(response)
  if (!response.data.items.every(isDetection)) throw new ApiError('The backend returned incomplete detection records.', { code: 'INVALID_RESPONSE' })
  return response
}
export function validateDetection(response) {
  if (!isDetection(response?.data?.detection)) throw new ApiError('The backend returned incomplete detection details.', { code: 'INVALID_RESPONSE' })
  return response
}
export function storedValue(value) {
  return value === null || value === undefined || value === '' ? 'Not available' : String(value)
}
export function snapshotView(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null
  // Only display the correlation DTO's documented fields, never arbitrary JSON.
  const numeric = ['correlation_risk_score', 'event_count', 'node_count', 'active_window_minutes', 'history_window_minutes']
  const view = Object.fromEntries(numeric.map(key => [key, Number.isFinite(value[key]) ? value[key] : null]))
  const strings = field => Array.isArray(value[field]) ? value[field].filter(item => typeof item === 'string') : []
  Object.assign(view, { severity: typeof value.severity === 'string' ? value.severity : null,
    correlated: typeof value.correlated === 'boolean' ? value.correlated : null,
    multi_stage_attack: typeof value.multi_stage_attack === 'boolean' ? value.multi_stage_attack : null,
    reasons: strings('reasons'), triggered_rules: strings('triggered_rules'), attack_types: strings('attack_types'), nodes_involved: strings('nodes_involved'),
    detection_ids: Array.isArray(value.detection_ids) ? value.detection_ids.filter(id => Number.isSafeInteger(id) && id > 0) : [],
    node_summaries: value.node_summaries && typeof value.node_summaries === 'object' && !Array.isArray(value.node_summaries)
      ? Object.entries(value.node_summaries).filter(([, item]) => item && typeof item === 'object' && !Array.isArray(item)).map(([node, item]) => ({ node,
        event_count: Number.isFinite(item.event_count) ? item.event_count : null,
        strongest_risk_score: Number.isFinite(item.strongest_risk_score) ? item.strongest_risk_score : null,
        strongest_detection_id: Number.isSafeInteger(item.strongest_detection_id) && item.strongest_detection_id > 0 ? item.strongest_detection_id : null,
        rules: Array.isArray(item.rules) ? item.rules.filter(rule => typeof rule === 'string') : [],
      })) : [],
  })
  return view
}
