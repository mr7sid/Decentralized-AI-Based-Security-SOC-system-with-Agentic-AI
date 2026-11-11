import { ApiError } from './api.js'

export const TIME_RANGES = { '1h': { label: 'Last hour', hours: 1 }, '24h': { label: 'Last 24 hours', hours: 24 }, '7d': { label: 'Last 7 days', hours: 168 }, '30d': { label: 'Last 30 days', hours: 720 } }
export const REFRESH_INTERVALS = [0, 5000, 10000, 30000, 60000, 300000]
const configured = Number(import.meta.env?.VITE_DASHBOARD_REFRESH_MS ?? 10000)
export const DEFAULT_REFRESH = REFRESH_INTERVALS.includes(configured) ? configured : 10000

export function timeRange(key, now = new Date()) {
  const range = TIME_RANGES[key] || TIME_RANGES['24h']
  return { from: new Date(now.getTime() - range.hours * 3600000).toISOString(), to: now.toISOString() }
}

export function scopedRecordsPath(path, bounds) {
  return bounds ? path + (path.includes('?') ? '&' : '?') + new URLSearchParams({ range: 'custom', from: bounds.from, to: bounds.to }) : path
}

function count(value) { return Number.isSafeInteger(value) && value >= 0 }
export function criticalIncidentCount(overview) {
  const groups = overview?.incidents?.by_severity
  if (!groups || typeof groups !== 'object' || Array.isArray(groups)) return null
  // SQL GROUP BY omits empty groups. A supplied map with no CRITICAL key
  // means zero; a missing/invalid map is genuinely unavailable.
  const value = Object.hasOwn(groups, 'CRITICAL') ? groups.CRITICAL : 0
  return count(value) ? value : null
}
function validData(key, data) {
  if (!data || typeof data !== 'object') return false
  if (key === 'overview') return ['total', 'prediction_1', 'prediction_0', 'with_triggered_rules', 'distinct_source_ips'].every(field => count(data.detections?.[field])) && count(data.incidents?.total) && count(data.incidents?.unresolved)
  if (!Array.isArray(data.items)) return false
  if (key === 'trends') return data.items.every(item => Number.isFinite(Date.parse(item.bucket_start)) && count(item.detections?.total) && item.detections.by_node && typeof item.detections.by_node === 'object')
  if (key === 'severity') return count(data.total) && data.items.every(item => typeof item.severity === 'string' && count(item.count))
  if (key === 'incidents') return data.items.every(item => count(item.id) && item.id > 0 && typeof item.alert_name === 'string' && typeof item.source_ip === 'string' && typeof item.severity === 'string' && typeof item.status === 'string' && Number.isFinite(Date.parse(item.alert_time)) && Number.isFinite(item.correlation_risk_score))
  return data.items.every(item => typeof item.node === 'string' && item.health && typeof item.health.status === 'string' && count(item.stored_activity?.detection_count))
}

export async function loadCommandCenter(client, range, signal) {
  const endpoints = {
    overview: () => client.overview(range, { signal }),
    trends: () => client.trends({ ...range, interval: (Date.parse(range.to) - Date.parse(range.from)) > 48 * 3600000 ? 'day' : 'hour' }, { signal }),
    severity: () => client.severity(range, { signal }),
    incidents: () => client.incidents({ ...range, page: 1, page_size: 5, sort: 'alert_time', order: 'desc' }, { signal }),
    nodes: () => client.nodes(range, { signal }),
  }
  const keys = Object.keys(endpoints)
  const results = await Promise.allSettled(keys.map(key => endpoints[key]()))
  return Object.fromEntries(results.map((result, index) => {
    const key = keys[index]
    if (result.status === 'fulfilled' && validData(key, result.value.data)) return [key, { data: result.value.data, generatedAt: result.value.meta?.generated_at }]
    const error = result.status === 'rejected' ? result.reason : new ApiError('The backend returned incomplete dashboard data.', { code: 'INVALID_RESPONSE' })
    return [key, { data: null, error: error.message, code: error.code || 'UNKNOWN_ERROR' }]
  }))
}
