import { ApiError } from './api.js'
import { timeRange, TIME_RANGES } from './commandCenter.js'
import { NODE_NAMES } from './incidents.js'

export const HEALTH_STATES = {
  healthy: { label: 'Healthy', tone: 'success', description: 'The node returned its expected health response.' },
  unreachable: { label: 'Unreachable', tone: 'critical', description: 'The backend could not complete the health probe. Stored activity is still available.' },
  invalid_response: { label: 'Unexpected response', tone: 'warning', description: 'The service responded without a valid healthy response. This does not establish node availability.' },
  not_configured: { label: 'Not configured', tone: 'neutral', description: 'No safe health-probe address is configured on the backend.' },
}
export function nodeWindow(range, now = new Date()) {
  if (!Object.hasOwn(TIME_RANGES, range)) throw new ApiError('Choose a supported activity window.', { code: 'INVALID_QUERY' })
  return timeRange(range, now)
}
export function validateNodes(response) {
  const items = response?.data?.items
  const invalid = () => { throw new ApiError('The backend returned incomplete node monitoring data.', { code: 'INVALID_RESPONSE' }) }
  if (!Array.isArray(items) || items.length !== 3 || new Set(items.map(item => item?.node)).size !== 3) invalid()
  for (const item of items) {
    const { health, stored_activity: activity } = item || {}
    if (!Object.hasOwn(NODE_NAMES, item.node) || !health || !Object.hasOwn(HEALTH_STATES, health.status)
      || !Number.isFinite(Date.parse(health.checked_at))
      || !(health.http_status === null || Number.isInteger(health.http_status) && health.http_status >= 100 && health.http_status <= 599)
      || !Number.isSafeInteger(activity?.detection_count) || activity.detection_count < 0
      || !(activity.latest_event_timestamp === null || Number.isFinite(Date.parse(activity.latest_event_timestamp)))) invalid()
  }
  return response
}
