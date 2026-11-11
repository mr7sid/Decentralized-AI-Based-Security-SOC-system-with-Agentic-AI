import { test } from 'node:test'
import assert from 'node:assert/strict'
import { HEALTH_STATES, nodeWindow, validateNodes } from '../src/services/nodes.js'
const record = () => ({ data: { items: ['authentication_node', 'network_node', 'web_node'].map(node => ({ node, health: { status: 'healthy', checked_at: '2026-10-27T08:00:00Z', http_status: 200 }, stored_activity: { detection_count: 0, latest_event_timestamp: null }, telemetry_available: false })) } })

test('node windows are bounded UTC ranges using supported shared presets only', () => {
  const now = new Date('2026-10-27T08:00:00Z')
  for (const [key, hours] of [['1h', 1], ['24h', 24], ['7d', 168], ['30d', 720]]) {
    const query = nodeWindow(key, now)
    assert.equal(Date.parse(query.to) - Date.parse(query.from), hours * 3600000)
    assert.deepEqual(Object.keys(query), ['from', 'to'])
  }
  for (const key of ['all', '__proto__', 'bad']) assert.throws(() => nodeWindow(key), { code: 'INVALID_QUERY' })
})
test('all API health states preserve zero activity independently of health', () => {
  for (const status of Object.keys(HEALTH_STATES)) {
    const response = record()
    Object.assign(response.data.items[0].health, { status, http_status: status === 'healthy' ? 200 : null })
    assert.equal(validateNodes(response), response)
    assert.equal(response.data.items[0].stored_activity.detection_count, 0)
  }
})
test('malformed node response is rejected rather than replacing missing values with zeros', () => {
  for (const alter of [r => r.data.items.pop(), r => r.data.items[0] = r.data.items[1], r => r.data.items[0].health.status = 'unknown', r => r.data.items[0].health.checked_at = 'invalid', r => r.data.items[0].stored_activity.detection_count = null, r => r.data.items[0].stored_activity.detection_count = -1, r => r.data.items[0].stored_activity.latest_event_timestamp = 'bad', r => r.data.items[0].health.http_status = 999]) {
    const response = record(); alter(response)
    assert.throws(() => validateNodes(response), { code: 'INVALID_RESPONSE' })
  }
})
