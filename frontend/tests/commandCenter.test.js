import assert from 'node:assert/strict'
import { test } from 'node:test'
import { loadCommandCenter, timeRange, DEFAULT_REFRESH } from '../src/services/commandCenter.js'
import { responseFor } from './browser/command-fixtures.js'

test('time ranges share exact UTC boundaries and default refresh is bounded', () => {
  const now = new Date('2026-10-26T12:00:00Z')
  for (const [key, hours] of [['1h', 1], ['24h', 24], ['7d', 168], ['30d', 720]]) {
    const result = timeRange(key, now)
    assert.equal(Date.parse(result.to) - Date.parse(result.from), hours * 3600000)
    assert.equal(result.to, now.toISOString())
  }
  assert.equal(DEFAULT_REFRESH, 10000)
})

test('all five sources receive identical boundaries and the same cancellation signal', async () => {
  const calls = []
  const controller = new AbortController(), range = timeRange('7d')
  const paths = { overview: 'overview', trends: 'analytics/trends', severity: 'analytics/severity', incidents: 'incidents', nodes: 'nodes' }
  const client = Object.fromEntries(Object.keys(paths).map(key => [key, async (params, options) => {
    calls.push({ key, params, options })
    return responseFor(`/api/dashboard/${paths[key]}`, new URLSearchParams(params))
  }]))
  const result = await loadCommandCenter(client, range, controller.signal)
  assert.ok(Object.values(result).every(panel => panel.data && !panel.error))
  for (const call of calls) {
    assert.equal(call.params.from, range.from)
    assert.equal(call.params.to, range.to)
    assert.equal(call.options.signal, controller.signal)
  }
  assert.equal(calls.find(call => call.key === 'trends').params.interval, 'day')
  assert.equal(calls.find(call => call.key === 'incidents').params.page_size, 5)
})

test('failed and malformed sources cannot retain old values or become fabricated zeroes', async () => {
  const client = {
    overview: async () => ({ data: { detections: { total: 0 } } }),
    trends: async () => { throw Error('Unavailable') },
    severity: async () => ({ data: { total: 0, items: [] } }),
    incidents: async () => ({ data: { items: [] } }), nodes: async () => ({ data: { items: [] } }),
  }
  const result = await loadCommandCenter(client, timeRange('24h'))
  assert.equal(result.overview.data, null)
  assert.equal(result.overview.code, 'INVALID_RESPONSE')
  assert.equal(result.trends.data, null)
  assert.equal(result.trends.error, 'Unavailable')
  assert.deepEqual(result.severity.data, { total: 0, items: [] })
})
