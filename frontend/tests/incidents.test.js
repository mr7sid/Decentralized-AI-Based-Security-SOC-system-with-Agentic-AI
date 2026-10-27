import { test } from 'node:test'
import assert from 'node:assert/strict'
import { incidentQuery, nodeName, utcTimestamp, validateIncident, validatePage } from '../src/services/incidents.js'

test('incident query contains supported filters and UTC range using shared presets', () => {
  const now = new Date('2026-10-27T12:00:00Z')
  const query = incidentQuery(new URLSearchParams('q=login&severity=HIGH&status=NEW&node=web_node&source_ip=192.0.2.1&verdict=UNDETERMINED&sort=correlation_risk_score&order=asc&page=2&page_size=10&range=7d'), now)
  assert.equal(query.q, 'login')
  assert.equal(query.page, 2)
  assert.equal(query.page_size, 10)
  assert.equal(query.sort, 'correlation_risk_score')
  assert.equal(query.node, 'web_node')
  assert.equal(Date.parse(query.to) - Date.parse(query.from), 7 * 86400000)
})

test('evidence defaults to all linked times and excludes unsupported search and sort filters', () => {
  const query = incidentQuery(new URLSearchParams('q=ignore&sort=ignore&status=ignore&node=authentication_node&prediction=0'), new Date(), true)
  assert.deepEqual(query, { page: 1, page_size: 25, node: 'authentication_node', prediction: 0 })
})

test('custom dates are normalized and invalid bounds, pages, sorts and prediction are rejected', () => {
  const query = incidentQuery(new URLSearchParams({ range: 'custom', from: '2026-10-27T12:00:00+05:00', to: '2026-10-27T13:00:00+05:00' }))
  assert.equal(query.from, '2026-10-27T07:00:00.000Z')
  for (const query of ['page=0', 'page_size=101', 'range=bad', 'sort=severity', 'order=bad', 'range=custom&from=bad&to=bad', 'range=custom&from=2026-10-27T13:00Z&to=2026-10-27T12:00Z']) {
    assert.throws(() => incidentQuery(new URLSearchParams(query)), error => error.code === 'INVALID_QUERY')
  }
  assert.throws(() => incidentQuery(new URLSearchParams('prediction=3'), new Date(), true))
})

test('incomplete API pages and details are errors, not fabricated empty records', () => {
  assert.throws(() => validatePage({ data: { items: [] } }), { code: 'INVALID_RESPONSE' })
  assert.throws(() => validateIncident({ data: {} }), { code: 'INVALID_RESPONSE' })
  const response = { data: { items: [] }, meta: { pagination: { total_items: 0, page: 1, page_size: 25 } } }
  assert.equal(validatePage(response), response)
})

test('timestamp formatting does not substitute current time for missing data', () => {
  assert.equal(utcTimestamp(null), 'Not available')
  assert.equal(utcTimestamp('bad'), 'Not available')
  assert.equal(utcTimestamp('2026-10-27T12:00:00Z'), '2026-10-27 12:00:00 UTC')
  assert.equal(nodeName('authentication_node'), 'Authentication')
  assert.equal(nodeName('constructor'), 'constructor')
  assert.equal(nodeName('legacy_node'), 'legacy_node')
})
