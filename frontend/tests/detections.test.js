import { test } from 'node:test'
import assert from 'node:assert/strict'
import { detectionQuery, snapshotView, storedValue, validateDetection, validateDetectionPage } from '../src/services/detections.js'

test('detection query uses documented filters, preserves zero and excludes severity and incident parameters', () => {
  const query = detectionQuery(new URLSearchParams('node=web_node&prediction=0&risk_min=0&risk_max=27.5&q=scan&source_ip=192.0.2.1&attack_type=stored&severity=HIGH&incident_id=12&event_id=00000000-0000-4000-8000-000000000001&sort=risk_score&order=asc&page=2&page_size=10'), new Date('2026-10-27T12:00:00Z'))
  assert.equal(query.prediction, 0)
  assert.equal(query.risk_min, 0)
  assert.equal(query.risk_max, 27.5)
  assert.equal(query.node, 'web_node')
  assert.equal(query.page, 2)
  assert.equal(query.page_size, 10)
  assert.equal(query.event_id, '00000000-0000-4000-8000-000000000001')
  assert.equal(query.severity, undefined)
  assert.equal(query.incident_id, undefined)
  assert.equal(Date.parse(query.to) - Date.parse(query.from), 86400000)
})

test('only supported sorting and finite risk bounds reach the API', () => {
  for (const query of ['sort=severity', 'sort=ml_confidence', 'order=bad', 'prediction=2', 'risk_min=NaN', 'risk_max=Infinity', 'risk_min=-1', 'risk_max=101', 'risk_min=80&risk_max=20', 'event_id=bad']) {
    assert.throws(() => detectionQuery(new URLSearchParams(query)), error => error.code === 'INVALID_QUERY')
  }
  const all = detectionQuery(new URLSearchParams('range=all&sort=id&order=desc'))
  assert.equal(all.from, undefined)
  assert.equal(all.to, undefined)
})

test('zero model outputs are distinct from unavailable values', () => {
  assert.equal(storedValue(0), '0')
  assert.equal(storedValue(false), 'false')
  assert.equal(storedValue(null), 'Not available')
  assert.equal(storedValue(undefined), 'Not available')
})

test('legacy and missing fields remain supported without synthesizing a UUID or score', () => {
  const detection = { id: 1, node: 'authentication_node', prediction: 0, risk_score: 0, ml_confidence: 0, event_id: null, triggered_rules: [] }
  assert.equal(validateDetection({ data: { detection } }).data.detection.event_id, null)
  const response = { data: { items: [detection] }, meta: { pagination: { page: 1, page_size: 25, total_items: 1 } } }
  assert.equal(validateDetectionPage(response), response)
  assert.throws(() => validateDetection({ data: { detection: {} } }), { code: 'INVALID_RESPONSE' })
  assert.throws(() => validateDetectionPage({ ...response, data: { items: [null] } }), { code: 'INVALID_RESPONSE' })
})

test('snapshot presentation selects structured fields without exposing raw metadata or inventing incident relations', () => {
  const view = snapshotView({ correlation_risk_score: 0, severity: 'LOW', correlated: false, event_count: 0,
    reasons: ['Stored reason', { private: 'secret' }], detection_ids: [1, 'bad', -5], incident_id: 99,
    canonical_payload: { authorization: 'secret' }, node_summaries: { network_node: { event_count: 0, strongest_risk_score: 0, strongest_detection_id: 2, rules: ['N1'], authorization: 'secret' } } })
  assert.equal(view.correlation_risk_score, 0)
  assert.equal(view.correlated, false)
  assert.equal(view.node_summaries[0].event_count, 0)
  assert.equal(view.node_summaries[0].strongest_risk_score, 0)
  assert.equal(view.node_count, null)
  assert.equal(view.incident_id, undefined)
  assert.deepEqual(view.reasons, ['Stored reason'])
  assert.deepEqual(view.detection_ids, [1])
  assert.ok(!JSON.stringify(view).includes('secret'))
})

test('unavailable snapshots are not reconstructed', () => {
  assert.equal(snapshotView(null), null)
  assert.equal(snapshotView(undefined), null)
  assert.equal(snapshotView([]), null)
})
