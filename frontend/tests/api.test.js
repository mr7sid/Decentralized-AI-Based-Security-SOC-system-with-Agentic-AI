import assert from 'node:assert/strict'
import { test } from 'node:test'
import { ApiError, createClient } from '../src/services/api.js'

test('all nine dashboard capabilities map to the approved GET routes', async () => {
  const calls = []
  const api = createClient(async (url, options) => { calls.push([url, options]); return Response.json({ data: {}, meta: {} }) })
  await api.overview({ from: '2026-01-01T00:00:00Z' })
  await api.incidents({ q: '192.0.2.1 & test', page: 2, empty: '', skip: undefined })
  await api.incident(12)
  await api.incidentDetections(12, { page_size: 25 })
  await api.detections({ risk_min: 0, prediction: 0 })
  await api.detection(3)
  await api.nodes()
  await api.severity()
  await api.trends({ interval: 'day' })
  assert.equal(calls.length, 9)
  assert.deepEqual(calls.map(([url]) => url.split('?')[0]), [
    '/api/dashboard/overview', '/api/dashboard/incidents', '/api/dashboard/incidents/12',
    '/api/dashboard/incidents/12/detections', '/api/dashboard/detections', '/api/dashboard/detections/3',
    '/api/dashboard/nodes', '/api/dashboard/analytics/severity', '/api/dashboard/analytics/trends',
  ])
  const params = new URLSearchParams(calls[1][0].split('?')[1])
  assert.equal(params.get('q'), '192.0.2.1 & test')
  assert.equal(params.has('skip'), false)
  assert.ok(calls[4][0].includes('prediction=0'))
  assert.ok(calls.every(([, options]) => options.method === 'GET' && options.credentials === 'omit' && !options.body))
})

test('record IDs cannot redirect or traverse the API path', () => {
  const api = createClient(() => { throw Error('Must not fetch') })
  for (const value of ['../health', 'https://evil.example', 0, -1, 1.5, 2147483648]) {
    assert.throws(() => api.incident(value), error => error instanceof ApiError && error.code === 'INVALID_ID')
  }
})

test('structured backend errors retain safe field and status information', async () => {
  const api = createClient(async () => Response.json({ error: { code: 'INVALID_QUERY', message: 'Invalid page.', details: { field: 'page' } } }, { status: 400 }))
  await assert.rejects(api.incidents(), error => error.code === 'INVALID_QUERY' && error.status === 400 && error.field === 'page')
})

test('HTML proxy errors and malformed successes produce understandable errors', async () => {
  await assert.rejects(createClient(async () => new Response('<html>Bad gateway</html>', { status: 502 })).health(), { code: 'HTTP_ERROR', status: 502 })
  await assert.rejects(createClient(async () => Response.json(null)).nodes(), { code: 'INVALID_RESPONSE' })
})

test('network errors do not expose raw request exceptions', async () => {
  await assert.rejects(createClient(async () => { throw Error('sensitive internal detail') }).health(), error => error.code === 'NETWORK_ERROR' && !error.message.includes('sensitive'))
})

test('timeouts and external cancellation abort actual requests', async () => {
  const fetcher = (_, { signal }) => new Promise((resolve, reject) => {
    if (signal.aborted) reject(Error('abort'))
    signal.addEventListener('abort', () => reject(Error('abort')), { once: true })
  })
  await assert.rejects(createClient(fetcher, 10).health(), { code: 'TIMEOUT' })
  const controller = new AbortController()
  const pending = createClient(fetcher).readiness({ signal: controller.signal })
  controller.abort()
  await assert.rejects(pending, { code: 'CANCELLED' })
})
