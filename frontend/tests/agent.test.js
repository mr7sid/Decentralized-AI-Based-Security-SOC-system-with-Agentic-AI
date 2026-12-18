import { test } from 'node:test'
import assert from 'node:assert/strict'
import { agent } from '../src/services/agent.js'

test('agent client confines authenticated mutations to fixed routes and CSRF headers', async () => {
  const previous = globalThis.fetch, calls = []
  globalThis.fetch = async (url, options) => { calls.push([url, options]); return Response.json({ data: { ok: true }, meta: {} }) }
  try {
    const id = '00000000-0000-4000-8000-000000000001'
    await agent.login({ username: 'test-only', password: 'synthetic-password' })
    await agent.start({ incident_id: 6, asset_id: 'demo' }, 'test-csrf')
    await agent.decide(id, 'approve', 'Reviewed evidence.', 'test-csrf')
    await agent.decide(id, 'execute', '', 'test-csrf')
    await agent.revoke(id, 'Rollback.', 'test-csrf')
    await agent.logout('test-csrf')
    assert.equal(calls[1][0], '/api/agent/investigations')
    assert.equal(calls[1][1].headers['X-CSRF-Token'], 'test-csrf')
    assert.equal(calls[1][1].credentials, 'same-origin')
    assert.equal(calls[0][1].headers['X-Agent-Client'], 'dashboard')
    assert.ok(calls.every(([url]) => url.startsWith('/api/agent/')))
    assert.throws(() => agent.detail('../unsafe'))
    assert.throws(() => agent.decide(id, 'command', '', 'csrf'))
    assert.throws(() => agent.list('../unsafe', {}))
  } finally { globalThis.fetch = previous }
})
test('agent client propagates authorization failures without fabricated results', async () => {
  const previous = globalThis.fetch
  globalThis.fetch = async () => Response.json({ error: { code: 'AUTH_REQUIRED', message: 'Analyst authentication required.' } }, { status: 401 })
  try { await assert.rejects(agent.session(), { code: 'AUTH_REQUIRED', status: 401 }) }
  finally { globalThis.fetch = previous }
})

test('block lifecycle client uses scoped fixed paths and preserves confirmation and request identity', async () => {
  const previous = globalThis.fetch, calls = [], id = '00000000-0000-4000-8000-000000000001'
  globalThis.fetch = async (url, options) => { calls.push([url, options]); return Response.json({ data: {}, meta: {} }) }
  try {
    await agent.blocks({ q: '8.8.8.8', status: 'ACTIVE', page: 2 })
    await agent.block(id)
    await agent.blockHistory(id, { page: 1 })
    await agent.unblock(id, { reason: 'Completed.', confirmed: true, request_id: id }, 'test-csrf')
    assert.equal(calls[3][0], `/api/agent/block-management/${id}/unblock`)
    assert.equal(calls[3][1].headers['X-CSRF-Token'], 'test-csrf')
    assert.deepEqual(JSON.parse(calls[3][1].body), { reason: 'Completed.', confirmed: true, request_id: id })
    assert.throws(() => agent.block('../unsafe'))
    assert.throws(() => agent.unblock('unsafe', {}, 'csrf'))
  } finally { globalThis.fetch = previous }
})

test('response views use fixed scoped GETs and keep failed enforcement receipt details', async () => {
  const previous = globalThis.fetch, calls = [], id = '00000000-0000-4000-8000-000000000001'
  globalThis.fetch = async (url,options) => { calls.push([url,options]); return Response.json({ data:{ ok:true },meta:{} }) }
  try {
    await agent.responses({ status:'APPROVED',asset_id:'paynova',page:2 })
    await agent.response(id)
    await agent.responseSummary('paynova')
    await agent.investigationAudit(id,{ page:2,page_size:25 })
    assert.ok(calls.every(([url,options]) => url.startsWith('/api/agent/') && options.method === 'GET'))
    assert.match(calls[0][0],/status=APPROVED/)
    assert.throws(() => agent.response('../unsafe'))
    const data = { id,status:'FAILED',detail:{ enforced:false,error:'CONTROLLED_VERIFICATION_FAILURE' } }
    globalThis.fetch = async () => Response.json({ data,meta:{} },{ status:502 })
    await assert.rejects(agent.decide(id,'execute','','csrf'),error => error.status === 502 && error.result.data.detail.enforced === false && error.result.data.id === id)
  } finally { globalThis.fetch = previous }
})
