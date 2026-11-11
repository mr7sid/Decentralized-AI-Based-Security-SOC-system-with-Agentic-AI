// Synthetic display/interaction fixtures only. Never perform actual enforcement.
import { executionId } from './agent-fixtures'
export async function installBlockFixtures(page, { simulated = false, failed = false } = {}) {
  const now = new Date().toISOString(), calls = [], events = [{ id: 'initial', event: simulated ? 'BLOCK_SIMULATED' : 'BLOCK_APPLIED', actor: 'fixture-analyst', created_at: now, detail: { reason: 'Controlled fixture evidence.' } }]
  const row = { id: executionId, record_type: 'execution', source_ip: simulated ? '192.0.2.40' : '127.0.0.2', asset_id: simulated ? 'simulation-site' : 'paynova', incident_id: 1042, investigation_id: null, approval_id: '00000000-0000-4000-8000-000000000002', status: 'ACTIVE', adapter: simulated ? 'simulation' : 'paynova', simulated, enforced: !simulated, can_unblock: true, enforcement_status: simulated ? 'BLOCK_SIMULATED' : 'BLOCK_APPLIED', attack_types: ['Controlled fixture classification'], recommendation: 'REQUEST_BLOCK', policy_action: 'REQUEST_BLOCK', approved_by: 'fixture-analyst', approved_at: now, approval_reason: 'Controlled fixture evidence.', applied_by: 'fixture-analyst', applied_at: now, created_at: now, expires_at: new Date(Date.now() + 300000).toISOString() }
  await page.route('**/api/agent/block-management**', async route => {
    const req = route.request(), path = new URL(req.url()).pathname
    if (req.method() === 'POST') {
      calls.push({ body: req.postDataJSON(), headers: req.headers() })
      if (failed) {
        row.last_unblock_attempt = { status: 'FAILED' }; events.unshift({ id: 'failed', event: 'UNBLOCK_FAILED', actor: 'fixture-analyst', created_at: now, detail: { reason: req.postDataJSON().reason } })
        return route.fulfill({ status: 502, json: { error: { message: 'Verification failed; enforcement state is unchanged.' } } })
      }
      Object.assign(row, { status: 'UNBLOCKED', can_unblock: false, enforced: false, enforcement_status: simulated ? 'UNBLOCK_SIMULATED' : 'UNBLOCK_VERIFIED', unblocked_by: 'fixture-analyst', unblocked_at: now, unblock_reason: req.postDataJSON().reason })
      events.unshift({ id: 'removed', event: row.enforcement_status, actor: 'fixture-analyst', created_at: now, detail: { reason: row.unblock_reason } })
      return route.fulfill({ json: { data: { record: row, duplicate: false, result: { success: true } }, meta: {} } })
    }
    const listing = path === '/api/agent/block-management', history = path.endsWith('/history')
    return route.fulfill({ json: { data: listing ? { items: [row] } : history ? { items: events } : row, meta: { pagination: { page: 1, page_size: 25, total_items: history ? events.length : 1, total_pages: 1 } } } })
  })
  return { row, calls }
}
