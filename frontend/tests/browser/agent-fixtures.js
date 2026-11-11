// Agent examples exist ONLY in browser fixtures; never imported by src.
export const jobId = '00000000-0000-4000-8000-000000000001'
export const approvalId = '00000000-0000-4000-8000-000000000002'
export const executionId = '00000000-0000-4000-8000-000000000003'
export async function installAgentFixtures(page, { signedIn = true, empty = false, failure = false } = {}) {
  let authenticated = signedIn, status = 'PENDING', execution = null
  const requests = [], now = new Date().toISOString()
  const job = { id: jobId, incident_id: 6, asset_id: 'simulation-site', fingerprint: 'test-only', status: 'WAITING_APPROVAL', attempts: 1, created_at: now, updated_at: now,
    state: { completed: ['receive_incident', 'retrieve_evidence', 'investigate_ip_history', 'check_enforcement_status', 'analyze_with_groq', 'validate_policy', 'choose_action', 'persist_decision', 'finish_or_wait_for_approval'], evidence: [{ id: 301, node: 'authentication_node', attack_type: 'Synthetic auth observation', risk_score: 70, timestamp: now }, { id: 302, node: 'web_node', attack_type: 'Synthetic web observation', risk_score: 75, timestamp: now }] } }
  const approval = () => ({ id: approvalId, investigation_id: jobId, incident_id: 6, asset_id: 'simulation-site', target_ip: '192.0.2.40', status, reason: 'Synthetic proposal for browser tests only.', created_at: now, expires_at: new Date(Date.now() + 900000).toISOString(), block_seconds: 300 })
  const user = { authenticated: true, username: 'fixture-analyst', roles: ['admin'], assets: [{ id: 'simulation-site', adapter: 'simulation', event_source: 'fixture-source', authorized: true }], csrf_token: 'fixture-csrf' }
  await page.route('**/api/agent/**', async route => {
    const req = route.request(), url = new URL(req.url()), path = url.pathname.replace('/api/agent', '')
    requests.push({ path, method: req.method(), body: req.postDataJSON(), headers: req.headers(), query: url.searchParams })
    const reply = (data, meta = {}) => route.fulfill({ json: { data, meta } })
    if (path === '/status') return reply({ enabled: true, authentication_configured: true, automatic_investigation: false, groq_configured: true })
    if (path === '/session') {
      if (req.method() === 'POST') { authenticated = true; return reply(user) }
      if (req.method() === 'DELETE') { authenticated = false; return reply({ authenticated: false }) }
      return reply(authenticated ? user : { authenticated: false })
    }
    if (!authenticated) return route.fulfill({ status: 401, json: { error: { code: 'AUTH_REQUIRED', message: 'Analyst authentication required.' } } })
    if (failure) return route.fulfill({ status: 503, json: { error: { code: 'AGENT_UNAVAILABLE', message: 'Agent storage unavailable.' } } })
    if (path.startsWith('/assets/')) return reply({ asset_id: 'simulation-site', attributed_detection_ids: req.postDataJSON().detection_ids })
    if (path === '/investigations' && req.method() === 'POST') return reply(job)
    if (path === `/investigations/${jobId}`) return reply({ investigation: job, decision: { action: 'REQUEST_BLOCK', result: { analysis: { recommended_action: 'REQUEST_BLOCK', reasoning: 'Synthetic evidence summary for visual testing.', supporting_detection_ids: [301, 302], confidence: .8, uncertainty: 'Operator attestation remains necessary.' }, policy: { block_allowed: true, reasons: [] } } }, approval: approval(), audit: [{ id: executionId, event: 'APPROVAL_REQUESTED', actor: 'worker', created_at: now, detail: {} }] })
    if (path === `/approvals/${approvalId}/approve`) { status = 'APPROVED'; return reply(approval()) }
    if (path === `/approvals/${approvalId}/reject`) { status = 'REJECTED'; return reply(approval()) }
    if (path === `/approvals/${approvalId}/execute`) { status = 'EXECUTED'; execution = { id: executionId, approval_id: approvalId, asset_id: 'simulation-site', target_ip: '192.0.2.40', status: 'SIMULATED', adapter: 'simulation', detail: { simulated: true, enforced: false }, created_at: now }; return reply(execution) }
    let items = path === '/investigations' ? [job] : path === '/approvals' ? [approval()] : path === '/executions' && execution ? [execution] : []
    if (empty) items = []
    if (url.searchParams.get('status')) items = items.filter(item => item.status === url.searchParams.get('status'))
    return reply({ items }, { pagination: { page: Number(url.searchParams.get('page') || 1), page_size: 25, total_items: items.length, total_pages: items.length ? 1 : 0 } })
  })
  return { requests }
}
