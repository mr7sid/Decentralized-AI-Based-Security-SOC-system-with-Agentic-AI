import { ApiError } from './api.js'
const root = '/api/agent'
async function request(path, { method = 'GET', body, csrf, signal } = {}) {
  const controller = new AbortController(), abort = () => controller.abort()
  if (signal?.aborted) abort()
  signal?.addEventListener('abort', abort, { once: true })
  const timer = setTimeout(abort, 6000)
  try {
    const response = await fetch(root + path, { method, signal: controller.signal, credentials: 'same-origin', cache: 'no-store',
      headers: { Accept: 'application/json', ...(body ? { 'Content-Type': 'application/json' } : {}), ...(method !== 'GET' ? { 'X-Agent-Client': 'dashboard' } : {}), ...(csrf ? { 'X-CSRF-Token': csrf } : {}) },
      ...(body ? { body: JSON.stringify(body) } : {}) })
    const result = await response.json().catch(() => null)
    if (!response.ok) { const error = new ApiError(result?.error?.message || 'Agent service unavailable.', { status: response.status, code: result?.error?.code || 'AGENT_ERROR' }); error.result = result; throw error }
    if (!result || !result.data || typeof result.data !== 'object') throw new ApiError('Incomplete agent response.', { code: 'INVALID_RESPONSE' })
    return result
  } catch (error) {
    if (error instanceof ApiError) throw error
    throw new ApiError(controller.signal.aborted ? 'Agent request cancelled or timed out.' : 'Cannot reach the agent backend.', { code: controller.signal.aborted ? 'CANCELLED' : 'NETWORK_ERROR' })
  } finally { clearTimeout(timer); signal?.removeEventListener('abort', abort) }
}
const uuid = value => { if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value)) throw new ApiError('Invalid investigation identifier.'); return value }
export const agent = {
  responses: (params, signal) => request(`/response-requests?${new URLSearchParams(Object.entries(params).filter(([, v]) => v !== ''))}`, { signal }),
  response: (id, signal) => request(`/response-requests/${uuid(id)}`, { signal }),
  responseSummary: (asset, signal) => request(`/response-requests/summary${asset ? `?asset_id=${encodeURIComponent(asset)}` : ''}`, { signal }),
  investigationAudit: (id, params, signal) => request(`/investigations/${uuid(id)}/audit?${new URLSearchParams(params)}`, { signal }),
  status: signal => request('/status', { signal }),
  session: signal => request('/session', { signal }),
  login: (body, signal) => request('/session', { method: 'POST', body, signal }),
  logout: (csrf, signal) => request('/session', { method: 'DELETE', csrf, signal }),
  list: (kind, params, signal) => {
    if (!['investigations', 'approvals', 'executions', 'blocks', 'audit'].includes(kind)) throw new ApiError('Unknown agent resource.')
    return request(`/${kind}?${new URLSearchParams(Object.entries(params).filter(([, value]) => value !== ''))}`, { signal })
  },
  detail: (id, signal) => request(`/investigations/${uuid(id)}`, { signal }),
  start: (body, csrf, signal) => request('/investigations', { method: 'POST', body, csrf, signal }),
  bind: (asset, body, csrf, signal) => request(`/assets/${encodeURIComponent(asset)}/evidence`, { method: 'POST', body, csrf, signal }),
  decide: (id, action, reason, csrf, signal) => {
    if (!['approve', 'reject', 'execute'].includes(action)) throw new ApiError('Unknown approval action.')
    return request(`/approvals/${uuid(id)}/${action}`, { method: 'POST', body: { reason }, csrf, signal })
  },
  revoke: (id, reason, csrf, signal) => request(`/blocks/${uuid(id)}/revoke`, { method: 'POST', body: { reason, confirmed: true }, csrf, signal }),
  blocks: (params, signal) => request(`/block-management?${new URLSearchParams(Object.entries(params).filter(([, value]) => value !== ''))}`, { signal }),
  block: (id, signal) => request(`/block-management/${uuid(id)}`, { signal }),
  blockHistory: (id, params, signal) => request(`/block-management/${uuid(id)}/history?${new URLSearchParams(params)}`, { signal }),
  unblock: (id, body, csrf, signal) => request(`/block-management/${uuid(id)}/unblock`, { method: 'POST', body, csrf, signal }),
  retry: (id, csrf, signal) => request(`/investigations/${uuid(id)}/retry`, { method: 'POST', body: {}, csrf, signal }),
}
