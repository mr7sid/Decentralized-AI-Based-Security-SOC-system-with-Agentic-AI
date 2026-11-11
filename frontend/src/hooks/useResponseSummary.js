import { useCallback } from 'react'
import useReadOnlyResource from './useReadOnlyResource'
import { useAnalyst } from './useAnalyst'
import { api } from '../services/api'
import { agent } from '../services/agent'
export default function useResponseSummary(bounds) {
  const { user } = useAnalyst()
  const key = JSON.stringify([bounds, Boolean(user?.authenticated)])
  const loader = useCallback(async signal => {
    const requests = { critical: () => api.incidents({ ...bounds, severity: 'CRITICAL', status: 'NEW', page_size: 3 }, { signal }) }
    if (user?.authenticated) Object.assign(requests, {
      approvals: () => agent.list('approvals', { status: 'PENDING', page_size: 1 }, signal),
      blocks: () => agent.blocks({ status: 'ACTIVE', page_size: 1 }, signal),
      failures: () => agent.list('executions', { status: 'FAILED', page_size: 1 }, signal),
    })
    const entries = await Promise.all(Object.entries(requests).map(async ([name, read]) => {
      try { const response = await read(); const total = response.meta?.pagination?.total_items; return [name, { total: Number.isSafeInteger(total) ? total : null, items: response.data.items }] }
      catch (error) { return [name, { total: null, error: error.message }] }
    }))
    return Object.fromEntries(entries)
  }, [key])
  const resource = useReadOnlyResource(loader, key, { enabled: Boolean(bounds) })
  return { ...resource, bounds, authenticated: Boolean(user?.authenticated) }
}
