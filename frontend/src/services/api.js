const PREFIX = '/api/dashboard'

export class ApiError extends Error {
  constructor(message, { status = 0, code = 'NETWORK_ERROR', field } = {}) {
    super(message)
    this.name = 'ApiError'
    Object.assign(this, { status, code, field })
  }
}

function identifier(value) {
  const id = String(value)
  if (!/^[1-9]\d{0,9}$/.test(id) || Number(id) > 2147483647) {
    throw new ApiError('Choose a valid record ID.', { code: 'INVALID_ID' })
  }
  return id
}

export function createClient(fetcher = (...args) => fetch(...args), timeout = 5000) {
  async function get(path, params = {}, { signal } = {}) {
    const controller = new AbortController()
    const abort = () => controller.abort()
    if (signal?.aborted) abort()
    signal?.addEventListener('abort', abort, { once: true })
    const timer = setTimeout(abort, timeout)
    const query = new URLSearchParams(Object.entries(params).filter(([, value]) => value !== undefined && value !== null && value !== ''))
    try {
      const response = await fetcher(path + (query.size ? `?${query}` : ''), {
        method: 'GET', signal: controller.signal, cache: 'no-store', credentials: 'omit',
        headers: { Accept: 'application/json' },
      })
      const body = await response.json().catch(() => null)
      if (!response.ok) {
        throw new ApiError(body?.error?.message || 'The SOC backend could not complete this request.', {
          status: response.status, code: body?.error?.code || 'HTTP_ERROR', field: body?.error?.details?.field,
        })
      }
      if (!body || typeof body !== 'object' || Array.isArray(body)) {
        throw new ApiError('The backend returned an unexpected response.', { code: 'INVALID_RESPONSE' })
      }
      return body
    } catch (error) {
      if (error instanceof ApiError) throw error
      if (controller.signal.aborted) {
        throw new ApiError(signal?.aborted ? 'Request cancelled.' : 'The backend did not respond in time.', {
          code: signal?.aborted ? 'CANCELLED' : 'TIMEOUT',
        })
      }
      throw new ApiError('Cannot reach the local SOC backend. Check that the service is running.')
    } finally {
      clearTimeout(timer)
      signal?.removeEventListener('abort', abort)
    }
  }
  return {
    overview: (params, options) => get(`${PREFIX}/overview`, params, options),
    incidents: (params, options) => get(`${PREFIX}/incidents`, params, options),
    incident: (id, options) => get(`${PREFIX}/incidents/${identifier(id)}`, {}, options),
    incidentDetections: (id, params, options) => get(`${PREFIX}/incidents/${identifier(id)}/detections`, params, options),
    detections: (params, options) => get(`${PREFIX}/detections`, params, options),
    detection: (id, options) => get(`${PREFIX}/detections/${identifier(id)}`, {}, options),
    nodes: (params, options) => get(`${PREFIX}/nodes`, params, options),
    severity: (params, options) => get(`${PREFIX}/analytics/severity`, params, options),
    trends: (params, options) => get(`${PREFIX}/analytics/trends`, params, options),
    health: options => get('/health', {}, options),
    readiness: options => get('/ready', {}, options),
  }
}

export const api = createClient()
