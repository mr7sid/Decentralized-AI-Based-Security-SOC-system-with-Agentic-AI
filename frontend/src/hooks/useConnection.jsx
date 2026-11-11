import { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react'
import { api } from '../services/api'
import useReadOnlyResource from './useReadOnlyResource'
import { validateNodes } from '../services/nodes'

const ConnectionContext = createContext(null)

export function ConnectionProvider({ children }) {
  const [connection, setConnection] = useState({ status: 'idle', database: 'Not checked', schema: 'Not checked' })
  const pending = useRef(null)
  const [dashboard, setDashboard] = useState(null)
  // Shell probes have no historical range parameters; record-page queries keep
  // their own filters. One provider serves desktop and mobile navigation.
  const loadNodes = useCallback(async signal => validateNodes(await api.nodes({}, { signal })), [])
  const nodes = useReadOnlyResource(loadNodes, 'shell-node-health', { interval: 60000 })
  useEffect(() => () => pending.current?.abort(), [])
  async function check() {
    pending.current?.abort()
    const controller = new AbortController()
    pending.current = controller
    setConnection({ status: 'checking', database: 'Checking', schema: 'Checking' })
    const [health, ready] = await Promise.allSettled([
      api.health({ signal: controller.signal }), api.readiness({ signal: controller.signal }),
    ])
    if (controller.signal.aborted) return
    const database = health.status === 'fulfilled' && health.value.database === 'connected'
    const schema = ready.status === 'fulfilled' && ready.value.schema === 'ready'
    setConnection({
      status: database && schema ? 'ready' : 'unavailable',
      database: database ? 'Connected' : 'Unavailable', schema: schema ? 'Ready' : 'Not ready',
      checkedAt: new Date().toISOString(),
      error: !database || !schema ? ready.reason?.message || health.reason?.message || 'The backend is not ready.' : null,
    })
  }
  useEffect(() => {
    const offline = () => {
      pending.current?.abort()
      setConnection({ status: 'unavailable', database: 'Not checked', schema: 'Not checked', error: 'Browser is offline. Run a new check after reconnecting.' })
    }
    window.addEventListener('offline', offline)
    return () => window.removeEventListener('offline', offline)
  }, [])
  return <ConnectionContext.Provider value={{ ...connection, check, dashboard, setDashboard, nodes }}>{children}</ConnectionContext.Provider>
}

export function useConnection() {
  return useContext(ConnectionContext)
}
