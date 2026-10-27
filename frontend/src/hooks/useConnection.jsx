import { createContext, useContext, useEffect, useRef, useState } from 'react'
import { api } from '../services/api'

const ConnectionContext = createContext(null)

export function ConnectionProvider({ children }) {
  const [connection, setConnection] = useState({ status: 'idle', database: 'Not checked', schema: 'Not checked' })
  const pending = useRef(null)
  const [dashboard, setDashboard] = useState(null)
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
  return <ConnectionContext.Provider value={{ ...connection, check, dashboard, setDashboard }}>{children}</ConnectionContext.Provider>
}

export function useConnection() {
  return useContext(ConnectionContext)
}
