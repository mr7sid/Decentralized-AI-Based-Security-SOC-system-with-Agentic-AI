import { createContext, useCallback, useContext } from 'react'
import useReadOnlyResource from './useReadOnlyResource'
import { agent } from '../services/agent'
const Context = createContext(null)
export function AnalystProvider({ children }) {
  const loader = useCallback(async signal => {
    const status = (await agent.status(signal)).data
    return { status, user: status.enabled && status.authentication_configured ? (await agent.session(signal)).data : null }
  }, [])
  const resource = useReadOnlyResource(loader, 'analyst-session')
  return <Context.Provider value={{ resource, user: resource.data?.user }}>{children}</Context.Provider>
}
export const useAnalyst = () => useContext(Context)
