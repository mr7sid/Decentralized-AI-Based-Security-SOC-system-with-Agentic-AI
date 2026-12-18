import { useEffect, useRef, useState } from 'react'

export default function useAgentAction() {
  const pending = useRef(null), [busy, setBusy] = useState(false), [error, setError] = useState(null), [errorDetail, setErrorDetail] = useState(null)
  useEffect(() => () => pending.current?.abort(), [])
  async function run(fn, done) {
    if (pending.current) return
    const controller = new AbortController(); pending.current = controller; setBusy(true); setError(null); setErrorDetail(null)
    try { const result = await fn(controller.signal); if (!controller.signal.aborted) { await done?.(result); return result } }
    catch (error) { if (!controller.signal.aborted) { setError(error.message); setErrorDetail(error) } }
    finally { if (!controller.signal.aborted) { pending.current = null; setBusy(false) } }
  }
  return { run, busy, error, errorDetail, clearError: () => { setError(null); setErrorDetail(null) } }
}
