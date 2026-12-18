import { useCallback, useEffect, useRef, useState } from 'react'

// One cancellable read cycle; never retains old data through failure or key changes.
export default function useReadOnlyResource(loader, key, { enabled = true, interval = 0 } = {}) {
  const [revision, setRevision] = useState(0)
  const [result, setResult] = useState({ key: null, status: 'idle', data: null, error: null })
  const busy = useRef(false)
  const refresh = useCallback(() => { if (!busy.current) setRevision(value => value + 1) }, [])
  // A committed mutation must invalidate an in-flight pre-mutation snapshot.
  // Effect cleanup aborts that read before the replacement read starts.
  const invalidate = useCallback(() => setRevision(value => value + 1), [])
  // Only use confirmed mutation responses here. Invalidate cancels earlier reads,
  // so a pre-mutation poll cannot restore the old record after this commit.
  const commit = useCallback(update => {
    setResult(previous => previous.key === key && previous.status === 'ready'
      ? { ...previous, data: update(previous.data) } : previous)
    setRevision(value => value + 1)
  }, [key])
  useEffect(() => {
    if (!enabled) return
    let active = true, timer, pending
    async function run() {
      if (!active || busy.current || document.hidden || !navigator.onLine) return
      busy.current = true
      const controller = new AbortController()
      pending = controller
      setResult(previous => previous.key === key && previous.status === 'ready'
        ? { ...previous, refreshing: true }
        : { key, status: 'loading', data: null, error: null })
      try {
        const data = await loader(controller.signal)
        if (active && !controller.signal.aborted) setResult({ key, status: 'ready', data, error: null, checkedAt: new Date().toISOString() })
      } catch (error) {
        if (active && !controller.signal.aborted) setResult({ key, status: 'error', data: null, error })
      } finally {
        if (active && !controller.signal.aborted) {
          busy.current = false
          if (interval) timer = setTimeout(run, interval)
        }
      }
    }
    function offline() {
      clearTimeout(timer)
      pending?.abort()
      busy.current = false
      setResult({ key, status: 'offline', data: null, error: null })
    }
    function resume() {
      clearTimeout(timer)
      if (!navigator.onLine) offline()
      else if (!document.hidden) run()
    }
    if (navigator.onLine) run()
    else offline()
    window.addEventListener('offline', offline)
    window.addEventListener('online', resume)
    document.addEventListener('visibilitychange', resume)
    return () => {
      active = false
      clearTimeout(timer)
      pending?.abort()
      busy.current = false
      window.removeEventListener('offline', offline)
      window.removeEventListener('online', resume)
      document.removeEventListener('visibilitychange', resume)
    }
  }, [loader, key, enabled, revision, interval])
  const current = !enabled ? { status: 'idle', data: null, error: null }
    : result.key !== key ? { status: 'loading', data: null, error: null } : result
  return { ...current, loading: current.status === 'loading', refresh, invalidate, commit }
}
