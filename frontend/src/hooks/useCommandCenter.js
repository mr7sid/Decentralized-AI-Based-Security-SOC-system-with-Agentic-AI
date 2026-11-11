import { useCallback, useEffect, useRef, useState } from 'react'
import { api } from '../services/api'
import { DEFAULT_REFRESH, loadCommandCenter, timeRange } from '../services/commandCenter'
import { useConnection } from './useConnection'

export default function useCommandCenter() {
  const [range, setRange] = useState('24h')
  const [interval, setIntervalValue] = useState(DEFAULT_REFRESH)
  const [revision, setRevision] = useState(0)
  const [state, setState] = useState({ status: 'loading', panels: {}, bounds: null, updatedAt: null })
  const busy = useRef(false)
  const loadedRange = useRef(null)
  const { setDashboard } = useConnection()
  const refresh = useCallback(() => { if (!busy.current) setRevision(value => value + 1) }, [])

  useEffect(() => {
    let alive = true, timer, controller
    async function run() {
      // Ignore timer/manual races. Range changes cancel the previous effect.
      if (!alive || busy.current || document.hidden || !navigator.onLine) return
      busy.current = true
      const requestController = new AbortController()
      controller = requestController
      const bounds = timeRange(range)
      setState(previous => previous.rangeKey === range && Object.keys(previous.panels).length
        ? { ...previous, refreshing: true }
        : { ...previous, status: 'loading', panels: {}, bounds, rangeKey: range })
      if (loadedRange.current !== range) setDashboard('loading')
      const panels = await loadCommandCenter(api, bounds, requestController.signal)
      if (!alive || requestController.signal.aborted) return
      const successes = Object.values(panels).filter(panel => panel.data).length
      const status = successes === 5 ? 'ready' : successes ? 'partial' : 'error'
      setState({ status, panels, bounds, rangeKey: range, updatedAt: status === 'ready' ? new Date().toISOString() : null })
      loadedRange.current = range
      setDashboard(status)
      busy.current = false
      if (interval) timer = setTimeout(run, interval)
    }
    function offline() {
      clearTimeout(timer)
      controller?.abort()
      busy.current = false
      setState(previous => ({ ...previous, status: 'offline', panels: {} }))
      setDashboard('offline')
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
      alive = false
      clearTimeout(timer)
      controller?.abort()
      busy.current = false
      window.removeEventListener('offline', offline)
      window.removeEventListener('online', resume)
      document.removeEventListener('visibilitychange', resume)
    }
  }, [range, interval, revision, setDashboard])

  return { ...state, range, setRange, interval, setInterval: setIntervalValue, refresh }
}
