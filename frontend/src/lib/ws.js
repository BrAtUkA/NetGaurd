// WebSocket hook for /ws/alerts.
//
// Subscribes once on mount, reconnects on disconnect with backoff, pushes
// new alerts into the Zustand store. Server-side filter is rebuilt
// (re-subscribed) whenever the user's filter chips change.

import { useEffect, useRef } from 'react'
import { useStore } from './store'

function buildUrl(categories, severities) {
  const params = new URLSearchParams()
  if (categories && categories.length) params.set('categories', categories.join(','))
  if (severities && severities.length) params.set('severities', severities.join(','))
  const qs = params.toString()
  // Vite proxy maps /ws → ws://localhost:8000/ws
  const proto = window.location.protocol === 'https:' ? 'wss' : 'ws'
  return `${proto}://${window.location.host}/ws/alerts${qs ? '?' + qs : ''}`
}

export function useAlertSocket() {
  const wsRef = useRef(null)
  const reconnectAttempts = useRef(0)

  const filterCategories = useStore((s) => s.filterCategories)
  const filterSeverities = useStore((s) => s.filterSeverities)
  const pushAlert = useStore((s) => s.pushAlert)
  const setWsState = useStore((s) => s.setWsState)

  useEffect(() => {
    let alive = true
    let reconnectTimer = null

    function connect() {
      if (!alive) return
      const url = buildUrl(filterCategories, filterSeverities)
      const ws = new WebSocket(url)
      wsRef.current = ws
      setWsState('connecting')

      ws.onopen = () => {
        reconnectAttempts.current = 0
        setWsState('open')
      }

      ws.onmessage = (ev) => {
        try {
          const msg = JSON.parse(ev.data)
          if (msg.type === 'alert' && msg.alert) {
            pushAlert(msg.alert)
          } else if (msg.type === 'info') {
            // ready signal — nothing to do
          } else if (msg.type === 'error') {
            console.warn('WS error event:', msg.message)
          }
        } catch (e) {
          console.warn('WS message parse error', e)
        }
      }

      ws.onclose = () => {
        if (!alive) return
        setWsState('closed')
        // Exponential backoff up to ~8s
        const delay = Math.min(8000, 500 * Math.pow(2, reconnectAttempts.current))
        reconnectAttempts.current += 1
        reconnectTimer = setTimeout(connect, delay)
      }

      ws.onerror = () => {
        // onclose will fire next; nothing to do here
      }
    }

    connect()
    return () => {
      alive = false
      if (reconnectTimer) clearTimeout(reconnectTimer)
      if (wsRef.current) {
        try { wsRef.current.close() } catch {}
      }
    }
    // Re-subscribe whenever filters change
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [filterCategories.join(','), filterSeverities.join(',')])
}
