import { isSocEvent, type SocEvent } from '../shared/events'

export type LiveStatus = 'connecting' | 'live' | 'offline'

/** Subscribes to the local collector's SSE stream (proxied by Vite at /api). */
export function connectLive(onEvent: (e: SocEvent) => void, onStatus: (s: LiveStatus, detail?: string) => void) {
  onStatus('connecting')
  const source = new EventSource('/api/stream')
  source.addEventListener('hello', (msg) => {
    try {
      const info = JSON.parse((msg as MessageEvent).data)
      onStatus('live', info.recording)
    } catch {
      onStatus('live')
    }
  })
  source.onmessage = (msg) => {
    try {
      const v = JSON.parse(msg.data)
      if (isSocEvent(v)) onEvent(v)
    } catch {
      // ignore malformed frames
    }
  }
  source.onerror = () => onStatus(source.readyState === EventSource.CLOSED ? 'offline' : 'connecting')
  return () => source.close()
}

export async function collectorRunning(): Promise<boolean> {
  try {
    const res = await fetch('/api/health', { cache: 'no-store' })
    return res.ok
  } catch {
    return false
  }
}

export async function listRecordings(): Promise<string[]> {
  try {
    const res = await fetch('/api/recordings', { cache: 'no-store' })
    if (!res.ok) return []
    const list = (await res.json()) as Array<{ name: string }>
    return list.map((r) => r.name)
  } catch {
    return []
  }
}
