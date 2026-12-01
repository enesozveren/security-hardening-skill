#!/usr/bin/env node
// Agent SOC · local collector
// Receives events from the Claude Code hook, records them to recordings/*.jsonl and streams
// them to the browser with Server-Sent Events. No dependencies; listens on 127.0.0.1 only.
//
//   POST /api/events          one event or an array of events
//   GET  /api/stream          SSE stream of live events (sends the current session backlog first)
//   GET  /api/recordings      list of recordings
//   GET  /api/recordings/:f   one recording (JSONL)
//   GET  /api/health

import { createServer } from 'node:http'
import { mkdirSync, appendFileSync, readdirSync, readFileSync, statSync, existsSync } from 'node:fs'
import { join, dirname, basename } from 'node:path'
import { fileURLToPath } from 'node:url'

const HOST = '127.0.0.1'
const PORT = Number(process.env.AGENT_SOC_PORT || 4317)
const ROOT = dirname(dirname(fileURLToPath(import.meta.url)))
const REC_DIR = join(ROOT, 'recordings')
mkdirSync(REC_DIR, { recursive: true })

const stamp = new Date().toISOString().replace(/[:T]/g, '-').slice(0, 16)
const recordingFile = join(REC_DIR, `session-${stamp}.jsonl`)
const backlog = [] // events of this collector run, replayed to newly connected browsers
const clients = new Set()
const seenFindings = new Set()
const KINDS = new Set(['session_start', 'prompt', 'read', 'search', 'run', 'verify', 'edit', 'web', 'delegate', 'finding', 'fix', 'fail', 'waiting', 'done'])

function sanitize(e) {
  if (!e || typeof e !== 'object' || typeof e.agent !== 'string' || !KINDS.has(e.kind)) return null
  const out = { t: typeof e.t === 'number' ? e.t : Date.now(), agent: e.agent.slice(0, 80), kind: e.kind }
  for (const k of ['label', 'target', 'detail', 'severity', 'control', 'finding']) if (typeof e[k] === 'string') out[k] = e[k].slice(0, 200)
  return out
}

function publish(event) {
  backlog.push(event)
  if (backlog.length > 5000) backlog.shift()
  appendFileSync(recordingFile, JSON.stringify(event) + '\n')
  const frame = `data: ${JSON.stringify(event)}\n\n`
  for (const res of clients) res.write(frame)
}

// The security-hardening skill writes a validated findings.json. When the hook reports that write,
// turn every new finding into a 'finding' event (and fixed ones into 'fix' events).
function emitFindings(path, agent, label) {
  try {
    if (!/findings\.json$/i.test(path) || !existsSync(path) || statSync(path).size > 2_000_000) return
    const doc = JSON.parse(readFileSync(path, 'utf8'))
    for (const f of Array.isArray(doc.findings) ? doc.findings : []) {
      if (!f || typeof f.id !== 'string') continue
      const key = `${path}#${f.id}`
      const target = f.locations && f.locations[0] ? `${f.locations[0].path}${f.locations[0].line ? `:${f.locations[0].line}` : ''}` : undefined
      if (!seenFindings.has(key)) {
        seenFindings.add(key)
        publish(sanitize({ t: Date.now(), agent, label, kind: 'finding', finding: f.id, control: f.control, severity: f.severity, detail: f.title, target }))
      }
      if (f.fix && f.fix.status === 'fixed' && !seenFindings.has(`${key}#fixed`)) {
        seenFindings.add(`${key}#fixed`)
        publish(sanitize({ t: Date.now(), agent, label, kind: 'fix', finding: f.id, control: f.control, severity: f.severity, detail: f.fix.summary || f.title, target }))
      }
    }
  } catch {
    // a half-written file: the next write will be picked up
  }
}

function send(res, status, body, type = 'application/json') {
  res.writeHead(status, { 'content-type': type, 'cache-control': 'no-store' })
  res.end(typeof body === 'string' ? body : JSON.stringify(body))
}

const server = createServer((req, res) => {
  const url = new URL(req.url || '/', `http://${HOST}`)
  if (req.method === 'POST' && url.pathname === '/api/events') {
    let raw = ''
    req.on('data', (c) => { raw += c; if (raw.length > 1_000_000) req.destroy() })
    req.on('end', () => {
      let parsed
      try { parsed = JSON.parse(raw) } catch { return send(res, 400, { error: 'invalid JSON' }) }
      const list = Array.isArray(parsed) ? parsed : [parsed]
      let accepted = 0
      for (const item of list) {
        const ev = sanitize(item)
        if (!ev) continue
        publish(ev)
        accepted++
        if (typeof item.findingsFile === 'string') emitFindings(item.findingsFile, ev.agent, ev.label)
      }
      send(res, 202, { accepted })
    })
    return
  }
  if (req.method === 'GET' && url.pathname === '/api/stream') {
    res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-store', connection: 'keep-alive' })
    res.write(`event: hello\ndata: ${JSON.stringify({ recording: basename(recordingFile), backlog: backlog.length })}\n\n`)
    for (const e of backlog) res.write(`data: ${JSON.stringify(e)}\n\n`)
    clients.add(res)
    const ping = setInterval(() => res.write(': ping\n\n'), 15000)
    req.on('close', () => { clearInterval(ping); clients.delete(res) })
    return
  }
  if (req.method === 'GET' && url.pathname === '/api/recordings') {
    const files = readdirSync(REC_DIR).filter((f) => f.endsWith('.jsonl')).map((f) => ({ name: f, size: statSync(join(REC_DIR, f)).size })).sort((a, b) => b.name.localeCompare(a.name))
    return send(res, 200, files)
  }
  const m = url.pathname.match(/^\/api\/recordings\/([\w.-]+\.jsonl)$/)
  if (req.method === 'GET' && m) {
    const p = join(REC_DIR, m[1])
    if (!existsSync(p)) return send(res, 404, { error: 'not found' })
    return send(res, 200, readFileSync(p, 'utf8'), 'application/x-ndjson')
  }
  if (url.pathname === '/api/health') return send(res, 200, { ok: true, recording: basename(recordingFile), clients: clients.size, events: backlog.length })
  send(res, 404, { error: 'not found' })
})

server.listen(PORT, HOST, () => {
  console.log(`agent-soc collector on http://${HOST}:${PORT}`)
  console.log(`recording to ${recordingFile}`)
})
