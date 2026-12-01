#!/usr/bin/env node
// security-hardening · probe.mjs
// Safe dynamic checks against an app the USER started on THIS machine. Refuses every non-loopback host.
// Sends only GET / HEAD / OPTIONS (plus an optional, bounded burst for the rate-limit check) and records
// headers, cookie flags (values never stored), CORS behaviour, error-page disclosure and 429 behaviour.
// Node 18+, no dependencies. See references/DYNAMIC.md.
// Usage: node probe.mjs <base-url> [--paths /,/login,/api/me] [--rate-limit-path /api/login --rate-limit-n 30 --rate-limit-method POST]
//        [--header "Cookie: session=…"] [--json] [--out probe.json]
// Exit: 0 probe ran, 2 usage error, 3 refused (non-loopback target) or unreachable.
import { writeFileSync } from 'node:fs'
import { isIP } from 'node:net'
import http from 'node:http'
import https from 'node:https'
import { parseArgs, SCRIPT_VERSION } from './lib/files.mjs'

const args = parseArgs(process.argv.slice(2))
const base = args._[0]
const done = (obj, code = 0) => {
  if (args.out) writeFileSync(args.out, JSON.stringify(obj, null, 2))
  if (args.json) console.log(JSON.stringify(obj, null, 2))
  else human(obj)
  process.exit(code)
}
if (!base) done({ error: 'usage: node probe.mjs <base-url> [--paths /,/login] [--rate-limit-path /x --rate-limit-n 30] [--json]' }, 2)

let url
try { url = new URL(base) } catch { done({ error: `not a URL: ${base}` }, 2) }
if (!['http:', 'https:'].includes(url.protocol)) done({ error: 'only http and https are supported' }, 2)

export function isLoopbackHost(hostname) {
  const h = hostname.replace(/^\[|\]$/g, '').toLowerCase()
  if (h === 'localhost' || h.endsWith('.localhost')) return true
  if (isIP(h) === 4) return h.startsWith('127.')
  if (isIP(h) === 6) return h === '::1' || /^::ffff:127\./.test(h) || /^0{0,4}(:0{0,4}){6}:0{0,3}1$/.test(h)
  return false
}
if (!isLoopbackHost(url.hostname)) done({ error: `refused: ${url.hostname} is not a loopback address`, hint: 'probe.mjs only talks to an app running on this machine (localhost, 127.0.0.0/8, ::1). Never probe deployed or shared systems.' }, 3)

const extraHeaders = {}
for (const h of [].concat(args.header || [])) { const i = String(h).indexOf(':'); if (i > 0) extraHeaders[String(h).slice(0, i).trim()] = String(h).slice(i + 1).trim() }
const paths = String(args.paths && args.paths !== true ? args.paths : '/').split(',').map(p => p.trim()).filter(Boolean)
const EVIL_ORIGIN = 'https://sh-probe-evil.example'
const TIMEOUT = 5000

// node:http/https without keep-alive (agent: false): no pooled sockets survive the run. Redirects are never followed.
function req(path, { method = 'GET', headers = {} } = {}) {
  const target = new URL(path, url)
  if (!isLoopbackHost(target.hostname)) return Promise.reject(new Error('refused non-loopback redirect/target'))
  const mod = target.protocol === 'https:' ? https : http
  return new Promise((resolve, reject) => {
    const r = mod.request(target, {
      method, agent: false, timeout: TIMEOUT, rejectUnauthorized: false, // local dev certs are often self-signed; loopback only
      headers: { 'User-Agent': `security-hardening-probe/${SCRIPT_VERSION}`, Connection: 'close', ...extraHeaders, ...headers, ...(method === 'POST' ? { 'Content-Length': '2' } : {}) },
    }, (res) => {
      const chunks = []; let size = 0
      res.on('data', (c) => { if (size < 20000) { chunks.push(c); size += c.length } })
      res.on('end', () => {
        const hdrs = {}
        for (const [k, v] of Object.entries(res.headers)) if (k !== 'set-cookie') hdrs[k] = Array.isArray(v) ? v.join(', ') : v
        resolve({ status: res.statusCode, headers: hdrs, setCookies: res.headers['set-cookie'] || [], body: Buffer.concat(chunks).toString('utf8').slice(0, 20000) })
      })
      res.on('error', reject)
    })
    r.on('timeout', () => r.destroy(new Error('timeout')))
    r.on('error', reject)
    if (method === 'POST') r.write('{}')
    r.end()
  })
}

function cookieFlags(sc) {
  const [pair, ...attrs] = sc.split(';').map(s => s.trim())
  const name = pair.split('=')[0]
  const a = attrs.map(x => x.toLowerCase())
  const samesite = (a.find(x => x.startsWith('samesite=')) || '').split('=')[1] || null
  return { name, httponly: a.includes('httponly'), secure: a.includes('secure'), samesite, host_prefix: name.startsWith('__Host-'), max_age_or_expires: a.some(x => x.startsWith('max-age=') || x.startsWith('expires=')) }
}

const STACK_RE = /(Traceback \(most recent call last\)|at [\w$.<>]+ \(.*:\d+:\d+\)|\bat Object\.<anonymous>|Whoops!|Illuminate\\|SQLSTATE\[|PG::|ORA-\d{5}|django\.core\.exceptions|Exception in thread|System\.[A-Za-z.]+Exception|stack trace|ReferenceError:|TypeError: .* at |vendor\/laravel|node_modules\/)/i

const observations = []
const obs = (control, level, msg, detail) => observations.push({ control, level, msg, ...(detail ? { detail } : {}) })
const result = { script_version: SCRIPT_VERSION, base: url.origin, paths: {}, observations, cors: {}, error_page: null, rate_limit: null }

try {
  for (const p of paths) {
    const r = await req(p)
    const H = r.headers
    const entry = { status: r.status, headers: {}, cookies: r.setCookies.map(cookieFlags) }
    for (const k of ['content-security-policy', 'content-security-policy-report-only', 'strict-transport-security', 'x-content-type-options', 'x-frame-options', 'referrer-policy', 'permissions-policy', 'cross-origin-opener-policy', 'cross-origin-resource-policy', 'server', 'x-powered-by', 'cache-control', 'location']) if (H[k]) entry.headers[k] = H[k]
    result.paths[p] = entry
    if (!H['content-security-policy']) obs('C15', H['content-security-policy-report-only'] ? 'info' : 'low', `${p}: no enforced Content-Security-Policy${H['content-security-policy-report-only'] ? ' (report-only present)' : ''}`)
    if (!H['x-content-type-options']) obs('C15', 'low', `${p}: X-Content-Type-Options missing`)
    if (!H['x-frame-options'] && !/frame-ancestors/i.test(H['content-security-policy'] || '')) obs('C15', 'low', `${p}: no clickjacking protection (X-Frame-Options or CSP frame-ancestors)`)
    if (!H['referrer-policy']) obs('C15', 'info', `${p}: Referrer-Policy missing`)
    if (H['x-powered-by']) obs('C15', 'info', `${p}: X-Powered-By discloses ${H['x-powered-by']}`)
    if (url.protocol === 'https:' && !H['strict-transport-security']) obs('C08', 'low', `${p}: HTTPS response without Strict-Transport-Security`)
    for (const c of entry.cookies) {
      const looksSession = /sess|sid|auth|token|jwt|remember|login/i.test(c.name)
      if (!c.httponly && looksSession) obs('C09', 'medium', `${p}: cookie ${c.name} without HttpOnly`)
      if (!c.secure) obs('C09', url.protocol === 'https:' || looksSession ? 'low' : 'info', `${p}: cookie ${c.name} without Secure${url.protocol === 'http:' ? ' (local http: confirm the production config sets it)' : ''}`)
      if (!c.samesite) obs('C09', looksSession ? 'low' : 'info', `${p}: cookie ${c.name} without explicit SameSite`)
      else if (c.samesite === 'none' && looksSession) obs('C09', 'medium', `${p}: session cookie ${c.name} with SameSite=None (cross-site requests carry it; check CSRF C06)`)
    }
    if (/cache/i.test(JSON.stringify(entry.cookies)) === false && entry.cookies.some(c => /sess|auth|token/i.test(c.name)) && !/no-store|private/i.test(H['cache-control'] || '')) obs('C15', 'info', `${p}: sets a session cookie without Cache-Control: no-store/private`)
  }

  // CORS: does the app trust an arbitrary origin?
  const p0 = paths[0]
  const simple = await req(p0, { headers: { Origin: EVIL_ORIGIN } })
  const pre = await req(p0, { method: 'OPTIONS', headers: { Origin: EVIL_ORIGIN, 'Access-Control-Request-Method': 'POST', 'Access-Control-Request-Headers': 'content-type,authorization' } })
  const acao = simple.headers['access-control-allow-origin'] || pre.headers['access-control-allow-origin'] || null
  const acac = (simple.headers['access-control-allow-credentials'] || pre.headers['access-control-allow-credentials'] || '').toLowerCase() === 'true'
  result.cors = { path: p0, allow_origin: acao, allow_credentials: acac, preflight_status: pre.status, allow_methods: pre.headers['access-control-allow-methods'] || null }
  if (acao === EVIL_ORIGIN && acac) obs('C07', 'high', `${p0}: reflects an arbitrary Origin WITH credentials — any site can read authenticated responses`)
  else if (acao === EVIL_ORIGIN) obs('C07', 'medium', `${p0}: reflects an arbitrary Origin (without credentials)`)
  else if (acao === '*' && acac) obs('C07', 'medium', `${p0}: wildcard origin with credentials header (browsers block it, but the intent is wrong)`)
  else if (acao === 'null') obs('C07', 'medium', `${p0}: allows Origin "null" (sandboxed iframes, file://)`)

  // Error page disclosure
  const ep = await req(`/__sh_probe_not_found__/%27%22%3Cx%3E?id=%27&n[]=1`)
  const stack = STACK_RE.exec(ep.body)
  result.error_page = { status: ep.status, stack_trace_pattern: stack ? stack[0].slice(0, 80) : null, reflects_input: ep.body.includes('<x>') }
  if (stack) obs('C14', 'low', `error response for an unknown path shows internals (${stack[0].slice(0, 60)})`)
  if (ep.body.includes('<x>')) obs('C05', 'medium', 'error page reflects the request path unescaped (<x> came back verbatim) — check for reflected XSS')

  // Optional rate-limit check: bounded burst, user-chosen path and method.
  if (args['rate-limit-path']) {
    const n = Math.min(Math.max(Number(args['rate-limit-n'] || 30), 5), 60)
    const method = String(args['rate-limit-method'] || 'GET').toUpperCase()
    if (!['GET', 'HEAD', 'POST'].includes(method)) done({ error: '--rate-limit-method must be GET, HEAD or POST' }, 2)
    const statuses = []
    for (let i = 0; i < n; i++) {
      const r = await req(String(args['rate-limit-path']), { method, headers: method === 'POST' ? { 'Content-Type': 'application/json' } : {} })
      statuses.push(r.status)
      if (r.status === 429) break
    }
    const first429 = statuses.indexOf(429)
    result.rate_limit = { path: args['rate-limit-path'], method, sent: statuses.length, first_429_at: first429 >= 0 ? first429 + 1 : null, statuses: [...new Set(statuses)] }
    if (first429 < 0) obs('C10', 'medium', `${args['rate-limit-path']}: ${statuses.length} ${method} requests in a burst, no 429 (check whether a proxy/WAF limits in production)`)
  }
} catch (e) {
  done({ error: `probe failed: ${e.cause?.code || e.message}`, hint: 'is the app running locally at that address?' }, 3)
}

function human(o) {
  if (o.error) { console.log(o.error); if (o.hint) console.log(`  → ${o.hint}`); return }
  console.log(`probe ${o.base} (v${o.script_version})`)
  for (const [p, e] of Object.entries(o.paths)) console.log(`  ${p} → ${e.status}  cookies: ${e.cookies.map(c => `${c.name}[${c.httponly ? 'H' : '-'}${c.secure ? 'S' : '-'}${c.samesite || '-'}]`).join(' ') || '-'}`)
  console.log(`  CORS: allow-origin=${o.cors.allow_origin} credentials=${o.cors.allow_credentials}`)
  if (o.rate_limit) console.log(`  rate limit: ${o.rate_limit.sent} sent, first 429 at ${o.rate_limit.first_429_at ?? 'never'}`)
  for (const x of o.observations) console.log(`  [${x.control}] ${x.level}: ${x.msg}`)
}
done(result, 0)
