// Tests for scripts/probe.mjs against throwaway local HTTP servers.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { spawn } from 'node:child_process'

const SCRIPT = join(dirname(fileURLToPath(import.meta.url)), '..', 'scripts', 'probe.mjs')
function probe(...argv) {
  return new Promise((res) => {
    const p = spawn(process.execPath, [SCRIPT, ...argv, '--json'])
    let out = ''; p.stdout.on('data', d => (out += d)); p.on('close', code => { let json = null; try { json = JSON.parse(out) } catch {} res({ code, json, out }) })
  })
}
function server(handler) {
  return new Promise((res) => { const s = createServer(handler); s.listen(0, '127.0.0.1', () => res(s)) })
}
const levels = (o, control) => o.json.observations.filter(x => x.control === control)

test('refuses non-loopback hosts', async () => {
  for (const u of ['http://example.com', 'http://10.0.0.5:3000', 'http://192.168.1.10', 'http://169.254.169.254/latest/meta-data', 'http://localhost.evil.com']) {
    const r = await probe(u)
    assert.equal(r.code, 3, u)
    assert.match(r.json.error, /not a loopback address/)
  }
  assert.equal((await probe('ftp://localhost')).code, 2)
  assert.equal((await probe('not a url')).code, 2)
})

test('insecure app: reflected CORS with credentials, weak cookies, missing headers, stack trace, no rate limit', async () => {
  const s = await server((req, res) => {
    if (req.headers.origin) { res.setHeader('Access-Control-Allow-Origin', req.headers.origin); res.setHeader('Access-Control-Allow-Credentials', 'true') }
    res.setHeader('X-Powered-By', 'Express')
    if (req.url.startsWith('/__sh_probe')) { res.statusCode = 500; return res.end('TypeError: x is undefined\n    at Object.<anonymous> (/app/server.js:10:5)') }
    res.setHeader('Set-Cookie', ['session=abc123secretvalue; Path=/', 'theme=dark; Path=/'])
    res.end('ok')
  })
  const port = s.address().port
  const r = await probe(`http://127.0.0.1:${port}`, '--paths', '/', '--rate-limit-path', '/login', '--rate-limit-n', '10')
  s.close()
  assert.equal(r.code, 0, r.out)
  assert.ok(levels(r, 'C07').some(o => o.level === 'high'))
  assert.ok(levels(r, 'C09').some(o => /session without HttpOnly/.test(o.msg)))
  assert.ok(levels(r, 'C15').some(o => /Content-Security-Policy/.test(o.msg)))
  assert.ok(levels(r, 'C14').length === 1)
  assert.equal(r.json.rate_limit.first_429_at, null)
  assert.ok(levels(r, 'C10').length === 1)
  assert.doesNotMatch(r.out, /abc123secretvalue/, 'cookie values must never appear in the output')
})

test('hardened app: no CORS reflection, good cookies, headers present, 429 detected', async () => {
  let n = 0
  const s = await server((req, res) => {
    res.setHeader('Content-Security-Policy', "default-src 'self'; frame-ancestors 'none'")
    res.setHeader('X-Content-Type-Options', 'nosniff')
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin')
    if (req.url === '/login') { n++; if (n > 5) { res.statusCode = 429; return res.end('slow down') } }
    if (req.url.startsWith('/__sh_probe')) { res.statusCode = 404; return res.end('Not found') }
    res.setHeader('Set-Cookie', '__Host-session=v; Path=/; HttpOnly; Secure; SameSite=Lax')
    res.setHeader('Cache-Control', 'no-store')
    res.end('ok')
  })
  const port = s.address().port
  const r = await probe(`http://localhost:${port}`, '--paths', '/', '--rate-limit-path', '/login', '--rate-limit-n', '20')
  s.close()
  assert.equal(r.code, 0, r.out)
  assert.equal(levels(r, 'C07').length, 0)
  assert.equal(levels(r, 'C09').length, 0)
  assert.equal(levels(r, 'C15').length, 0)
  assert.equal(levels(r, 'C14').length, 0)
  assert.equal(r.json.rate_limit.first_429_at, 6)
  assert.equal(levels(r, 'C10').length, 0)
})

test('does not follow redirects off the machine', async () => {
  const s = await server((req, res) => { res.statusCode = 302; res.setHeader('Location', 'http://example.com/'); res.end() })
  const r = await probe(`http://127.0.0.1:${s.address().port}`)
  s.close()
  assert.equal(r.code, 0)
  assert.equal(r.json.paths['/'].status, 302)
  assert.equal(r.json.paths['/'].headers.location, 'http://example.com/')
})

test('unreachable local app exits 3', async () => {
  const s = await server(() => {}); const port = s.address().port; s.close()
  const r = await probe(`http://127.0.0.1:${port}`)
  assert.equal(r.code, 3)
})
