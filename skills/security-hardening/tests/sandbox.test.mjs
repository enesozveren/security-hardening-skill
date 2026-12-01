// Tests for scripts/sandbox.mjs. Dry-run tests always run; real container tests run only when Docker and the
// node:20-alpine image are already present (the tests never pull images).
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, writeFileSync, rmSync, existsSync, mkdirSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { spawnSync } from 'node:child_process'

const SCRIPT = join(dirname(fileURLToPath(import.meta.url)), '..', 'scripts', 'sandbox.mjs')
const sb = (...argv) => {
  const r = spawnSync(process.execPath, [SCRIPT, ...argv], { encoding: 'utf8', timeout: 120000 })
  let json = null
  try { json = JSON.parse(r.stdout) } catch {}
  return { code: r.status, json, stdout: r.stdout }
}
const dirs = []
function fixture(files) {
  const d = mkdtempSync(join(tmpdir(), 'shs-')); dirs.push(d)
  for (const [rel, content] of Object.entries(files)) { mkdirSync(dirname(join(d, rel)), { recursive: true }); writeFileSync(join(d, rel), content) }
  return d
}
process.on('exit', () => { for (const d of dirs) try { rmSync(d, { recursive: true, force: true }) } catch {} })

const docker = spawnSync('docker', ['images', '--format', '{{.Repository}}:{{.Tag}}'], { encoding: 'utf8' })
const hasNodeImage = docker.status === 0 && docker.stdout.split('\n').includes('node:20-alpine')

test('usage errors exit 2', () => {
  assert.equal(sb().code, 2)
  assert.equal(sb('run').code, 2)
  const t = fixture({ 'package.json': '{}' })
  assert.equal(sb('run', t).code, 2) // no --cmd
  assert.equal(sb('nope').code, 2)
})

test('image-for picks an image from the stack', () => {
  assert.equal(sb('image-for', fixture({ 'package.json': '{}' }), '--json').json.suggested_image, 'node:20-alpine')
  assert.equal(sb('image-for', fixture({ 'package.json': '{}', '.nvmrc': 'v22.3.0\n' }), '--json').json.suggested_image, 'node:22-alpine')
  assert.equal(sb('image-for', fixture({ 'requirements.txt': 'flask' }), '--json').json.suggested_image, 'python:3.12-slim')
  assert.equal(sb('image-for', fixture({ 'composer.json': '{}' }), '--json').json.suggested_image, 'php:8.3-cli')
  assert.equal(sb('image-for', fixture({ 'go.mod': 'module x' }), '--json').json.suggested_image, 'golang:1.23-alpine')
})

test('dry run shows an isolated docker invocation', () => {
  const t = fixture({ 'package.json': '{}' })
  const r = sb('run', t, '--cmd', 'npm test', '--env', 'JWT_SECRET=test-not-real,BAD KEY=x,=y', '--dry-run', '--json')
  assert.equal(r.code, 0)
  const argv = r.json.steps[0].argv
  const after = (flag) => argv[argv.indexOf(flag) + 1]
  assert.equal(after('--network'), 'none')
  assert.equal(after('--cap-drop'), 'ALL')
  assert.ok(argv.includes('--read-only'))
  assert.equal(after('--security-opt'), 'no-new-privileges')
  assert.notEqual(after('--user'), '0')
  assert.ok(argv.includes('JWT_SECRET=test-not-real'))
  assert.ok(!argv.some(a => a.startsWith('BAD KEY')))
  assert.ok(!argv.some(a => /^PATH=|^USERPROFILE=|^APPDATA=/.test(a)), 'host environment must not leak')
  assert.equal(r.json.sandbox.network, 'none')
})

test('networked install requires explicit consent flag and disables lifecycle scripts', () => {
  const t = fixture({ 'package.json': '{}' })
  assert.equal(sb('run', t, '--cmd', 'npm test', '--install', 'npm ci').code, 3)
  const r = sb('run', t, '--cmd', 'npm test', '--install', 'npm ci', '--allow-network-install', '--dry-run', '--json')
  assert.equal(r.code, 0)
  const [install, cmd] = r.json.steps
  assert.equal(install.network, 'bridge')
  assert.match(install.argv.at(-1), /npm ci --ignore-scripts/)
  assert.equal(cmd.network, 'none')
  const c = sb('run', fixture({ 'composer.json': '{}' }), '--cmd', 'vendor/bin/phpunit', '--install', 'composer install', '--allow-network-install', '--dry-run', '--json')
  assert.match(c.json.steps[0].argv.at(-1), /composer install --no-scripts/)
})

test('refuses to run as root', () => {
  assert.equal(sb('run', fixture({ 'a.txt': 'x' }), '--cmd', 'true', '--user', 'root', '--dry-run').code, 2)
  assert.equal(sb('run', fixture({ 'a.txt': 'x' }), '--cmd', 'true', '--user', '0:0', '--dry-run').code, 2)
})

test('real container: no network, read-only root, non-root, original untouched, .git not copied', { skip: !hasNodeImage && 'docker or node:20-alpine not available' }, () => {
  const t = fixture({ 'package.json': '{}', 'src/a.js': 'x', '.git/config': '[core]', '.security-hardening/run/x.json': '{}' })
  const cmd = [
    'id -u',
    '(wget -q -T 3 -O- http://example.com >/dev/null 2>&1 && echo NET-OPEN || echo NET-BLOCKED)',
    '(touch /rootfs-test 2>/dev/null && echo ROOT-WRITABLE || echo ROOT-READONLY)',
    'touch /work/new-file && echo WORK-WRITABLE',
    '(test -e .git && echo GIT-COPIED || echo GIT-ABSENT)',
    '(test -e .security-hardening && echo RUNDIR-COPIED || echo RUNDIR-ABSENT)',
  ].join('; ')
  const r = sb('run', t, '--cmd', cmd, '--image', 'node:20-alpine', '--timeout', '60', '--json')
  assert.equal(r.code, 0, r.stdout)
  const o = r.json.steps[0].stdout_tail
  assert.match(o, /NET-BLOCKED/)
  assert.match(o, /ROOT-READONLY/)
  assert.match(o, /WORK-WRITABLE/)
  assert.match(o, /GIT-ABSENT/)
  assert.match(o, /RUNDIR-ABSENT/)
  assert.doesNotMatch(o.split('\n')[0], /^0$/)
  assert.equal(existsSync(join(t, 'new-file')), false, 'the original target must not change')
})

test('real container: timeout kills the command and reports failure', { skip: !hasNodeImage && 'docker or node:20-alpine not available' }, () => {
  const r = sb('run', fixture({ 'a.txt': 'x' }), '--cmd', 'sleep 60', '--image', 'node:20-alpine', '--timeout', '4', '--json')
  assert.equal(r.code, 1)
  assert.equal(r.json.steps[0].timed_out, true)
  const left = spawnSync('docker', ['ps', '-a', '--filter', 'name=sh-sandbox', '--format', '{{.Names}}'], { encoding: 'utf8' })
  assert.equal(left.stdout.trim(), '', 'no container may be left behind')
})

test('missing image is not pulled without --pull', { skip: docker.status !== 0 && 'docker not available' }, () => {
  const r = sb('run', fixture({ 'a.txt': 'x' }), '--cmd', 'true', '--image', 'sh-test/definitely-not-present:0', '--json')
  assert.equal(r.code, 3)
  assert.match(r.stdout, /not present locally/)
})
