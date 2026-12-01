#!/usr/bin/env node
// security-hardening · sandbox.mjs
// Runs target-controlled commands (tests, builds, type-checks) in a Docker sandbox: disposable copy of the source,
// no network, no capabilities, read-only root filesystem, explicit env allowlist, CPU/memory/pids/time limits.
// Node 18+, no dependencies. See references/SANDBOX.md.
//
// Usage:
//   node sandbox.mjs detect [--json]
//   node sandbox.mjs run <target> --cmd "<command>" [--image node:20-alpine] [--scratch <dir>] [--keep]
//        [--install "<command>" --allow-network-install] [--pull] [--with-git] [--no-host-deps]
//        [--env KEY=VALUE,KEY2=VALUE2] [--cpus 2] [--memory 2g] [--pids 512] [--timeout 900]
//        [--dry-run] [--json] [--out result.json]
//   node sandbox.mjs image-for <target>        suggest an image from the target's stack
//
// --install runs a separate dependency-install step WITH network (only when --allow-network-install is given, which the
// agent passes only after the user agreed) and with lifecycle scripts disabled where the package manager allows it.
// The test command itself always runs with --network none.
// Exit codes: 0 command succeeded, 1 command failed / timed out, 2 usage error, 3 sandbox unavailable or refused.
import { spawnSync } from 'node:child_process'
import { mkdtempSync, cpSync, rmSync, existsSync, writeFileSync, readFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve, basename, relative, sep } from 'node:path'
import { parseArgs, SCRIPT_VERSION } from './lib/files.mjs'

const args = parseArgs(process.argv.slice(2))
const sub = args._[0]
const out = (obj, code = 0) => {
  if (args.out) writeFileSync(args.out, JSON.stringify(obj, null, 2))
  if (args.json) console.log(JSON.stringify(obj, null, 2))
  else printHuman(obj)
  process.exit(code)
}
function printHuman(o) {
  if (o.error) { console.log(`sandbox: ${o.error}`); if (o.hint) console.log(`  → ${o.hint}`); return }
  if (o.docker) { console.log(`docker: ${o.docker.available ? `available (server ${o.docker.server})` : 'not available'}${o.docker.reason ? ` — ${o.docker.reason}` : ''}`); if (o.images) console.log(`local images: ${o.images.join(', ') || '(none)'}`); return }
  if (o.suggested_image) { console.log(`suggested image: ${o.suggested_image} (${o.reason})`); return }
  console.log(`${o.dry_run ? 'DRY RUN — would run' : 'ran'}: ${o.command}`)
  for (const s of o.steps || []) {
    console.log(`  [${s.name}] network=${s.network} exit=${s.exit_code ?? '-'}${s.timed_out ? ' TIMED OUT' : ''} ${s.duration_ms ?? ''}ms`)
    if (!o.dry_run) { if (s.stdout_tail) console.log(indent(s.stdout_tail)); if (s.stderr_tail) console.log(indent(s.stderr_tail)) }
    else console.log(`    docker ${s.argv.join(' ')}`)
  }
  console.log(`sandbox: ${JSON.stringify(o.sandbox)}`)
}
const indent = (s) => s.split('\n').map(l => `    ${l}`).join('\n')
const tail = (s, n = 60) => { const lines = String(s || '').split('\n'); return lines.slice(-n).join('\n').trim() }
const docker = (argv, opts = {}) => spawnSync('docker', argv, { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, ...opts })

function detectDocker() {
  const v = docker(['version', '--format', '{{.Server.Version}}'])
  if (v.error) return { available: false, reason: 'docker CLI not found' }
  if (v.status !== 0) return { available: false, reason: tail(v.stderr, 3) || 'docker daemon not reachable' }
  return { available: true, server: v.stdout.trim() }
}
function localImages() {
  const r = docker(['images', '--format', '{{.Repository}}:{{.Tag}}'])
  return r.status === 0 ? r.stdout.split('\n').map(s => s.trim()).filter(s => s && !s.includes('<none>')) : []
}

function suggestImage(target) {
  const has = (f) => existsSync(join(target, f))
  const nvmrc = has('.nvmrc') ? readFileSync(join(target, '.nvmrc'), 'utf8').trim().replace(/^v/, '').split('.')[0] : null
  if (has('package.json')) return { image: `node:${/^\d+$/.test(nvmrc || '') ? nvmrc : '20'}-alpine`, reason: 'package.json' }
  if (has('pyproject.toml') || has('requirements.txt') || has('Pipfile')) return { image: 'python:3.12-slim', reason: 'Python project' }
  if (has('composer.json')) return { image: 'php:8.3-cli', reason: 'composer.json' }
  if (has('go.mod')) return { image: 'golang:1.23-alpine', reason: 'go.mod' }
  if (has('Cargo.toml')) return { image: 'rust:1-slim', reason: 'Cargo.toml' }
  if (has('Gemfile')) return { image: 'ruby:3.3-slim', reason: 'Gemfile' }
  if (has('pom.xml') || has('build.gradle') || has('build.gradle.kts')) return { image: 'eclipse-temurin:21-jdk', reason: 'JVM build file' }
  if (existsSync(target) && spawnSync(process.platform === 'win32' ? 'cmd' : 'sh', process.platform === 'win32' ? ['/c', 'dir /b *.csproj *.sln'] : ['-c', 'ls *.csproj *.sln'], { cwd: target, encoding: 'utf8' }).stdout?.trim()) return { image: 'mcr.microsoft.com/dotnet/sdk:8.0', reason: '.NET project' }
  return { image: 'alpine:latest', reason: 'no known stack marker' }
}

// Package managers' "no lifecycle scripts" switches, appended to install commands that do not already set one.
function hardenInstall(cmd) {
  if (/--ignore-scripts|--no-scripts/.test(cmd)) return cmd
  if (/^\s*(npm|pnpm|yarn|bun)\b/.test(cmd)) return `${cmd} --ignore-scripts`
  if (/^\s*composer\s+install\b/.test(cmd)) return `${cmd} --no-scripts`
  return cmd
}

function parseEnv(s) {
  const env = {}
  if (!s || s === true) return env
  for (const pair of String(s).split(',')) {
    const i = pair.indexOf('=')
    if (i <= 0) continue
    const k = pair.slice(0, i).trim(), v = pair.slice(i + 1)
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(k)) continue
    env[k] = v
  }
  return env
}

if (!sub || sub === 'help' || args.help) {
  console.log('usage: node sandbox.mjs detect | image-for <target> | run <target> --cmd "<command>" [options] (see header of this file)')
  process.exit(sub ? 0 : 2)
}

if (sub === 'detect') {
  const d = detectDocker()
  out({ script_version: SCRIPT_VERSION, docker: d, images: d.available ? localImages() : [] }, d.available ? 0 : 3)
}

if (sub === 'image-for') {
  const target = args._[1] && resolve(args._[1])
  if (!target || !existsSync(target)) out({ error: 'image-for needs an existing <target>' }, 2)
  const s = suggestImage(target)
  out({ script_version: SCRIPT_VERSION, suggested_image: s.image, reason: s.reason })
}

if (sub !== 'run') out({ error: `unknown subcommand "${sub}"` }, 2)

const target = args._[1] && resolve(args._[1])
if (!target || !existsSync(target)) out({ error: 'run needs an existing <target>' }, 2)
if (!args.cmd || args.cmd === true) out({ error: 'run needs --cmd "<command>"' }, 2)
if (args.install && !args['allow-network-install']) out({ error: '--install needs network access; pass --allow-network-install only after the user agreed to a networked dependency install', hint: 'or run tests with the dependencies already present in the target (host node_modules / vendor are copied unless --no-host-deps)' }, 3)

const image = args.image && args.image !== true ? String(args.image) : suggestImage(target).image
const cpus = String(args.cpus || '2'), memory = String(args.memory || '2g'), pids = String(args.pids || '512')
const timeoutS = Number(args.timeout || 900)
const userEnv = parseEnv(args.env)
const baseEnv = { CI: '1', HOME: '/tmp/home', TMPDIR: '/tmp', NODE_ENV: 'test', PYTHONDONTWRITEBYTECODE: '1', npm_config_cache: '/tmp/npm-cache', npm_config_update_notifier: 'false', XDG_CACHE_HOME: '/tmp/cache' }
const env = { ...baseEnv, ...userEnv }

const SKIP_COPY = new Set(['.security-hardening', '.terraform'])
if (!args['with-git']) SKIP_COPY.add('.git')
if (args['no-host-deps']) for (const d of ['node_modules', 'vendor', '.venv', 'venv']) SKIP_COPY.add(d)

// Never root inside the container: the host user's ids on POSIX (so the bind-mounted scratch copy stays writable),
// uid/gid 1000 elsewhere (Docker Desktop bind mounts accept any uid). --user root is refused.
const containerUser = args.user && args.user !== true ? String(args.user) : (typeof process.getuid === 'function' && process.getuid() !== 0 ? `${process.getuid()}:${process.getgid()}` : '1000:1000')
if (/^(0|root)(:|$)/.test(containerUser)) out({ error: 'refusing to run the sandbox as root' }, 2)

const steps = []
const name =`sh-sandbox-${process.pid}-${Date.now()}`
let scratch = args.scratch && args.scratch !== true ? resolve(String(args.scratch)) : null

function dockerRunArgv({ network, cmd, stepName }) {
  const argv = ['run', '--rm', '--name', `${name}-${stepName}`,
    '--network', network,
    '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
    '--read-only', '--tmpfs', '/tmp:rw,exec,size=1g',
    '--cpus', cpus, '--memory', memory, '--memory-swap', memory, '--pids-limit', pids,
    '--user', containerUser,
    '-v', `${scratch}:/work:rw`, '-w', '/work']
  for (const [k, v] of Object.entries(env)) argv.push('-e', `${k}=${v}`)
  argv.push('--entrypoint', 'sh', image, '-c', `mkdir -p /tmp/home && ${cmd}`)
  return argv
}

const installCmd = args.install && args.install !== true ? hardenInstall(String(args.install)) : null
const plan = []
if (installCmd) plan.push({ stepName: 'install', network: 'bridge', cmd: installCmd })
plan.push({ stepName: 'command', network: 'none', cmd: String(args.cmd) })

const sandboxInfo = { kind: 'docker', image, network: 'none', limits: `${cpus} CPU, ${memory} memory, ${pids} pids, ${timeoutS}s`, note: installCmd ? `dependency install ran separately with network and lifecycle scripts disabled: ${installCmd}` : 'no dependency install; host-installed dependencies copied into the disposable source copy' }

if (args['dry-run']) {
  scratch = scratch || join(tmpdir(), 'sh-sandbox-<random>')
  out({ script_version: SCRIPT_VERSION, dry_run: true, target, scratch, command: String(args.cmd), steps: plan.map(p => ({ name: p.stepName, network: p.network, argv: dockerRunArgv(p) })), sandbox: sandboxInfo })
}

const d = detectDocker()
if (!d.available) out({ error: `Docker is not available (${d.reason})`, hint: 'ask the user: run the command unsandboxed on the host, or skip running target code (fixes are then verified statically) — see references/SANDBOX.md', sandbox: { kind: 'none-target-code-not-run' } }, 3)
if (!localImages().includes(image)) {
  if (!args.pull) out({ error: `image ${image} is not present locally`, hint: `pulling it downloads it from the registry; ask the user first, then re-run with --pull (or pick a local image with --image: ${localImages().slice(0, 8).join(', ')})` }, 3)
  const p = docker(['pull', image], { stdio: ['ignore', 'pipe', 'pipe'] })
  if (p.status !== 0) out({ error: `docker pull ${image} failed`, hint: tail(p.stderr, 5) }, 3)
}

const createdScratch = !scratch
if (!scratch) scratch = mkdtempSync(join(tmpdir(), 'sh-sandbox-'))
const work = scratch
try {
  cpSync(target, work, {
    recursive: true, dereference: false, verbatimSymlinks: true,
    filter: (src) => {
      const rel = relative(target, src)
      if (!rel) return true
      const first = rel.split(sep)[0]
      return !SKIP_COPY.has(first) && !rel.split(sep).some(p => p === '.security-hardening')
    },
  })
} catch (e) {
  if (createdScratch && !args.keep) rmSync(work, { recursive: true, force: true })
  out({ error: `copying the target into the scratch directory failed: ${e.message}` }, 3)
}

let failed = false
for (const p of plan) {
  const argv = dockerRunArgv(p)
  const t0 = Date.now()
  const r = docker(argv, { timeout: timeoutS * 1000, killSignal: 'SIGKILL' })
  const timedOut = r.error && /ETIMEDOUT/.test(String(r.error.code || r.error.message))
  if (timedOut) docker(['kill', `${name}-${p.stepName}`])
  const step = { name: p.stepName, network: p.network, exit_code: r.status, timed_out: !!timedOut, duration_ms: Date.now() - t0, stdout_tail: tail(r.stdout), stderr_tail: tail(r.stderr, 30) }
  steps.push(step)
  if (timedOut || r.status !== 0) { failed = true; break }
}

if (!args.keep && createdScratch) rmSync(work, { recursive: true, force: true })
const result = { script_version: SCRIPT_VERSION, target, scratch: args.keep || !createdScratch ? work : null, command: String(args.cmd), image, steps, ok: !failed, sandbox: sandboxInfo }
out(result, failed ? 1 : 0)
