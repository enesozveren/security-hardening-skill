// Test helpers: temp fixtures, optional git init, script runner. Zero dependencies.
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { spawnSync } from 'node:child_process'

const here = dirname(fileURLToPath(import.meta.url))
export const SCRIPTS_DIR = join(here, '..', 'scripts')
export const SCAN = join(SCRIPTS_DIR, 'scan.mjs')
export const INVENTORY = join(SCRIPTS_DIR, 'inventory.mjs')

const created = new Set()

/** Create a temp dir from { 'relative/path': 'content' }. Registered for cleanup. */
export function makeFixture(files = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'sh-test-'))
  created.add(dir)
  for (const [rel, content] of Object.entries(files)) {
    const full = join(dir, ...rel.split('/'))
    mkdirSync(dirname(full), { recursive: true })
    writeFileSync(full, content)
  }
  return dir
}

export function cleanup(dir) {
  try { rmSync(dir, { recursive: true, force: true }) } catch { /* ignore */ }
  created.delete(dir)
}
export function cleanupAll() { for (const d of [...created]) cleanup(d) }
process.on('exit', cleanupAll)

export function gitAvailable() {
  const r = spawnSync('git', ['--version'], { encoding: 'utf8' })
  return r.status === 0
}

/** git init + add + commit the whole fixture. Returns true on success. */
export function gitCommitAll(dir) {
  const run = (...a) => spawnSync('git', ['-C', dir, '-c', 'user.email=t@t', '-c', 'user.name=t', '-c', 'commit.gpgsign=false', ...a], { encoding: 'utf8' })
  if (run('init', '-q').status !== 0) return false
  if (run('add', '-A').status !== 0) return false
  return run('commit', '-q', '-m', 'init').status === 0
}

/** Run a script with --json (plus extra args). Returns { status, stdout, stderr, json }. */
export function runScript(script, dir, extra = []) {
  const r = spawnSync(process.execPath, [script, dir, '--json', ...extra], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 })
  let json = null
  try { json = JSON.parse(r.stdout) } catch { /* leave null */ }
  return { status: r.status, stdout: r.stdout, stderr: r.stderr, json }
}

/** Build a fixture, run the script, clean up, return the result. */
export function scanFiles(files, extra = []) {
  const dir = makeFixture(files)
  try { return runScript(SCAN, dir, extra) } finally { cleanup(dir) }
}
export function inventoryFiles(files, { git = false, extra = [] } = {}) {
  const dir = makeFixture(files)
  try {
    if (git) gitCommitAll(dir)
    return runScript(INVENTORY, dir, extra)
  } finally { cleanup(dir) }
}
