// Tests for lib/supply-chain.mjs and scan.mjs --history.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, writeFileSync, rmSync, mkdirSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { spawnSync } from 'node:child_process'
import { typosquatOf, editDistance, npmLockfileFindings } from '../scripts/lib/supply-chain.mjs'

const SCAN = join(dirname(fileURLToPath(import.meta.url)), '..', 'scripts', 'scan.mjs')
const git = (d, ...a) => spawnSync('git', ['-C', d, '-c', 'user.email=t@t', '-c', 'user.name=t', '-c', 'commit.gpgsign=false', ...a], { encoding: 'utf8' })
const hasGit = spawnSync('git', ['--version']).status === 0
const scanJson = (...a) => JSON.parse(spawnSync(process.execPath, [SCAN, ...a, '--json'], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 }).stdout)

test('edit distance', () => {
  assert.equal(editDistance('lodash', 'lodahs'), 1)
  assert.equal(editDistance('express', 'expres'), 1)
  assert.equal(editDistance('requests', 'reqeusts'), 1)
  assert.equal(editDistance('abc', 'xyz', 1), 2)
})

test('typosquat candidates are flagged, real packages are not', () => {
  for (const [name, like, eco] of [['lodahs', 'lodash', 'npm'], ['expres', 'express', 'npm'], ['axois', 'axios', 'npm'], ['crossenv', 'cross-env', 'npm'],
    ['reqeusts', 'requests', 'pypi'], ['python-dateutils', 'python-dateutil', 'pypi'], ['urlib3', 'urllib3', 'pypi'], ['lodash-js', 'lodash', 'npm'], ['node-axios', 'axios', 'npm']]) {
    assert.equal(typosquatOf(name, eco), like, name)
  }
  for (const [name, eco] of [['lodash', 'npm'], ['preact', 'npm'], ['react-dnd', 'npm'], ['mysql2', 'npm'], ['@dnd-kit/core', 'npm'], ['@types/react-dom', 'npm'],
    ['cors', 'npm'], ['pino', 'npm'], ['requests', 'pypi'], ['httpx', 'pypi'], ['my-internal-tool', 'npm'], ['left-pad', 'npm']]) {
    assert.equal(typosquatOf(name, eco), null, name)
  }
})

test('lockfile checks: http source, foreign host, unpinned git, missing integrity (aggregated), install scripts', () => {
  const lock = { lockfileVersion: 3, packages: {
    '': { name: 'app' },
    'node_modules/a': { resolved: 'http://registry.npmjs.org/a/-/a-1.0.0.tgz', integrity: 'sha512-x' },
    'node_modules/b': { resolved: 'https://evil.example.com/b-1.0.0.tgz', integrity: 'sha512-x' },
    'node_modules/c': { resolved: 'git+https://github.com/x/c.git#main' },
    'node_modules/d': { resolved: 'https://registry.npmjs.org/d/-/d-1.0.0.tgz' },
    'node_modules/e': { resolved: 'https://registry.npmjs.org/e/-/e-1.0.0.tgz' },
    'node_modules/f': { resolved: 'https://registry.npmjs.org/f/-/f-1.0.0.tgz', integrity: 'sha512-x', hasInstallScript: true },
    'node_modules/g': { resolved: 'https://registry.npmjs.org/g/-/g-1.0.0.tgz', integrity: 'sha512-x' },
  } }
  const kinds = npmLockfileFindings('package-lock.json', JSON.stringify(lock)).map(o => `${o.kind}:${o.package}`)
  for (const k of ['lockfile-insecure-source:a', 'lockfile-foreign-source:b', 'lockfile-unpinned-git:c', 'lockfile-missing-integrity:(2 packages)', 'install-scripts:(1 packages)']) assert.ok(kinds.includes(k), k)
  assert.ok(!kinds.some(k => k.endsWith(':g')))
  const priv = npmLockfileFindings('package-lock.json', JSON.stringify({ packages: { 'node_modules/b': { resolved: 'https://npm.corp.example/b-1.tgz', integrity: 'x' } } }), { registry: 'https://npm.corp.example/' })
  assert.equal(priv.length, 0)
})

test('scan reports C33 dependency findings and respects --controls', () => {
  const d = mkdtempSync(join(tmpdir(), 'shsc-'))
  try {
    writeFileSync(join(d, 'package.json'), JSON.stringify({ dependencies: { lodahs: '^1.0.0', express: '^4.21.0' } }))
    writeFileSync(join(d, 'requirements.txt'), 'reqeusts==2.0.0\nflask==3.0.0\n')
    const o = scanJson(d)
    assert.deepEqual(o.dependencies.filter(x => x.kind === 'typosquat-candidate').map(x => x.package).sort(), ['lodahs', 'reqeusts'])
    assert.ok(!scanJson(d, '--controls', 'C17').dependencies.some(x => x.control === 'C33'))
  } finally { rmSync(d, { recursive: true, force: true }) }
})

test('--history finds a secret removed from HEAD, redacted, with commit info', { skip: !hasGit && 'git not available' }, () => {
  const d = mkdtempSync(join(tmpdir(), 'shhist-'))
  const fake = 'AKIA' + 'Q7EXAMPLEFAKEKEY'
  try {
    git(d, 'init', '-q')
    mkdirSync(join(d, 'src'))
    writeFileSync(join(d, 'src', 'config.js'), `const key = '${fake}'\n`)
    git(d, 'add', '-A'); git(d, 'commit', '-q', '-m', 'add config')
    writeFileSync(join(d, 'src', 'config.js'), 'const key = process.env.AWS_KEY\n')
    git(d, 'add', '-A'); git(d, 'commit', '-q', '-m', 'use env')
    const without = scanJson(d)
    assert.ok(!without.hits.some(h => h.rule === 'C12-aws-key'))
    assert.equal(without.history, null)
    const r = spawnSync(process.execPath, [SCAN, d, '--json', '--history'], { encoding: 'utf8' })
    assert.ok(!r.stdout.includes(fake), 'secret must be redacted')
    const o = JSON.parse(r.stdout)
    const h = o.hits.find(x => x.rule === 'C12-aws-key' && x.in_history)
    assert.ok(h, 'history hit expected')
    assert.equal(h.file, 'src/config.js')
    assert.equal(h.still_in_head, false)
    assert.match(h.commit, /^[0-9a-f]{12}$/)
    assert.equal(o.history.scanned, true)
  } finally { rmSync(d, { recursive: true, force: true }) }
})

test('--history on a non-repository is reported, not fatal', () => {
  const d = mkdtempSync(join(tmpdir(), 'shnogit-'))
  try {
    writeFileSync(join(d, 'a.js'), 'x')
    const o = scanJson(d, '--history')
    assert.equal(o.history.scanned, false)
    assert.match(o.history.note, /not scanned/)
  } finally { rmSync(d, { recursive: true, force: true }) }
})
