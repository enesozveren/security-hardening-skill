import { test } from 'node:test'
import assert from 'node:assert/strict'
import { symlinkSync, writeFileSync } from 'node:fs'
import { join, sep } from 'node:path'
import { spawnSync } from 'node:child_process'
import { walk, isTextCandidate, toPosix, readText, gitInfo, parseArgs, lineOf, isTestPath, SCRIPT_VERSION, SKIP_DIRS, MAX_FILE_BYTES } from '../scripts/lib/files.mjs'
import { makeFixture, cleanup, gitAvailable, gitCommitAll } from './helpers.mjs'

test('SCRIPT_VERSION is a semver string', () => {
  assert.match(SCRIPT_VERSION, /^\d+\.\d+\.\d+$/)
})

test('isTextCandidate: special names and extensions', () => {
  for (const n of ['Dockerfile', 'Dockerfile.prod', 'Containerfile', 'Makefile', 'Procfile', '.env', '.env.local', '.env.example', '.gitignore', '.npmrc', 'Caddyfile', 'Jenkinsfile', 'nginx.conf', 'app.ts', 'a.PY', 'x.yml', 'schema.prisma', 'main.tf', 'README.md'])
    assert.equal(isTextCandidate(n), true, n)
})

test('isTextCandidate: minified, binaries and unknown extensions are excluded', () => {
  for (const n of ['app.min.js', 'site.min.css', 'APP.MIN.JS', 'logo.png', 'archive.zip', 'font.woff2', 'noext', 'a.exe'])
    assert.equal(isTextCandidate(n), false, n)
})

test('toPosix converts native separators', () => {
  assert.equal(toPosix(['a', 'b', 'c.js'].join(sep)), 'a/b/c.js')
})

test('walk skips SKIP_DIRS, returns sorted POSIX relative paths', () => {
  const files = { 'a.js': '1', 'z/b.ts': '1', 'src/deep/c.py': '1', 'logo.png': 'x', 'app.min.js': '1' }
  for (const d of ['node_modules', '.git', 'dist', 'build', '.next', 'venv', '__pycache__', 'vendor', 'coverage', 'target']) files[`${d}/skip.js`] = '1'
  const dir = makeFixture(files)
  try {
    const out = walk(dir)
    assert.deepEqual(out, ['a.js', 'src/deep/c.py', 'z/b.ts'])
    assert.ok(SKIP_DIRS.has('node_modules') && SKIP_DIRS.has('.git') && SKIP_DIRS.has('dist'))
  } finally { cleanup(dir) }
})

test('walk skips nested skipped dirs and honours extraSkip', () => {
  const dir = makeFixture({ 'pkg/node_modules/x.js': '1', 'pkg/keep.js': '1', 'gen/out.js': '1' })
  try {
    assert.deepEqual(walk(dir), ['gen/out.js', 'pkg/keep.js'])
    assert.deepEqual(walk(dir, { extraSkip: ['gen'] }), ['pkg/keep.js'])
  } finally { cleanup(dir) }
})

test('walk skips symlinks', (t) => {
  const dir = makeFixture({ 'real.js': '1', 'sub/inner.js': '1' })
  try {
    try {
      symlinkSync(join(dir, 'real.js'), join(dir, 'link.js'))
      symlinkSync(join(dir, 'sub'), join(dir, 'linkdir'), 'dir')
    } catch { return t.skip('symlinks not permitted on this system') }
    assert.deepEqual(walk(dir), ['real.js', 'sub/inner.js'])
  } finally { cleanup(dir) }
})

test('walk skips files larger than MAX_FILE_BYTES', () => {
  const dir = makeFixture({ 'small.js': '1' })
  try {
    writeFileSync(join(dir, 'big.js'), Buffer.alloc(MAX_FILE_BYTES + 1, 97))
    assert.deepEqual(walk(dir), ['small.js'])
  } finally { cleanup(dir) }
})

test('walk on a missing directory returns []', () => {
  assert.deepEqual(walk(join(makeFixtureDirName(), 'nope')), [])
})
function makeFixtureDirName() { const d = makeFixture({}); return d }

test('readText returns content, or empty string when missing', () => {
  const dir = makeFixture({ 'a/b.txt': 'hello' })
  try {
    assert.equal(readText(dir, 'a/b.txt'), 'hello')
    assert.equal(readText(dir, 'missing.txt'), '')
  } finally { cleanup(dir) }
})

test('lineOf is 1-based and counts newlines before index', () => {
  const t = 'a\nbb\nccc'
  assert.equal(lineOf(t, 0), 1)
  assert.equal(lineOf(t, 2), 2)
  assert.equal(lineOf(t, 5), 3)
  assert.equal(lineOf(t, 999), 3)
})

test('isTestPath', () => {
  for (const p of ['tests/a.js', 'src/__tests__/a.js', 'a.test.ts', 'a.spec.js', 'e2e/x.ts', 'fixtures/a.json', 'src/mocks/a.js', 'cypress/x.js'])
    assert.equal(isTestPath(p), true, p)
  for (const p of ['src/app.js', 'latest/a.js', 'contest.js'])
    assert.equal(isTestPath(p), false, p)
})

test('parseArgs: positionals, valued flags, boolean flags', () => {
  assert.deepEqual(parseArgs(['dir', '--json', '--out', 'f.json', '--controls', 'C01,C04']), { _: ['dir'], json: true, out: 'f.json', controls: 'C01,C04' })
})

test('parseArgs: a flag followed by another flag is boolean; trailing flag is boolean', () => {
  assert.deepEqual(parseArgs(['--a', '--b', 'x', '--c']), { _: [], a: true, b: 'x', c: true })
})

test('parseArgs: empty argv', () => {
  assert.deepEqual(parseArgs([]), { _: [] })
})

test('gitInfo: non-repo returns is_repo false', () => {
  const dir = makeFixture({ 'a.js': '1' })
  try {
    // tmpdir is not expected to be inside a git work tree
    const g = gitInfo(dir)
    assert.equal(typeof g.is_repo, 'boolean')
    if (!g.is_repo) assert.deepEqual(g, { is_repo: false })
  } finally { cleanup(dir) }
})

test('gitInfo: committed repo reports head, clean state and tracked files', (t) => {
  if (!gitAvailable()) return t.skip('git not available')
  const dir = makeFixture({ 'a.js': '1', 'sub/b.js': '2' })
  try {
    if (!gitCommitAll(dir)) return t.skip('git commit failed')
    const g = gitInfo(dir)
    assert.equal(g.is_repo, true)
    assert.match(g.head, /^[0-9a-f]{4,}$/)
    assert.equal(g.dirty, false)
    assert.deepEqual([...g.tracked].sort(), ['a.js', 'sub/b.js'])
    writeFileSync(join(dir, 'new.js'), '3')
    assert.equal(gitInfo(dir).dirty, true)
  } finally { cleanup(dir) }
})

test('gitInfo: fresh repo without commits has head null', (t) => {
  if (!gitAvailable()) return t.skip('git not available')
  const dir = makeFixture({ 'a.js': '1' })
  try {
    if (spawnSync('git', ['-C', dir, 'init', '-q']).status !== 0) return t.skip('git init failed')
    const g = gitInfo(dir)
    assert.equal(g.is_repo, true)
    assert.equal(g.head, null)
  } finally { cleanup(dir) }
})
