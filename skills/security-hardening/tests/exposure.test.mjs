// Tests for unused-dependency detection, sensitive files in served directories, and Docker build-context checks.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, writeFileSync, rmSync, mkdirSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { spawnSync } from 'node:child_process'
import { unusedNpmDependencies } from '../scripts/lib/supply-chain.mjs'

const SCAN = join(dirname(fileURLToPath(import.meta.url)), '..', 'scripts', 'scan.mjs')
const dirs = []
function fixture(files) {
  const d = mkdtempSync(join(tmpdir(), 'shexp-')); dirs.push(d)
  for (const [rel, content] of Object.entries(files)) {
    if (rel.endsWith('/')) { mkdirSync(join(d, rel), { recursive: true }); continue }
    mkdirSync(dirname(join(d, rel)), { recursive: true }); writeFileSync(join(d, rel), content)
  }
  return d
}
const scan = (d, ...a) => JSON.parse(spawnSync(process.execPath, [SCAN, d, '--json', ...a], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 }).stdout)
process.on('exit', () => { for (const d of dirs) try { rmSync(d, { recursive: true, force: true }) } catch {} })

test('unusedNpmDependencies: imports, subpaths, CSS, string literals, node_modules paths, scripts and config count as used', () => {
  const pkg = {
    dependencies: { express: '1', lodash: '1', zod: '1', pg: '1', 'date-fns': '1', '@fontsource/inter': '1', leftpad2: '1', react: '18', 'chart.js': '4' },
    devDependencies: { typescript: '5', '@types/node': '20', eslint: '9', 'unused-tool': '1', 'my-cli': '1' },
    scripts: { lint: 'my-cli check' },
  }
  const src = {
    'src/a.ts': "import express from 'express'\nimport { format } from \"date-fns/format\"\nconst { z } = require('zod')",
    'src/db.js': "module.exports = { client: 'pg' }",
    'src/style.css': "@import '@fontsource/inter';",
    'index.html': '<link href="./node_modules/chart.js/dist/x.css">',
    'src/b.js': "// lodash is not used here, just mentioned\nconst words = 'leftpad2 is a word in a comment only'",
  }
  const files = Object.keys(src)
  const out = unusedNpmDependencies(pkg, '', files, (f) => src[f] || '').map(u => u.package).sort()
  assert.deepEqual(out, ['leftpad2', 'lodash', 'unused-tool'])
})

test('scan reports unused dependencies under C33 and respects monorepo siblings', () => {
  const d = fixture({
    'package.json': JSON.stringify({ workspaces: ['packages/*'] }),
    'packages/cli/package.json': JSON.stringify({ dependencies: { yaml: '2', 'really-unused': '1' } }),
    'packages/engine/src/x.ts': "import { parse } from 'yaml'",
  })
  const unused = scan(d, '--controls', 'C33').dependencies.filter(x => x.kind === 'unused-dependency').map(x => x.package)
  assert.deepEqual(unused, ['really-unused'])
})

test('sensitive files inside served directories are flagged; examples and normal assets are not', () => {
  const d = fixture({
    'public/index.html': '<h1>hi</h1>',
    'public/logo.png': 'x',
    'public/.env': 'SECRET=1',
    'public/.env.example': 'SECRET=',
    'public/backup/db.sql': 'create table x();',
    'web/static/site.tar.gz': 'x',
    'web/static/config.js.bak': 'x',
    'public/.git/': '',
    'public/.git/HEAD': 'ref: refs/heads/main',
    'src/.env': 'NOT=served',
  })
  const hits = scan(d, '--controls', 'C12,C32').hits.filter(h => /served-sensitive/.test(h.rule))
  const files = hits.map(h => h.file).sort()
  assert.deepEqual(files, ['public/.env', 'public/.git', 'public/backup/db.sql', 'web/static/config.js.bak', 'web/static/site.tar.gz'])
  assert.equal(hits.find(h => h.file === 'public/.git').level, 'high')
  assert.equal(hits.find(h => h.file === 'web/static/site.tar.gz').control, 'C32')
})

test('Docker build context: COPY . without .dockerignore flags .git and .env; a covering .dockerignore silences both', () => {
  const bad = fixture({ 'Dockerfile': 'FROM node:20\nWORKDIR /app\nCOPY . .\n' })
  const rules = scan(bad, '--controls', 'C12,C32').hits.map(h => h.rule)
  assert.ok(rules.includes('C32-docker-context-includes-git'))
  assert.ok(rules.includes('C12-docker-context-includes-env'))
  const good = fixture({ 'svc/Dockerfile': 'FROM node:20\nCOPY . /app\n', 'svc/.dockerignore': 'node_modules\n.git\n.env*\n' })
  assert.ok(!scan(good, '--controls', 'C12,C32').hits.some(h => /docker-context/.test(h.rule)))
  const selective = fixture({ 'Dockerfile': 'FROM node:20\nCOPY package.json ./\nCOPY src ./src\n' })
  assert.ok(!scan(selective, '--controls', 'C12,C32').hits.some(h => /docker-context/.test(h.rule)))
})
