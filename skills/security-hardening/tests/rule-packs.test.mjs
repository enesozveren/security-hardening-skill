// Every rule in scripts/rules/*.mjs must hit its own unsafe examples and stay silent on its safe ones.
// One scan run covers all examples: each example is written to its own fixture file.
import { test, describe } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, writeFileSync, rmSync, mkdirSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { spawnSync } from 'node:child_process'
import { loadRulePacks } from '../scripts/rules/index.mjs'

const SCAN = join(dirname(fileURLToPath(import.meta.url)), '..', 'scripts', 'scan.mjs')
const rules = await loadRulePacks()

// Path-based rules (Dockerfile, AndroidManifest.xml, workflows, ...) need a file name their regex accepts.
const CANDIDATE_NAMES = ['Dockerfile', 'docker-compose.yml', 'k8s/deploy.yaml', '.github/workflows/ci.yml', 'infra/main.tf', 'infra/template.json', 'infra/main.bicep',
  'app/src/main/AndroidManifest.xml', 'app/src/main/res/xml/network_security_config.xml', 'ios/App/Info.plist', 'src/App.java', 'src/App.kt', 'ios/App.swift', 'lib/main.dart',
  'src/main.js', 'src/main.ts', 'src-tauri/tauri.conf.json', 'CMakeLists.txt', 'Makefile', 'src/main.c', 'src/lib.rs', 'main.go', 'nginx/nginx.conf', '.npmrc', 'go.mod',
  '.env', 'scripts/setup.sh', 'src/App.cs', 'app.py', 'package.json', 'requirements.txt', 'index.html']
function fileNameFor(rule, kind, i) {
  const dir = `${rule.id}/${kind}${i}`
  if (rule.examples.file) return `${dir}/${rule.examples.file}`
  if (rule.files_re) {
    const name = CANDIDATE_NAMES.find(n => rule.files_re.test(`${dir}/${n}`))
    if (!name) throw new Error(`${rule.id}: no candidate file name matches ${rule.files_re}; add examples.file`)
    return `${dir}/${name}`
  }
  return `${dir}/example${rule.ext?.[0] || '.txt'}`
}

const root = mkdtempSync(join(tmpdir(), 'shrp-'))
const where = new Map()
for (const r of rules) for (const kind of ['unsafe', 'safe']) r.examples[kind].forEach((ex, i) => {
  const rel = fileNameFor(r, kind, i)
  mkdirSync(dirname(join(root, rel)), { recursive: true })
  writeFileSync(join(root, rel), ex + '\n')
  where.set(rel, { rule: r.id, kind })
})
const res = spawnSync(process.execPath, [SCAN, root, '--json', '--include-tests'], { encoding: 'utf8', maxBuffer: 256 * 1024 * 1024 })
rmSync(root, { recursive: true, force: true })
const out = JSON.parse(res.stdout)
const hitsByFile = new Map()
for (const h of out.hits) {
  if (!hitsByFile.has(h.file)) hitsByFile.set(h.file, new Set())
  for (const id of [h.rule, ...(h.also_matched || [])]) hitsByFile.get(h.file).add(id)
}

test('packs load and have unique ids', () => {
  assert.ok(rules.length > 0)
  assert.equal(new Set(rules.map(r => r.id)).size, rules.length)
})

for (const r of rules) {
  describe(`${r.id} (${r.pack})`, () => {
    r.examples.unsafe.forEach((ex, i) => test(`hits unsafe example ${i}`, () => {
      const got = hitsByFile.get(fileNameFor(r, 'unsafe', i)) || new Set()
      assert.ok(got.has(r.id), `${r.id} missed: ${ex}`)
    }))
    r.examples.safe.forEach((ex, i) => test(`silent on safe example ${i}`, () => {
      const got = hitsByFile.get(fileNameFor(r, 'safe', i)) || new Set()
      assert.ok(!got.has(r.id), `${r.id} fired on safe example: ${ex}`)
    }))
  })
}
