// Tests for scripts/lib/surfaces.mjs and the inventory's applicability / surfaces output.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, writeFileSync, rmSync, mkdirSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { spawnSync } from 'node:child_process'
import { detectSurfaces } from '../scripts/lib/surfaces.mjs'
import { CONTROL_IDS } from '../scripts/lib/catalog.mjs'

const INVENTORY = join(dirname(fileURLToPath(import.meta.url)), '..', 'scripts', 'inventory.mjs')
const detect = (files) => detectSurfaces(Object.keys(files), (rel) => files[rel], { isTestPath: (p) => /(^|\/)(test|tests|__tests__)\/|\.test\./.test(p) })
const kinds = (r, ctl) => r.applicability[ctl].kinds || []

test('applicability covers all 37 controls', () => {
  const r = detect({ 'src/app.js': 'console.log(1)' })
  assert.deepEqual(Object.keys(r.applicability).sort(), [...CONTROL_IDS].sort())
  assert.equal(r.applicability.C37.signal, 'assess')
  for (const c of ['C27', 'C28', 'C32', 'C34', 'C35', 'C36']) assert.equal(r.applicability[c].signal, 'no-signal', c)
})

test('API and messaging surfaces (C27)', () => {
  const r = detect({
    'src/gql.ts': "import { ApolloServer } from '@apollo/server'",
    'src/ws.ts': "const wss = new WebSocketServer({ noServer: true })",
    'proto/user.proto': 'service Users {}',
    'src/hooks.ts': "app.post('/webhooks/stripe', (req, res) => stripe.webhooks.constructEvent(body, sig, secret))",
    'worker/jobs.py': '@shared_task\ndef send(): pass',
  })
  assert.deepEqual(kinds(r, 'C27').sort(), ['graphql', 'grpc-rpc', 'queue-consumer', 'webhook-receiver', 'websocket'])
})

test('AI surfaces (C28): SDK import, tools, vector store, MCP config; plain "ai" strings do not count', () => {
  const r = detect({
    'lib/llm.ts': "import OpenAI from 'openai'",
    'lib/agent.py': 'llm.bind_tools(tools)',
    'lib/rag.py': 'docs = store.similarity_search(q)',
    '.mcp.json': '{"mcpServers":{}}',
  })
  assert.deepEqual(kinds(r, 'C28').sort(), ['llm-sdk', 'llm-tools-agents', 'vector-rag'])
  const none = detect({ 'src/x.ts': "const label = 'ai'; const t = { kind: 'ai' }" })
  assert.equal(none.applicability.C28.signal, 'no-signal')
  const vercel = detect({ 'app/api/chat/route.ts': "import { streamText } from 'ai'" })
  assert.equal(vercel.applicability.C28.signal, 'present')
})

test('platform surfaces (C32, C34, C35, C36); vendored and test code ignored', () => {
  const r = detect({
    'Dockerfile': 'FROM node:20', 'infra/main.tf': 'resource "aws_s3_bucket" "b" {}', 'k8s/app.yaml': 'apiVersion: apps/v1\nkind: Deployment\n',
    'android/app/src/main/AndroidManifest.xml': '<manifest/>', 'mobile/pubspec.yaml': 'name: x\nflutter:\n  uses-material-design: true\n',
    'desktop/package.json': '{"devDependencies":{"electron":"^31.0.0"}}', 'src-tauri/tauri.conf.json': '{}',
    'native/parse.c': 'int main(){}', 'src/lib.rs': 'unsafe { ptr.read() }',
    'third_party/zlib/inflate.c': 'int x;', 'test/fixtures/Dockerfile': 'FROM alpine',
  })
  assert.deepEqual(kinds(r, 'C32').sort(), ['container', 'iac', 'kubernetes'])
  assert.deepEqual(kinds(r, 'C34').sort(), ['android', 'flutter'])
  assert.deepEqual(kinds(r, 'C35').sort(), ['electron', 'tauri'])
  assert.deepEqual(kinds(r, 'C36').sort(), ['c-cpp', 'unsafe-rust'])
  assert.ok(!r.surfaces.some(s => s.file.startsWith('third_party/') || s.file.startsWith('test/')))
})

test('BaaS and app-builder surfaces: Supabase, Firebase, Lovable/Bolt/Replit markers', () => {
  const r = detect({
    'package.json': '{"devDependencies":{"lovable-tagger":"1.0.0"}}',
    'src/lib/sb.ts': "import { createClient } from '@supabase/supabase-js'",
    'supabase/migrations/20240101_init.sql': 'create table notes (id int);',
    'firestore.rules': "rules_version = '2';",
    '.bolt/config.json': '{}',
    'src/lib/x.ts': "const label = 'firebase is mentioned in a comment only'",
  })
  const kinds = [...new Set(r.surfaces.map(s => s.kind))].sort()
  assert.deepEqual(kinds, ['firebase', 'supabase', 'vibe-builder'])
  assert.ok(!r.surfaces.some(s => s.file === 'src/lib/x.ts'))
})

test('content markers give evidence with file:line', () => {
  const r = detect({ 'src/pay.js': "// checkout\nconst intent = await stripe.paymentIntents.create({ amount })", 'src/t.js': 'const x = 1\nconst tenantId = req.user.tenantId' })
  assert.equal(r.applicability.C22.signal, 'present')
  assert.deepEqual(r.applicability.C30.evidence, ['src/t.js:2'])
})

test('inventory.mjs exposes surfaces and applicability', () => {
  const d = mkdtempSync(join(tmpdir(), 'shsurf-'))
  try {
    mkdirSync(join(d, 'src'))
    writeFileSync(join(d, 'src', 'server.js'), "const express = require('express')\nconst app = express()\napp.get('/x', (req, res) => res.send('ok'))\nconst wss = new WebSocketServer({ server })\n")
    writeFileSync(join(d, 'Dockerfile'), 'FROM node:20\n')
    const r = spawnSync(process.execPath, [INVENTORY, d, '--json'], { encoding: 'utf8' })
    const o = JSON.parse(r.stdout)
    assert.equal(o.applicability.C27.signal, 'present')
    assert.equal(o.applicability.C32.signal, 'present')
    assert.ok(o.surfaces.some(s => s.kind === 'websocket' && s.file === 'src/server.js' && s.line === 4))
    const human = spawnSync(process.execPath, [INVENTORY, d], { encoding: 'utf8' }).stdout
    assert.match(human, /## Applicability signals/)
    assert.match(human, /C27:present\(websocket\)/)
  } finally { rmSync(d, { recursive: true, force: true }) }
})
