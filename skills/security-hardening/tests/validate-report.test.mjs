// Tests for scripts/validate-report.mjs (schema 2.0, coverage ledger, REPORT.md checks). Self-contained, node:test.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, writeFileSync, rmSync, mkdirSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { spawnSync } from 'node:child_process'
import { CONTROLS } from '../scripts/lib/catalog.mjs'

const SCRIPT = join(dirname(fileURLToPath(import.meta.url)), '..', 'scripts', 'validate-report.mjs')
const clone = (o) => JSON.parse(JSON.stringify(o))

function baseDoc() {
  const controls = CONTROLS.map(c => ({ id: c.id, name: c.name, status: 'not-applicable', summary: 'Not present in this repository: checked inventory and source tree.', evidence: [], finding_ids: [] }))
  const c11 = controls.find(c => c.id === 'C11')
  Object.assign(c11, { status: 'fail', summary: 'Order lookup lacks ownership check.', finding_ids: ['SH-001'] })
  const c01 = controls.find(c => c.id === 'C01')
  Object.assign(c01, { status: 'pass', summary: 'Sessions verified on every route.', evidence: ['src/auth.js:10'] })
  const c37 = controls.find(c => c.id === 'C37')
  Object.assign(c37, { status: 'pass', summary: 'Reviewed app-specific flows (export, invite).', evidence: ['src/orders.js:1'] })
  return {
    schema_version: '2.0',
    run: {
      target: '/tmp/app', commit: null, dirty: null, mode: 'assess', profile: 'standard', budget: null, scope_paths: [],
      date: '2026-12-01', stacks: ['node'], tools: [{ name: 'scan.mjs', status: 'ran' }], limitations: [],
      agents: { hunters: 2, critics: 2, verifiers: 1, waves: 1 },
      sandbox: { kind: 'not-needed' }, prior_runs: [], run_status: 'complete',
    },
    controls,
    findings: [{
      id: 'SH-001', fingerprint: 'C11:src/orders.js:missing-owner-check', control: 'C11', title: 'Any user can read any order',
      kind: 'vulnerability', severity: 'high', confidence: 'confirmed', locations: [{ path: 'src/orders.js', line: 3 }],
      attacker: 'any authenticated user',
      evidence: 'GET /orders/:id loads by id without comparing order.userId to the session user.',
      impact: 'Cross-user order disclosure.', recommendation: 'Scope the query by session user id.',
      verification: { status: 'verified', method: 'independent-agent', notes: 'traced route to query' },
      fix: { status: 'proposed' },
    }],
    rejected_candidates: [{ fingerprint: 'C04:src/db.js:raw-sql', control: 'C04', title: 'Raw SQL in report query', reason: 'Tagged template, parameterized by the driver.' }],
    owner_actions: [], needs_verification: [],
  }
}
function baseLedger() {
  return {
    schema_version: '1.0', profile: 'standard',
    units: [
      { id: 'U-001', control: 'C11', surface: 'GET /orders/:id', kind: 'endpoint', status: 'covered', owner: 'hunter-1', wave: 1, evidence: ['src/orders.js:3'], fingerprints: ['C11:src/orders.js:missing-owner-check'], added_by: 'seed' },
      { id: 'U-002', control: 'C01', surface: 'all routes', kind: 'endpoint-group', status: 'covered', owner: 'hunter-2', wave: 1, evidence: ['src/auth.js:10'], added_by: 'seed' },
      { id: 'U-003', control: 'C37', surface: 'export + invite flows', kind: 'component', status: 'covered', owner: 'hunter-2', wave: 1, evidence: ['src/orders.js:1'], added_by: 'critic' },
    ],
    waves: [{ n: 1, hunters: 2, critic: { result: 'clean', added_units: ['U-003'] } }],
  }
}

const dirs = []
function run(doc, { ledger, report, root, stdin } = {}) {
  const d = mkdtempSync(join(tmpdir(), 'shv-')); dirs.push(d)
  const f = join(d, 'findings.json'); writeFileSync(f, JSON.stringify(doc))
  const argv = [SCRIPT, f, '--json']
  if (ledger) { const l = join(d, 'ledger.json'); writeFileSync(l, JSON.stringify(ledger)); argv.push('--ledger', l) }
  if (report !== undefined) { const r = join(d, 'REPORT.md'); writeFileSync(r, report); argv.push('--report', r) }
  if (stdin !== undefined) argv.push('--report', '-')
  if (root) argv.push('--root', root)
  const r = spawnSync(process.execPath, argv, { encoding: 'utf8', input: stdin })
  let out = null
  try { out = JSON.parse(r.stdout) } catch { /* usage errors print text */ }
  return { code: r.status, out, stdout: r.stdout, stderr: r.stderr }
}
const errText = (r) => (r.out?.errors || []).join('\n')
process.on('exit', () => { for (const d of dirs) try { rmSync(d, { recursive: true, force: true }) } catch {} })

test('a well-formed report and ledger are valid', () => {
  const r = run(baseDoc(), { ledger: baseLedger() })
  assert.equal(r.code, 0, errText(r))
  assert.equal(r.out.valid, true)
  assert.equal(r.out.summary.rejected_candidates, 1)
  assert.equal(r.out.summary.ledger.units, 3)
})

test('schema 1.0 reports are rejected with a pointer to 2.0', () => {
  const d = baseDoc(); d.schema_version = '1.0'
  const r = run(d)
  assert.equal(r.code, 1)
  assert.match(errText(r), /schema 1\.0 report/)
})

test('all 37 controls are required, in order', () => {
  const d = baseDoc(); d.controls.pop()
  assert.match(errText(run(d)), /at least 37 items/)
  const e = baseDoc(); [e.controls[21], e.controls[22]] = [e.controls[22], e.controls[21]]
  assert.match(errText(run(e)), /expected C22 at position 21/)
})

test('C37 cannot be not-applicable', () => {
  const d = baseDoc(); Object.assign(d.controls[36], { status: 'not-applicable', evidence: [] })
  assert.match(errText(run(d)), /C37 .* never not-applicable/)
})

test('fingerprints: format, control prefix, uniqueness, not both finding and rejected', () => {
  let d = baseDoc(); d.findings[0].fingerprint = 'orders-bug'
  assert.match(errText(run(d)), /fingerprint: must match/)
  d = baseDoc(); d.findings[0].fingerprint = 'C04:src/orders.js:missing-owner-check'
  assert.match(errText(run(d)), /must start with its control/)
  d = baseDoc(); d.rejected_candidates[0].fingerprint = d.findings[0].fingerprint; d.rejected_candidates[0].control = 'C11'
  assert.match(errText(run(d)), /either a finding or rejected/)
  d = baseDoc(); const dup = clone(d.findings[0]); dup.id = 'SH-002'; d.findings.push(dup); d.controls[10].finding_ids.push('SH-002')
  assert.match(errText(run(d)), /duplicate fingerprint/)
})

test('verification: unverified findings fail a complete run, pass an incomplete one', () => {
  let d = baseDoc(); d.findings[0].verification = { status: 'unverified', method: 'independent-agent' }; d.findings[0].confidence = 'likely'
  assert.match(errText(run(d)), /unverified finding in a complete run/)
  d.run.run_status = 'incomplete'; d.run.incomplete_reason = 'validation_budget_exhausted'
  assert.equal(run(d).code, 0)
})

test('verification: high finding needs an independent agent outside quick profile', () => {
  const d = baseDoc(); d.findings[0].verification.method = 'parent'
  assert.match(errText(run(d)), /requires a fresh independent agent/)
  d.run.profile = 'quick'
  const r = run(d)
  assert.equal(r.code, 0, errText(r))
  assert.match(r.out.warnings.join('\n'), /not verified by an independent agent/)
  // standard profile in an environment without sub-agents: allowed when the limitation is stated
  d.run.profile = 'standard'; d.run.limitations = ['Sub-agents could not be started here; independent verification was done sequentially by the parent.']
  const s = run(d)
  assert.equal(s.code, 0, errText(s))
})

test('confirmed confidence requires verified status', () => {
  const d = baseDoc(); d.findings[0].verification.status = 'unverified'; d.run.run_status = 'incomplete'; d.run.incomplete_reason = 'x'
  assert.match(errText(run(d)), /confirmed" requires verification.status "verified"/)
})

test('prior runs: delta required on every finding; fixed_since_prior needs prior_runs', () => {
  let d = baseDoc(); d.run.prior_runs = ['../run-1/findings.json']
  assert.match(errText(run(d)), /needs delta/)
  d.findings[0].delta = 'still-open'
  assert.equal(run(d).code, 0)
  d = baseDoc(); d.findings[0].delta = 'still-open'
  assert.match(errText(run(d)), /without run.prior_runs/)
  d = baseDoc(); d.fixed_since_prior = [{ fingerprint: 'C05:src/a.js:stored-xss', title: 'x', evidence: 'sink removed in src/a.js' }]
  assert.match(errText(run(d)), /fixed_since_prior: requires run.prior_runs/)
})

test('harden mode fixes: run_verified, sandbox consistency, independent fix verification', () => {
  const d = baseDoc(); d.run.mode = 'harden'
  for (const c of d.controls) c.status_before = c.status
  d.controls[10].status = 'pass'; d.controls[10].evidence = ['src/orders.js:3']
  d.findings[0].fix = { status: 'fixed', files: ['src/orders.js'], verification: 'npm test: 12 passed', run_verified: true, verified_by: 'parent' }
  d.run.sandbox = { kind: 'none-target-code-not-run' }
  const e = errText(run(d))
  assert.match(e, /run_verified is true but run.sandbox says target code was not run/)
  assert.match(e, /needs fix.verified_by "independent-agent" or "test"/)
  d.run.sandbox = { kind: 'docker', network: 'none' }; d.findings[0].fix.verified_by = 'test'
  const r = run(d)
  assert.equal(r.code, 0, errText(r))
  d.run.sandbox = { kind: 'not-needed' }
  assert.match(errText(run(d)), /"not-needed" is only for runs that execute no target code/)
})

test('assess mode cannot contain fixed findings', () => {
  const d = baseDoc(); d.findings[0].fix = { status: 'fixed', files: ['src/orders.js'], verification: 'tests ran', run_verified: false }
  d.controls[10].status = 'pass'; d.controls[10].evidence = ['x:1']
  assert.match(errText(run(d)), /assess mode must not contain fixed findings/)
})

test('control/finding consistency rules still hold', () => {
  let d = baseDoc(); d.controls[10].finding_ids = []
  let e = errText(run(d))
  assert.match(e, /requires at least one linked finding/)
  assert.match(e, /not listed in C11.finding_ids/)
  d = baseDoc(); d.controls[0].evidence = []
  assert.match(errText(run(d)), /"pass" requires at least one evidence/)
  d = baseDoc(); d.controls[5].summary = 'n/a'
  assert.match(errText(run(d)), /needs a summary that explains why/)
  d = baseDoc(); d.controls[3].status = 'not-assessed'
  assert.match(errText(run(d)), /only valid in focused mode or in an incomplete run/)
})

test('incomplete runs need a reason; budget cannot be exceeded', () => {
  let d = baseDoc(); d.run.run_status = 'incomplete'
  assert.match(errText(run(d)), /requires incomplete_reason/)
  d = baseDoc(); d.run.budget = 3
  assert.match(errText(run(d)), /exceed budget 3/)
})

test('ledger: open units in a complete run, reasons, evidence, coverage of assessed controls, finding links', () => {
  let L = baseLedger(); L.units.push({ id: 'U-004', control: 'C07', surface: 'cors config', status: 'planned' })
  assert.match(errText(run(baseDoc(), { ledger: L })), /U-004: status "planned" left open/)
  L = baseLedger(); L.units.push({ id: 'U-004', control: 'C07', surface: 'cors config', status: 'deferred' })
  assert.match(errText(run(baseDoc(), { ledger: L })), /needs a reason/)
  L = baseLedger(); L.units[1].evidence = []
  assert.match(errText(run(baseDoc(), { ledger: L })), /covered unit needs evidence/)
  L = baseLedger(); L.units = L.units.filter(u => u.control !== 'C01')
  assert.match(errText(run(baseDoc(), { ledger: L })), /control C01: status "pass" but no covered ledger unit/)
  L = baseLedger(); L.units[0].fingerprints = []
  assert.match(errText(run(baseDoc(), { ledger: L })), /not linked to any ledger unit/)
})

test('ledger: waves and critic rules per profile', () => {
  let L = baseLedger(); L.waves = []
  assert.match(errText(run(baseDoc(), { ledger: L })), /at least one hunting wave/)
  L = baseLedger(); L.waves[0].critic.result = 'gaps'
  assert.match(errText(run(baseDoc(), { ledger: L })), /last critic pass must be "clean"/)
  const d = baseDoc(); d.run.profile = 'quick'; L.profile = 'quick'
  assert.equal(run(d, { ledger: L }).code, 0)
  L = baseLedger(); L.waves[0].critic.added_units = ['U-999']
  assert.match(errText(run(baseDoc(), { ledger: L })), /critic added unknown unit U-999/)
  L = baseLedger(); L.profile = 'deep'
  assert.match(errText(run(baseDoc(), { ledger: L })), /differs from report profile/)
})

test('secret leakage is caught in findings and REPORT.md', () => {
  const fake = 'AKIA' + 'ABCDEFGHIJKLMNOP'
  const d = baseDoc(); d.findings[0].evidence = `key ${fake} in config`
  assert.match(errText(run(d)), /possible unredacted secret in report/)
  const r = run(baseDoc(), { report: `SH-001 ${CONTROLS.map(c => c.id).join(' ')} ${fake}` })
  assert.match(errText(r), /REPORT.md: possible unredacted secret/)
  const db = baseDoc(); db.findings[0].evidence = 'DATABASE_URL=postgres://app:hunter2secret@db:5432/app'
  assert.match(errText(run(db)), /unredacted secret/)
  const ok = baseDoc(); ok.findings[0].evidence = 'DATABASE_URL=postgres://app:hunt…@db:5432/app (redacted)'
  assert.equal(run(ok).code, 0)
})

test('secret leakage is caught in the coverage ledger too', () => {
  const fake = 'AKIA' + 'ABCDEFGHIJKLMNOP'
  const L = baseLedger(); L.units[0].evidence = [`read config.js: const k = "${fake}"`]
  assert.match(errText(run(baseDoc(), { ledger: L })), /\$ledger: possible unredacted secret in coverage ledger/)
  const clean = baseLedger(); clean.units[0].evidence = ['read config.js: const k = "AKIA…(20 chars)"']
  assert.equal(run(baseDoc(), { ledger: clean }).code, 0)
})

test('provider key patterns from the rule packs are refused in report artifacts', () => {
  const ids = CONTROLS.map(c => c.id).join(' ')
  const keys = {
    resend: 're_' + 'Ab12Cd34_AbCdEfGhIjKlMnOpQrStUvWxYz',
    sendgrid: 'SG.' + 'abcdefghijklmnopqrstuv.AbCdEfGhIjKlMnOpQrStUvWxYzabcdefghij0123456789',
    supabase: 'sb_secret_' + 'abcdefghijklmnopqrstuvwx',
    webhook: 'whsec_' + 'AbCdEfGhIjKlMnOpQrStUvWxYz12345',
  }
  for (const [name, key] of Object.entries(keys)) {
    const d = baseDoc(); d.findings[0].evidence = `key ${key} in lib/mail.ts`
    assert.match(errText(run(d)), /possible unredacted secret in report/, `${name} in findings.json`)
    const L = baseLedger(); L.units[0].evidence = [`saw ${key}`]
    assert.match(errText(run(baseDoc(), { ledger: L })), /secret in coverage ledger/, `${name} in ledger`)
    assert.match(errText(run(baseDoc(), { report: `SH-001 ${ids} ${key}` })), /REPORT.md: possible unredacted secret/, `${name} in REPORT.md`)
  }
})

test('REPORT.md must mention every finding and control; incomplete runs say so up front; stdin works', () => {
  const ids = CONTROLS.map(c => c.id).join(' ')
  assert.match(errText(run(baseDoc(), { report: ids })), /finding SH-001 is not mentioned/)
  assert.match(errText(run(baseDoc(), { report: 'SH-001 C01 C02' })), /control C37 is missing/)
  assert.equal(run(baseDoc(), { report: `SH-001 ${ids}` }).code, 0)
  assert.equal(run(baseDoc(), { stdin: `SH-001 ${ids}` }).code, 0)
  const d = baseDoc(); d.run.run_status = 'incomplete'; d.run.incomplete_reason = 'budget'
  assert.match(errText(run(d, { report: `# Report\n${'x'.repeat(2000)}\nSH-001 ${ids}` })), /incomplete run: say so at the top/)
  assert.equal(run(d, { report: `# Report — EKSİK koşu (incomplete)\nSH-001 ${ids}` }).code, 0)
})

test('REPORT.md release decision: missing → warning; "ready" with open high → error; "fix first" listing it → clean', () => {
  const ids = CONTROLS.map(c => c.id).join(' ')
  const none = run(baseDoc(), { report: `# R\nSH-001 ${ids}` })
  assert.equal(none.code, 0)
  assert.match(none.out.warnings.join('\n'), /no "Release decision"/)
  const ready = run(baseDoc(), { report: `# R\n## Release decision\nReady to release.\n## Scorecard\nSH-001 ${ids}` })
  assert.match(errText(ready), /release decision says ready while 1 critical\/high/)
  const fix = run(baseDoc(), { report: `# R\n## Yayın kararı\nÖnce bunlar düzelmeli: SH-001 (geliştirici)\n## Scorecard\nSH-001 ${ids}` })
  assert.equal(fix.code, 0, errText(fix))
  assert.ok(!fix.out.warnings.some(w => /release decision|Release decision|blocking finding/.test(w)), fix.out.warnings.join('\n'))
  const unlisted = run(baseDoc(), { report: `# R\n## Release decision\nFix these first: rotate keys.\n## Findings\nSH-001 ${ids}` })
  assert.match(unlisted.out.warnings.join('\n'), /blocking finding SH-001 is not listed/)
})

test('--root checks location paths; absolute and backslash paths are rejected', () => {
  const root = mkdtempSync(join(tmpdir(), 'shv-root-')); dirs.push(root)
  mkdirSync(join(root, 'src')); writeFileSync(join(root, 'src', 'orders.js'), '//')
  writeFileSync(join(root, 'src', 'auth.js'), '//')
  assert.equal(run(baseDoc(), { root }).code, 0)
  let d = baseDoc(); d.findings[0].locations[0].path = 'src/missing.js'
  assert.match(errText(run(d, { root })), /does not exist under --root/)
  d = baseDoc(); d.findings[0].locations[0].path = 'C:\\app\\src\\orders.js'
  assert.match(errText(run(d)), /repository-relative with forward slashes/)
})

test('usage errors exit 2', () => {
  const r = spawnSync(process.execPath, [SCRIPT], { encoding: 'utf8' })
  assert.equal(r.status, 2)
  const r2 = spawnSync(process.execPath, [SCRIPT, join(tmpdir(), 'does-not-exist-shv.json')], { encoding: 'utf8' })
  assert.equal(r2.status, 2)
})
