// Tests for verification modes (per-candidate / batched) and the rejection check: report-schema.json and
// validate-report.mjs. See references/PROCESS.md, "Verification mode" and "Rejection check".
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { CONTROLS } from '../scripts/lib/catalog.mjs'
import { clone, baseDoc, baseLedger, run, errText } from './report-fixtures.mjs'

const schema = JSON.parse(readFileSync(join(dirname(fileURLToPath(import.meta.url)), '..', 'scripts', 'report-schema.json'), 'utf8'))
const IDS = CONTROLS.map(c => c.id).join(' ')
const warnText = (r) => (r.out?.warnings || []).join('\n')
const agent = (verdict, evidence = 'own trace: src/db.js:4 bound parameter') => ({ verdict, method: 'independent-agent', evidence })
const incomplete = (d) => { d.run.run_status = 'incomplete'; d.run.incomplete_reason = 'validation_budget_exhausted'; return d }

/** baseDoc in batched mode with an extra medium finding (SH-002) that was verified in batch B-01. */
function batchedDoc() {
  const d = baseDoc()
  d.run.verification = 'batched'
  d.run.confirmation_sampling = { triggered: false, batched_candidates: 1, batched_rejections: 0, sample: [], changed: [], escalated: false }
  d.findings.push({
    id: 'SH-002', fingerprint: 'C11:src/orders.js:export-without-owner-filter', control: 'C11', title: 'Order export ignores the owner filter',
    kind: 'missing-control', severity: 'medium', confidence: 'confirmed', locations: [{ path: 'src/orders.js', line: 9 }],
    attacker: 'any authenticated user', evidence: 'GET /orders/export reads every order of the shop, not only the caller\'s.',
    impact: 'Bulk order disclosure.', recommendation: 'Filter the export by the session user id.',
    verification: { status: 'verified', method: 'independent-agent', batch: 'B-01' }, fix: { status: 'proposed' },
  })
  d.controls[10].finding_ids.push('SH-002')
  return d
}
const batchedLedger = () => { const L = baseLedger(); L.units[0].fingerprints.push('C11:src/orders.js:export-without-owner-filter'); return L }

// ---------- schema ----------

test('schema: run.verification is required and is per-candidate | batched', () => {
  assert.deepEqual(schema.properties.run.properties.verification.enum, ['per-candidate', 'batched'])
  assert.ok(schema.properties.run.required.includes('verification'))
  const d = baseDoc(); delete d.run.verification
  assert.match(errText(run(d)), /missing required property "verification"/)
  const e = baseDoc(); e.run.verification = 'grouped'
  assert.match(errText(run(e)), /verification: must be one of per-candidate \| batched/)
  const ok = run(baseDoc(), { ledger: baseLedger() })
  assert.equal(ok.code, 0, errText(ok))
  assert.equal(ok.out.summary.verification, 'per-candidate')
})

test('schema: rejection_check, check_verdict, overturned_rejection and batch ids are defined', () => {
  const defs = schema.$defs
  assert.deepEqual(defs.rejection_check.properties.status.enum, ['upheld', 'pending'])
  assert.deepEqual(defs.check_verdict.required, ['verdict', 'method', 'evidence'])
  assert.deepEqual(defs.check_verdict.properties.method.enum, ['independent-agent', 'parent'])
  assert.deepEqual(defs.overturned_rejection.required, ['first_reason', 'second', 'arbiter'])
  assert.equal(schema.properties.rejected_candidates.items.properties.rejection_check.$ref, '#/$defs/rejection_check')
  assert.equal(schema.properties.findings.items.properties.verification.properties.rejection_check.$ref, '#/$defs/overturned_rejection')
  assert.ok(new RegExp(defs.batch_id.pattern).test('B-01'))
  assert.ok(!new RegExp(defs.batch_id.pattern).test('batch1'))
  assert.ok(schema.properties.run.properties.agents.properties.rejection_checkers)
  assert.ok(schema.properties.run.properties.agents.properties.arbiters)
})

test('schema: malformed rejection_check values are refused', () => {
  let d = baseDoc(); d.rejected_candidates[0].rejection_check.status = 'done'
  assert.match(errText(run(d)), /rejection_check\.status: must be one of upheld \| pending/)
  d = baseDoc(); delete d.rejected_candidates[0].rejection_check.second.method
  assert.match(errText(run(d)), /second: missing required property "method"/)
  d = baseDoc(); d.rejected_candidates[0].rejection_check.second.evidence = 'ok'
  assert.match(errText(run(d)), /evidence: must be at least 10 characters/)
  d = baseDoc(); d.rejected_candidates[0].rejection_check.second.verdict = 'maybe'
  assert.match(errText(run(d)), /verdict: must be one of confirmed \| rejected \| needs-verification/)
  d = batchedDoc(); d.findings[1].verification.batch = 'first-batch'
  assert.match(errText(run(d, { ledger: batchedLedger() })), /batch: must match/)
  d = baseDoc(); d.findings[0].verification.rejection_check = { first_reason: 'owner check at src/orders.js:3', second: agent('confirmed') }
  assert.match(errText(run(d)), /rejection_check: missing required property "arbiter"/)
})

// ---------- rejection check ----------

test('rejection check: a rejection without one fails a complete run', () => {
  const d = baseDoc(); delete d.rejected_candidates[0].rejection_check
  const e = errText(run(d))
  assert.match(e, /rejected C04:src\/db\.js:raw-sql: rejected without a rejection check/)
})

test('rejection check: an incomplete run warns and lists the unchecked rejection instead of failing', () => {
  const d = incomplete(baseDoc()); delete d.rejected_candidates[0].rejection_check
  const r = run(d)
  assert.equal(r.code, 0, errText(r))
  assert.match(warnText(r), /rejection not second-checked \(incomplete run\)/)
  assert.equal(r.out.summary.rejection_check.unchecked, 1)
})

test('rejection check: "pending" is only for incomplete runs and needs a reason', () => {
  let d = baseDoc(); d.rejected_candidates[0].rejection_check = { status: 'pending', reason: 'budget ran out' }
  assert.match(errText(run(d)), /"pending" in a complete run/)
  d = incomplete(baseDoc()); d.rejected_candidates[0].rejection_check = { status: 'pending' }
  assert.match(errText(run(d)), /"pending" needs a reason/)
  d = incomplete(baseDoc()); d.rejected_candidates[0].rejection_check = { status: 'pending', reason: 'validation budget exhausted before the second verifier' }
  const r = run(d)
  assert.equal(r.code, 0, errText(r))
  assert.equal(r.out.summary.rejection_check.pending, 1)
  assert.match(warnText(r), /not second-checked/)
})

test('rejection check: "upheld" needs the second verdict', () => {
  const d = baseDoc(); d.rejected_candidates[0].rejection_check = { status: 'upheld' }
  assert.match(errText(run(d)), /"upheld" needs the second verifier's verdict/)
})

test('rejection check: both rejected → upheld without an arbiter; an arbiter there is an error', () => {
  const ok = run(baseDoc())
  assert.equal(ok.code, 0, errText(ok))
  assert.equal(ok.out.summary.rejection_check.upheld, 1)
  const d = baseDoc(); d.rejected_candidates[0].rejection_check.arbiter = agent('rejected')
  assert.match(errText(run(d)), /both verifiers rejected — an arbiter is only called when they split/)
})

test('rejection check: a split needs an arbiter, and only an arbiter rejection keeps it rejected', () => {
  for (const second of ['confirmed', 'needs-verification']) {
    let d = baseDoc(); d.rejected_candidates[0].rejection_check = { status: 'upheld', second: agent(second) }
    assert.match(errText(run(d)), new RegExp(`second verifier said "${second}" — the verifiers split, so an arbiter must decide`))
    d = baseDoc(); d.rejected_candidates[0].rejection_check = { status: 'upheld', second: agent(second), arbiter: agent('rejected') }
    const r = run(d)
    assert.equal(r.code, 0, errText(r))
    for (const overturn of ['confirmed', 'needs-verification']) {
      d = baseDoc(); d.rejected_candidates[0].rejection_check = { status: 'upheld', second: agent(second), arbiter: agent(overturn) }
      assert.match(errText(run(d)), new RegExp(`arbiter said "${overturn}" — the rejection was overturned; report it as a finding`))
    }
  }
})

test('rejection check: second verifier and arbiter must be fresh agents unless sub-agents are unavailable', () => {
  let d = baseDoc(); d.rejected_candidates[0].rejection_check.second.method = 'parent'
  assert.match(errText(run(d)), /rejection_check\.second done by "parent"/)
  d = baseDoc(); d.rejected_candidates[0].rejection_check = { status: 'upheld', second: agent('confirmed'), arbiter: { ...agent('rejected'), method: 'parent' } }
  assert.match(errText(run(d)), /rejection_check\.arbiter done by "parent"/)
  // quick profile does not relax the rejection check
  d = baseDoc(); d.run.profile = 'quick'; d.rejected_candidates[0].rejection_check.second.method = 'parent'
  assert.match(errText(run(d)), /rejection_check\.second done by "parent"/)
  d.run.limitations = ['Sub-agents could not be started here; independent verification was done sequentially by the parent.']
  assert.equal(run(d).code, 0)
})

test('rejection check: an overturned rejection is a finding that records the path', () => {
  const overturned = { first_reason: 'Owner check at src/orders.js:3 returns 403.', second: agent('confirmed'), arbiter: agent('confirmed') }
  let d = baseDoc(); d.findings[0].verification.rejection_check = clone(overturned)
  let r = run(d, { ledger: baseLedger() })
  assert.equal(r.code, 0, errText(r))
  assert.equal(r.out.summary.rejection_check.overturned, 1)
  d = baseDoc(); d.findings[0].verification.rejection_check = { ...clone(overturned), second: agent('rejected') }
  assert.match(errText(run(d)), /second verifier also rejected it — the rejection is upheld/)
  d = baseDoc(); d.findings[0].verification.rejection_check = { ...clone(overturned), arbiter: agent('rejected') }
  assert.match(errText(run(d)), /arbiter upheld the rejection — this belongs in rejected_candidates/)
  d = baseDoc(); d.findings[0].verification.rejection_check = { ...clone(overturned), arbiter: { ...agent('confirmed'), method: 'parent' } }
  assert.match(errText(run(d)), /rejection_check\.arbiter done by "parent"/)
})

test('rejection check: agent counts are compared with the verdicts and count toward the budget', () => {
  let d = baseDoc(); d.run.agents.rejection_checkers = 0
  assert.match(warnText(run(d)), /rejection_checkers: 0 recorded, but 1 second verdict/)
  d = baseDoc(); d.rejected_candidates[0].rejection_check = { status: 'upheld', second: agent('confirmed'), arbiter: agent('rejected') }
  d.run.agents.rejection_checkers = 1; d.run.agents.arbiters = 0
  assert.match(warnText(run(d)), /arbiters: 0 recorded, but 1 arbiter verdict/)
  d = baseDoc(); d.run.agents.rejection_checkers = 1; d.run.agents.arbiters = 1; d.run.budget = 6 // 2 + 2 + 1 + 1 + 1 = 7
  assert.match(errText(run(d)), /7 agent invocations exceed budget 6/)
  d.run.budget = 7
  assert.equal(run(d).code, 0)
})

// ---------- batched verification ----------

test('batched: medium findings may carry a batch id; per-candidate runs may not', () => {
  const r = run(batchedDoc(), { ledger: batchedLedger() })
  assert.equal(r.code, 0, errText(r))
  assert.equal(r.out.summary.verification, 'batched')
  const d = batchedDoc(); d.run.verification = 'per-candidate'; delete d.run.confirmation_sampling
  assert.match(errText(run(d)), /verification\.batch "B-01" but run\.verification is "per-candidate"/)
  const e = baseDoc(); e.rejected_candidates[0].batch = 'B-02'
  assert.match(errText(run(e)), /batch "B-02" but run\.verification is "per-candidate"/)
})

test('batched: critical and high findings are never verified in a batch', () => {
  for (const severity of ['critical', 'high']) {
    const d = batchedDoc(); d.findings[1].severity = severity
    assert.match(errText(run(d)), new RegExp(`${severity} finding verified in batch B-01 — critical and high candidates are always verified one by one`))
  }
  for (const severity of ['medium', 'low', 'info']) {
    const d = batchedDoc(); d.findings[1].severity = severity; if (severity === 'info') d.findings[1].kind = 'hardening'
    const r = run(d)
    assert.ok(!/always verified one by one/.test(errText(r)), `${severity}: ${errText(r)}`)
  }
})

test('batched: a batch holds at most 6 candidates across findings and rejected candidates', () => {
  const d = batchedDoc()
  d.rejected_candidates[0].batch = 'B-01'
  for (let i = 0; i < 4; i++) d.rejected_candidates.push({
    fingerprint: `C04:src/db.js:raw-sql-${i}x`, control: 'C04', title: `Raw SQL fragment ${i}`, reason: 'Bound parameters, no concatenation.',
    batch: 'B-01', rejection_check: { status: 'upheld', second: agent('rejected') },
  })
  let r = run(d, { ledger: batchedLedger() })
  assert.equal(r.code, 0, errText(r)) // 1 finding + 5 rejected = 6
  d.rejected_candidates.push({ ...clone(d.rejected_candidates[1]), fingerprint: 'C04:src/db.js:raw-sql-extra' })
  assert.match(errText(run(d)), /batch B-01: 7 candidates in one batch — a batched verifier sees at most 6/)
})

test('batched: the rejection check applies to batched rejections too', () => {
  const d = batchedDoc(); d.rejected_candidates[0].batch = 'B-01'; delete d.rejected_candidates[0].rejection_check
  assert.match(errText(run(d)), /rejected without a rejection check/)
  const o = batchedDoc()
  o.findings[1].verification = { status: 'verified', method: 'independent-agent', rejection_check: { first_reason: 'Export filtered by shop id at src/orders.js:9.', first_batch: 'B-01', second: agent('confirmed'), arbiter: agent('confirmed') } }
  const r = run(o, { ledger: batchedLedger() })
  assert.equal(r.code, 0, errText(r))
})

// ---------- REPORT.md ----------

test('REPORT.md: an incomplete run lists every rejection that was not second-checked', () => {
  const d = incomplete(baseDoc()); d.rejected_candidates[0].rejection_check = { status: 'pending', reason: 'validation budget exhausted' }
  const top = '# Report — incomplete run (validation_budget_exhausted)\n'
  assert.match(errText(run(d, { report: `${top}SH-001 ${IDS}\n## Rejected candidates\nC04:src/db.js:raw-sql\n` })), /no "Rejections not second-checked"/)
  assert.match(errText(run(d, { report: `${top}SH-001 ${IDS}\n## Rejections not second-checked\n(none)\n## Coverage\nC04:src/db.js:raw-sql\n` })), /not listed in the "Rejections not second-checked" section/)
  const ok = run(d, { report: `${top}SH-001 ${IDS}\n## Rejections not second-checked\n| C04:src/db.js:raw-sql | budget |\n` })
  assert.equal(ok.code, 0, errText(ok))
  const tr = run(d, { report: `# Rapor — EKSİK koşu\nSH-001 ${IDS}\n## İkinci kontrolden geçmemiş retler\n- C04:src/db.js:raw-sql\n` })
  assert.equal(tr.code, 0, errText(tr))
})

test('REPORT.md: no section is needed when every rejection was checked', () => {
  const r = run(baseDoc(), { report: `# R\n## Release decision\nFix these first: SH-001\nSH-001 ${IDS}` })
  assert.equal(r.code, 0, errText(r))
})
