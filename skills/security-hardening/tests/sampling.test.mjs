// Tests for confirmation sampling (batched mode) and dismissed-signal sampling: report-schema.json and
// validate-report.mjs. See references/PROCESS.md, "Confirmation sampling" and "Dismissed-signal sampling".
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { CONTROLS } from '../scripts/lib/catalog.mjs'
import { baseDoc, baseLedger, run, errText } from './report-fixtures.mjs'

const schema = JSON.parse(readFileSync(join(dirname(fileURLToPath(import.meta.url)), '..', 'scripts', 'report-schema.json'), 'utf8'))
const IDS = CONTROLS.map(c => c.id).join(' ')
const warnText = (r) => (r.out?.warnings || []).join('\n')
const recheck = (verdict = 'confirmed') => ({ verdict, method: 'independent-agent', evidence: 'own single trace: src/orders.js:9 no owner filter' })
const incomplete = (d) => { d.run.run_status = 'incomplete'; d.run.incomplete_reason = 'validation_budget_exhausted'; return d }

/** Batched report with `n` medium C11 findings (SH-002…) verified in batches, plus its ledger. */
function batched(n = 4) {
  const d = baseDoc(), L = baseLedger()
  d.run.verification = 'batched'
  for (let i = 0; i < n; i++) {
    const id = `SH-${String(i + 2).padStart(3, '0')}`, fp = `C11:src/orders.js:batched-gap-${i}x`
    d.findings.push({
      id, fingerprint: fp, control: 'C11', title: `Order sub-resource ${i} lacks an owner filter`, kind: 'missing-control', severity: 'medium',
      confidence: 'confirmed', locations: [{ path: 'src/orders.js', line: 9 }], attacker: 'any authenticated user',
      evidence: `GET /orders/:id/part${i} reads the row by id only.`, impact: 'Cross-user read of order parts.', recommendation: 'Filter by the session user id.',
      verification: { status: 'verified', method: 'independent-agent', batch: `B-0${1 + Math.floor(i / 6)}` }, fix: { status: 'proposed' },
    })
    d.controls[10].finding_ids.push(id)
    L.units[0].fingerprints.push(fp)
  }
  const fps = d.findings.slice(1).map(f => f.fingerprint)
  d.run.confirmation_sampling = { triggered: true, batched_candidates: 24, batched_rejections: 0, sample: fps.slice(0, 4), changed: [], escalated: false, method: 'sha256(fingerprint + date), lowest 4' }
  for (const f of d.findings.slice(1, 5)) f.verification.single_recheck = recheck()
  return { d, L }
}

/** Report + ledger with dismissed-signal sampling on two controls. */
function signals() {
  const d = baseDoc(), L = baseLedger()
  L.signal_triage = [
    { control: 'C05', dismissed: 100, sampled: 5, sample_candidates: 0, reopened: false, method: 'random' },
    { control: 'C14', dismissed: 2, sampled: 2, sample_candidates: 0, reopened: false },
  ]
  d.run.signal_sampling = { dismissed: 102, sampled: 7, sample_candidates: 0, reopened_controls: [] }
  d.run.agents.signal_checkers = 2
  return { d, L }
}

// ---------- schema ----------

test('schema: confirmation_sampling, signal_sampling, single_recheck and ledger signal_triage are defined', () => {
  const runP = schema.properties.run.properties
  assert.ok(schema.properties.run.required.includes('signal_sampling'))
  assert.ok(!schema.properties.run.required.includes('confirmation_sampling'), 'only required in batched mode (validator rule)')
  assert.deepEqual(runP.confirmation_sampling.required, ['triggered', 'batched_candidates', 'batched_rejections', 'sample', 'changed', 'escalated'])
  assert.deepEqual(runP.signal_sampling.required, ['dismissed', 'sampled', 'sample_candidates', 'reopened_controls'])
  assert.ok(runP.agents.properties.signal_checkers)
  assert.equal(schema.properties.findings.items.properties.verification.properties.single_recheck.$ref, '#/$defs/check_verdict')
  assert.deepEqual(schema.$defs.ledger.properties.signal_triage.items.required, ['control', 'dismissed', 'sampled', 'sample_candidates', 'reopened'])
  const d = baseDoc(); delete d.run.signal_sampling
  assert.match(errText(run(d)), /missing required property "signal_sampling"/)
  const e = baseDoc(); e.run.signal_sampling.dismissed = -1
  assert.match(errText(run(e)), /dismissed: must be >= 0/)
})

// ---------- confirmation sampling ----------

test('confirmation sampling: a valid triggered sample passes', () => {
  const { d, L } = batched()
  const r = run(d, { ledger: L })
  assert.equal(r.code, 0, errText(r))
  assert.equal(r.out.summary.confirmation_sampling.triggered, true)
})

test('confirmation sampling: required in batched mode, refused in per-candidate mode', () => {
  const { d } = batched(); delete d.run.confirmation_sampling
  assert.match(errText(run(d)), /batched verification requires run\.confirmation_sampling/)
  const p = baseDoc(); p.run.confirmation_sampling = { triggered: false, batched_candidates: 0, batched_rejections: 0, sample: [], changed: [], escalated: false }
  assert.match(errText(run(p)), /confirmation sampling only exists in batched mode/)
})

test('confirmation sampling: 20+ batched candidates with 0 rejections must trigger; with a rejection it need not', () => {
  const { d } = batched(); d.run.confirmation_sampling = { ...d.run.confirmation_sampling, triggered: false, sample: [] }
  for (const f of d.findings) delete f.verification.single_recheck
  assert.match(errText(run(d)), /0 of 24 batched candidates were rejected — confirmation sampling must run/)
  d.run.confirmation_sampling.batched_rejections = 1
  assert.ok(!/confirmation sampling must run/.test(errText(run(d))))
  d.run.confirmation_sampling = { ...d.run.confirmation_sampling, batched_candidates: 19, batched_rejections: 0 }
  assert.ok(!/confirmation sampling must run/.test(errText(run(d))), 'below the threshold it is optional')
})

test('confirmation sampling: the sample is at least max(3, 15 %) of the eligible candidates', () => {
  let { d } = batched(); d.run.confirmation_sampling.sample = d.run.confirmation_sampling.sample.slice(0, 3) // 15 % of 24 = 4
  assert.match(errText(run(d)), /sample has 3 candidate\(s\); at least 4 needed/)
  ;({ d } = batched()); d.run.confirmation_sampling.batched_candidates = 20 // 15 % of 20 = 3
  d.run.confirmation_sampling.sample = d.run.confirmation_sampling.sample.slice(0, 3)
  assert.ok(!/at least \d+ needed/.test(errText(run(d))))
  ;({ d } = batched()); d.run.confirmation_sampling.sample = d.run.confirmation_sampling.sample.slice(0, 2); incomplete(d)
  const r = run(d)
  assert.equal(r.code, 0, errText(r))
  assert.match(warnText(r), /at least 4 needed .*\(incomplete run\)/)
})

test('confirmation sampling: sample and changed must be real fingerprints; a change forces escalation', () => {
  let { d } = batched(); d.run.confirmation_sampling.sample[0] = 'C11:src/orders.js:not-a-candidate'
  assert.match(errText(run(d)), /sample references unknown fingerprint C11:src\/orders\.js:not-a-candidate/)
  ;({ d } = batched()); d.run.confirmation_sampling.changed = ['C04:src/db.js:raw-sql']
  assert.match(errText(run(d)), /changed fingerprint C04:src\/db\.js:raw-sql is not in the sample/)
  ;({ d } = batched()); d.run.confirmation_sampling.changed = [d.run.confirmation_sampling.sample[1]]
  assert.match(errText(run(d)), /1 sampled verdict\(s\) changed — every batched confirmation must be re-verified singly/)
})

test('confirmation sampling: sampled findings carry the single verdict; escalation covers every batched finding', () => {
  let { d } = batched(); delete d.findings[2].verification.single_recheck
  assert.match(errText(run(d)), /SH-003: sampled for confirmation sampling but has no verification\.single_recheck/)
  ;({ d } = batched(6)); d.run.confirmation_sampling.changed = [d.run.confirmation_sampling.sample[0]]; d.run.confirmation_sampling.escalated = true
  let e = errText(run(d))
  assert.match(e, /SH-006: confirmation sampling escalated: this batched finding needs verification\.single_recheck/)
  assert.match(e, /SH-007: confirmation sampling escalated/)
  for (const f of d.findings.slice(1)) f.verification.single_recheck = recheck('needs-verification')
  const r = run(d)
  assert.equal(r.code, 0, errText(r))
  incomplete(d); delete d.findings[6].verification.single_recheck
  const w = run(d)
  assert.equal(w.code, 0, errText(w))
  assert.match(warnText(w), /SH-007: confirmation sampling escalated.*\(incomplete run\)/)
})

test('confirmation sampling: single_recheck must not be a rejection, a parent, or outside batched mode', () => {
  let { d } = batched(); d.findings[1].verification.single_recheck = recheck('rejected')
  assert.match(errText(run(d)), /single_recheck rejected it — a single rejection goes through the rejection check/)
  ;({ d } = batched()); d.findings[1].verification.single_recheck.method = 'parent'
  assert.match(errText(run(d)), /single_recheck done by "parent"/)
  const p = baseDoc(); p.findings[0].verification.single_recheck = recheck()
  assert.match(errText(run(p)), /single_recheck only exists in batched mode/)
})

// ---------- dismissed-signal sampling ----------

test('signal sampling: totals must be consistent', () => {
  let d = baseDoc(); d.run.signal_sampling = { dismissed: 3, sampled: 4, sample_candidates: 0, reopened_controls: [] }
  assert.match(errText(run(d)), /sampled \(4\) exceeds dismissed \(3\)/)
  d = baseDoc(); d.run.signal_sampling = { dismissed: 10, sampled: 3, sample_candidates: 4, reopened_controls: ['C05'] }
  assert.match(errText(run(d)), /sample_candidates \(4\) exceeds sampled \(3\)/)
  d = baseDoc(); d.run.signal_sampling = { dismissed: 10, sampled: 3, sample_candidates: 1, reopened_controls: [] }
  assert.match(errText(run(d)), /the sample turned up candidates — reopen their controls/)
  d = baseDoc(); d.run.signal_sampling = { dismissed: 650, sampled: 0, sample_candidates: 0, reopened_controls: [] }
  assert.match(errText(run(d)), /650 dismissed signal\(s\) and none sampled/)
  incomplete(d)
  assert.match(warnText(run(d)), /650 dismissed signal\(s\) and none sampled.*\(incomplete run\)/)
})

test('signal sampling: a valid ledger signal_triage passes and is cross-checked with the totals', () => {
  const { d, L } = signals()
  const r = run(d, { ledger: L })
  assert.equal(r.code, 0, errText(r))
  assert.equal(r.out.summary.signal_sampling.dismissed, 102)
  d.run.signal_sampling.sampled = 8
  assert.match(errText(run(d, { ledger: L })), /sampled is 8 but the ledger's signal_triage adds up to 7/)
})

test('signal sampling: the ledger needs signal_triage when signals were dismissed', () => {
  const { d, L } = signals(); delete L.signal_triage
  assert.match(errText(run(d, { ledger: L })), /counts 102 dismissed signal\(s\) but the ledger has no signal_triage/)
})

test('signal sampling: per control at least max(3, 5 %), all of them below 3', () => {
  let { d, L } = signals(); L.signal_triage[0].sampled = 4; d.run.signal_sampling.sampled = 6 // 5 % of 100 = 5
  assert.match(errText(run(d, { ledger: L })), /signal_triage C05: 4 of 100 dismissed signals sampled; at least 5 needed/)
  ;({ d, L } = signals()); L.signal_triage[1].sampled = 1; d.run.signal_sampling.sampled = 6 // 2 dismissed → both
  assert.match(errText(run(d, { ledger: L })), /signal_triage C14: 1 of 2 dismissed signals sampled; at least 2 needed/)
  ;({ d, L } = signals()); L.signal_triage[0].sampled = 3; d.run.signal_sampling.sampled = 5; incomplete(d)
  assert.match(errText(run(d, { ledger: L })), /sample below the rule \(3 of 5\) needs a reason/)
  L.signal_triage[0].reason = 'validation budget exhausted after 3 signals'
  const r = run(d, { ledger: L })
  assert.equal(r.code, 0, errText(r))
  assert.match(warnText(r), /sample below the rule \(3 of 5\) in an incomplete run/)
})

test('signal sampling: a candidate in the sample reopens the control, in the ledger and in the totals', () => {
  let { d, L } = signals(); L.signal_triage[0].sample_candidates = 1; d.run.signal_sampling.sample_candidates = 1; d.run.signal_sampling.reopened_controls = ['C05']
  assert.match(errText(run(d, { ledger: L })), /signal_triage C05: the sample turned up a candidate — reopen the control/)
  L.signal_triage[0].reopened = true
  const r = run(d, { ledger: L })
  assert.equal(r.code, 0, errText(r))
  d.run.signal_sampling.reopened_controls = ['C14']
  assert.match(errText(run(d, { ledger: L })), /reopened_controls: \[C14\] differs from the ledger's reopened controls \[C05\]/)
  ;({ d, L } = signals()); L.signal_triage.push({ control: 'C05', dismissed: 0, sampled: 0, sample_candidates: 0, reopened: false })
  assert.match(errText(run(d, { ledger: L })), /signal_triage C05: duplicate control/)
})

test('signal checkers count toward the budget', () => {
  const { d } = signals(); d.run.budget = 7 // 2 + 2 + 1 + 2
  assert.equal(run(d).code, 0)
  d.run.budget = 6
  assert.match(errText(run(d)), /7 agent invocations exceed budget 6/)
})

test('REPORT.md: sampling results are stated in the coverage section', () => {
  const { d } = signals()
  const bare = run(d, { report: `# R\n## Release decision\nFix these first: SH-001\nSH-001 ${IDS}` })
  assert.match(warnText(bare), /does not state the dismissed-signal sampling/)
  const ok = run(d, { report: `# R\n## Release decision\nFix these first: SH-001\nSH-001 ${IDS}\n## Coverage\n- Elenen sinyaller: 102 · 7 örneklendi · örnekten 0 aday` })
  assert.ok(!/dismissed-signal sampling/.test(warnText(ok)), warnText(ok))
  const { d: b } = batched()
  const noCs = run(b, { report: `# R\n## Release decision\nFix these first: SH-001\n${b.findings.map(f => f.id).join(' ')} ${IDS}` })
  assert.match(warnText(noCs), /confirmation sampling ran but the report does not mention it/)
})
