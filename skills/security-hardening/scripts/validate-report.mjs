#!/usr/bin/env node
// security-hardening · validate-report.mjs
// Validates findings.json (schema 2.0) and optionally coverage-ledger.json and REPORT.md.
// Built-in JSON Schema subset validator, no dependencies; enforces the semantic rules from references/REPORTING.md
// and references/PROCESS.md.
// Usage: node validate-report.mjs <findings.json> [--root <target>] [--ledger <coverage-ledger.json>] [--report <REPORT.md>|-] [--json]
// Exit code 0 = valid, 1 = errors, 2 = usage / unreadable input.
import { readFileSync, existsSync } from 'node:fs'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs, SCRIPT_VERSION } from './lib/files.mjs'
import { CONTROL_IDS, CONTROL_COUNT } from './lib/catalog.mjs'
import { loadRulePacks } from './rules/index.mjs'

const args = parseArgs(process.argv.slice(2))
const file = args._[0]
if (!file) { console.error('usage: node validate-report.mjs <findings.json> [--root <target>] [--ledger <coverage-ledger.json>] [--report <REPORT.md>|-] [--json]'); process.exit(2) }
const readJson = (p) => { try { return JSON.parse(readFileSync(p, 'utf8')) } catch (e) { console.error(`cannot read/parse ${p}: ${e.message}`); process.exit(2) } }
const doc = readJson(file)
const schema = JSON.parse(readFileSync(join(dirname(fileURLToPath(import.meta.url)), 'report-schema.json'), 'utf8'))

const errors = [], warnings = []
const err = (path, msg) => errors.push(`${path}: ${msg}`)
const warn = (path, msg) => warnings.push(`${path}: ${msg}`)

// ---------- minimal JSON Schema (draft 2020-12 subset) ----------
function typeOf(v) { return v === null ? 'null' : Array.isArray(v) ? 'array' : Number.isInteger(v) ? 'integer' : typeof v }
function typeMatches(v, t) { const actual = typeOf(v); return t === actual || (t === 'number' && actual === 'integer') }
function check(v, s, path) {
  if (s.$ref) { const name = s.$ref.replace('#/$defs/', ''); return check(v, schema.$defs[name], path) }
  if (s.const !== undefined && v !== s.const) return err(path, `must equal ${JSON.stringify(s.const)}`)
  if (s.enum && !s.enum.includes(v)) return err(path, `must be one of ${s.enum.join(' | ')} (got ${JSON.stringify(v)})`)
  if (s.type) { const ts = Array.isArray(s.type) ? s.type : [s.type]; if (!ts.some(t => typeMatches(v, t))) return err(path, `must be ${ts.join(' or ')} (got ${typeOf(v)})`) }
  if (typeof v === 'string') {
    if (s.minLength !== undefined && v.length < s.minLength) err(path, `must be at least ${s.minLength} characters`)
    if (s.pattern && !new RegExp(s.pattern).test(v)) err(path, `must match ${s.pattern} (got ${JSON.stringify(v)})`)
  }
  if (typeof v === 'number' && s.minimum !== undefined && v < s.minimum) err(path, `must be >= ${s.minimum}`)
  if (Array.isArray(v)) {
    if (s.minItems !== undefined && v.length < s.minItems) err(path, `must have at least ${s.minItems} items`)
    if (s.maxItems !== undefined && v.length > s.maxItems) err(path, `must have at most ${s.maxItems} items`)
    if (s.items) v.forEach((x, i) => check(x, s.items, `${path}[${i}]`))
  }
  if (v && typeof v === 'object' && !Array.isArray(v)) {
    for (const r of s.required || []) if (!(r in v)) err(path, `missing required property "${r}"`)
    for (const [k, val] of Object.entries(v)) {
      if (s.properties && s.properties[k]) check(val, s.properties[k], `${path}.${k}`)
      else if (s.additionalProperties === false) err(path, `unexpected property "${k}"`)
    }
  }
}
if (doc && doc.schema_version === '1.0') err('$.schema_version', 'this is a schema 1.0 report (20 controls); v1 of the skill writes schema 2.0 with 37 controls — see references/REPORTING.md')
check(doc, schema, '$')

// ---------- semantic rules: findings.json ----------
const run = doc.run || {}
const controls = Array.isArray(doc.controls) ? doc.controls : []
const findings = Array.isArray(doc.findings) ? doc.findings : []
const rejected = Array.isArray(doc.rejected_candidates) ? doc.rejected_candidates : []
const mode = run.mode, profile = run.profile
const byId = new Map(findings.map(f => [f.id, f]))
const controlById = new Map(controls.map(c => [c.id, c]))

controls.forEach((c, i) => { if (i < CONTROL_COUNT && c.id !== CONTROL_IDS[i]) err(`$.controls[${i}].id`, `expected ${CONTROL_IDS[i]} at position ${i} (controls must be C01..C${CONTROL_COUNT} in order, each once)`) })
const seenF = new Set()
for (const f of findings) { if (seenF.has(f.id)) err(`finding ${f.id}`, 'duplicate id'); seenF.add(f.id) }
const seenFp = new Map()
for (const f of findings) if (f.fingerprint) { if (seenFp.has(f.fingerprint)) err(`finding ${f.id}`, `duplicate fingerprint ${f.fingerprint} (also ${seenFp.get(f.fingerprint)}) — merge duplicates or make the root-cause slug specific`); seenFp.set(f.fingerprint, f.id) }
for (const r of rejected) if (r.fingerprint && seenFp.has(r.fingerprint)) err(`rejected ${r.fingerprint}`, `also reported as finding ${seenFp.get(r.fingerprint)} — a candidate is either a finding or rejected`)
for (const f of findings) if (f.fingerprint && f.control && !f.fingerprint.startsWith(`${f.control}:`)) err(`finding ${f.id}`, `fingerprint must start with its control (${f.control}:)`)

const OPEN = (f) => f && f.fix && !['fixed', 'wont-fix'].includes(f.fix.status)
for (const c of controls) {
  const p = `control ${c.id}`
  const linked = (c.finding_ids || []).map(id => byId.get(id))
  ;(c.finding_ids || []).forEach((id, k) => { if (!byId.has(id)) err(p, `finding_ids references unknown finding ${id}`); else if (linked[k].control !== c.id && !(linked[k].related_controls || []).includes(c.id)) err(p, `finding ${id} belongs to ${linked[k].control}; list it under related_controls to link it here`) })
  if (['partial', 'fail'].includes(c.status)) {
    if (!linked.length) err(p, `status "${c.status}" requires at least one linked finding`)
    else if (!linked.some(OPEN)) err(p, `status "${c.status}" but every linked finding is fixed or wont-fix — should the status be "pass"?`)
  }
  if (c.status === 'pass') {
    if (!c.evidence || !c.evidence.length) err(p, 'status "pass" requires at least one evidence reference (file:line or command)')
    const open = linked.filter(f => f && OPEN(f) && f.control === c.id && f.kind !== 'hardening')
    if (open.length) err(p, `status "pass" while findings are open: ${open.map(f => f.id).join(', ')}`)
    const openHardening = linked.filter(f => f && OPEN(f) && f.control === c.id && f.kind === 'hardening')
    if (openHardening.length) warn(p, `"pass" with open hardening findings ${openHardening.map(f => f.id).join(', ')} — consider "partial" unless they are minor`)
  }
  if (['needs-verification', 'not-applicable'].includes(c.status) && (!c.summary || c.summary.length < 15)) err(p, `status "${c.status}" needs a summary that explains why`)
  if (c.status_before !== undefined && mode !== 'harden') err(p, 'status_before is only used in harden mode')
  if (mode === 'harden' && c.status !== 'not-assessed' && c.status_before === undefined) warn(p, 'harden mode: add status_before to show the before → after change')
  if (c.status === 'not-assessed' && mode !== 'focused' && run.run_status !== 'incomplete') err(p, '"not-assessed" is only valid in focused mode or in an incomplete run')
  if (c.id === 'C37' && c.status === 'not-applicable') err(p, 'C37 (application-specific risks) is never not-applicable: use "pass" with what was looked at, or link findings')
}
if (mode === 'focused' && controls.every(c => c.status === 'not-assessed')) err('$.controls', 'focused mode must assess at least one control')

const priorRuns = Array.isArray(run.prior_runs) ? run.prior_runs : []
let nonIndependent = 0
// Environments that cannot start sub-agents (PROCESS.md) may verify as "parent" if the limitation is stated.
const noSubagents = (run.limitations || []).some(l => /independent|bağımsız/i.test(l))
for (const f of findings) {
  const p = `finding ${f.id}`
  const c = controlById.get(f.control)
  if (!c) err(p, `control ${f.control} not found`)
  else if (!(c.finding_ids || []).includes(f.id)) err(p, `not listed in ${f.control}.finding_ids`)
  // independent verification
  const v = f.verification || {}
  if (v.status === 'unverified' && run.run_status !== 'incomplete') err(p, 'unverified finding in a complete run — every reported finding passes verification (references/PROCESS.md); otherwise mark the run incomplete')
  if (v.method && v.method !== 'independent-agent') {
    nonIndependent++
    if (['critical', 'high'].includes(f.severity) && profile !== 'quick' && !noSubagents) err(p, `${f.severity} finding verified by "${v.method}" — ${profile} profile requires a fresh independent agent for critical/high (if sub-agents cannot be started here, say so in run.limitations)`)
  }
  if (f.confidence === 'confirmed' && v.status !== 'verified') err(p, 'confidence "confirmed" requires verification.status "verified"')
  // fix rules
  if (f.fix?.status === 'fixed') {
    if (!f.fix.files || !f.fix.files.length) err(p, 'fix.status "fixed" requires fix.files')
    if (!f.fix.verification || f.fix.verification.length < 5) err(p, 'fix.status "fixed" requires fix.verification (what ran and the result)')
    if (mode === 'assess') err(p, 'assess mode must not contain fixed findings (no source changes allowed)')
    if (f.fix.run_verified === undefined) warn(p, 'fixed: add fix.run_verified (did tests/build actually run after the fix?)')
    if (f.fix.run_verified === true && run.sandbox?.kind === 'none-target-code-not-run') err(p, 'fix.run_verified is true but run.sandbox says target code was not run')
    if (['critical', 'high'].includes(f.severity) && profile !== 'quick' && f.fix.verified_by !== 'independent-agent' && f.fix.verified_by !== 'test' && !noSubagents) err(p, `fixed ${f.severity} finding needs fix.verified_by "independent-agent" or "test"`)
  }
  if (f.fix?.status === 'wont-fix' && !f.fix.reason) err(p, 'fix.status "wont-fix" requires fix.reason')
  if (f.kind === 'hardening' && ['critical', 'high'].includes(f.severity)) warn(p, `hardening finding rated ${f.severity} — hardening is usually low/info; is this really a vulnerability?`)
  if (f.confidence === 'needs-verification' && f.severity === 'critical') warn(p, 'critical severity with needs-verification confidence — confirm or lower')
  if (priorRuns.length && !f.delta) err(p, 'run.prior_runs is set: every finding needs delta (new | still-open | reopened | changed)')
  if (!priorRuns.length && f.delta && f.delta !== 'new') err(p, `delta "${f.delta}" without run.prior_runs`)
  for (const [k, loc] of (f.locations || []).entries()) {
    if (/^[A-Za-z]:[\\/]|^\//.test(loc.path) || loc.path.includes('\\')) err(`${p}.locations[${k}]`, 'path must be repository-relative with forward slashes')
    else if (args.root && !existsSync(join(args.root, loc.path))) err(`${p}.locations[${k}]`, `path does not exist under --root: ${loc.path}`)
  }
  if (!(f.locations || []).length && !/missing|absent|no .*(file|config)|not present|yok/i.test(f.evidence || '')) warn(p, 'no locations — say in evidence what is missing and where you looked')
  for (const of of f.fix?.files || []) if (args.root && !existsSync(join(args.root, of)) && !/delete|remov|sil/i.test(f.fix.summary || '')) warn(p, `fix file not found under --root: ${of}`)
}
// ---------- verification mode and rejection check (PROCESS.md, Phase 5) ----------
const verificationMode = run.verification
const complete = run.run_status === 'complete'
const batchSizes = new Map()
const countBatch = (id) => { if (id) batchSizes.set(id, (batchSizes.get(id) || 0) + 1) }
for (const f of findings) {
  const p = `finding ${f.id}`
  const v = f.verification || {}
  countBatch(v.batch)
  if (v.batch && verificationMode !== 'batched') err(p, `verification.batch "${v.batch}" but run.verification is "${verificationMode}" — batch ids exist only in batched mode`)
  if (v.batch && ['critical', 'high'].includes(f.severity)) err(p, `${f.severity} finding verified in batch ${v.batch} — critical and high candidates are always verified one by one (re-verify it singly and drop verification.batch)`)
  const rc = v.rejection_check
  if (rc) {
    countBatch(rc.first_batch)
    if (rc.second?.verdict === 'rejected') err(p, 'verification.rejection_check: the second verifier also rejected it — the rejection is upheld; this belongs in rejected_candidates, not findings')
    if (rc.arbiter?.verdict === 'rejected') err(p, 'verification.rejection_check: the arbiter upheld the rejection — this belongs in rejected_candidates, not findings')
    for (const k of ['second', 'arbiter']) if (rc[k]?.method === 'parent' && !noSubagents) err(p, `verification.rejection_check.${k} done by "parent" — the rejection check needs fresh agents (if sub-agents cannot be started here, say so in run.limitations)`)
  }
}
const rcCounts = { upheld: 0, overturned: findings.filter(f => f.verification?.rejection_check).length, pending: 0, unchecked: 0 }
const uncheckedRejections = []
for (const r of rejected) {
  const p = `rejected ${r.fingerprint}`
  countBatch(r.batch)
  if (r.batch && verificationMode !== 'batched') err(p, `batch "${r.batch}" but run.verification is "${verificationMode}" — batch ids exist only in batched mode`)
  const rc = r.rejection_check
  if (!rc || rc.status === 'pending') {
    rcCounts[rc ? 'pending' : 'unchecked']++
    uncheckedRejections.push(r.fingerprint)
    if (complete) err(p, rc ? 'rejection_check "pending" in a complete run — finish the check or mark the run incomplete' : 'rejected without a rejection check — every rejection goes to a second fresh verifier, and to an arbiter if they split (references/PROCESS.md); otherwise mark the run incomplete')
    else warn(p, 'rejection not second-checked (incomplete run) — list it in REPORT.md under "Rejections not second-checked"')
    if (rc && (!rc.reason || rc.reason.length < 5)) err(p, 'rejection_check "pending" needs a reason (why the check did not finish)')
    continue
  }
  rcCounts.upheld++
  if (!rc.second) { err(p, 'rejection_check "upheld" needs the second verifier\'s verdict (rejection_check.second)'); continue }
  if (rc.second.verdict === 'rejected' && rc.arbiter) err(p, 'rejection_check: both verifiers rejected — an arbiter is only called when they split; drop rejection_check.arbiter')
  if (rc.second.verdict !== 'rejected') {
    if (!rc.arbiter) err(p, `rejection_check: the second verifier said "${rc.second.verdict}" — the verifiers split, so an arbiter must decide (rejection_check.arbiter)`)
    else if (rc.arbiter.verdict !== 'rejected') err(p, `rejection_check: the arbiter said "${rc.arbiter.verdict}" — the rejection was overturned; report it as a finding with verification.rejection_check`)
  }
  for (const k of ['second', 'arbiter']) if (rc[k]?.method === 'parent' && !noSubagents) err(p, `rejection_check.${k} done by "parent" — the rejection check needs fresh agents (if sub-agents cannot be started here, say so in run.limitations)`)
}
for (const [id, n] of batchSizes) if (n > 6) err(`batch ${id}`, `${n} candidates in one batch — a batched verifier sees at most 6`)

// Confirmation sampling (batched mode): a rubber-stamping batch produces no rejections, so the rejection check never runs.
const cs = run.confirmation_sampling
const openOr = (p, msg) => complete ? err(p, msg) : warn(p, `${msg} (incomplete run)`)
if (verificationMode === 'batched' && !cs) err('$.run', 'batched verification requires run.confirmation_sampling (references/PROCESS.md, Confirmation sampling)')
if (verificationMode !== 'batched' && cs) err('$.run.confirmation_sampling', 'confirmation sampling only exists in batched mode')
if (cs && verificationMode === 'batched') {
  const p = '$.run.confirmation_sampling'
  const knownFps = new Set([...findings.map(f => f.fingerprint), ...rejected.map(r => r.fingerprint)])
  const nBatch = Number.isInteger(cs.batched_candidates) ? cs.batched_candidates : 0
  const nRej = Number.isInteger(cs.batched_rejections) ? cs.batched_rejections : 0
  const sample = Array.isArray(cs.sample) ? cs.sample : [], changed = Array.isArray(cs.changed) ? cs.changed : []
  if (nRej > nBatch) err(p, `batched_rejections (${nRej}) exceeds batched_candidates (${nBatch})`)
  const tagged = new Set([...findings.filter(f => f.verification?.batch || f.verification?.rejection_check?.first_batch).map(f => f.fingerprint), ...rejected.filter(r => r.batch).map(r => r.fingerprint)])
  if (nBatch < tagged.size) warn(p, `batched_candidates is ${nBatch} but ${tagged.size} candidates carry a batch id`)
  if (nBatch >= 20 && nRej === 0 && cs.triggered !== true) err(p, `0 of ${nBatch} batched candidates were rejected — confirmation sampling must run (triggered: true, sample re-verified singly)`)
  if (cs.triggered) {
    const eligible = Math.max(0, nBatch - nRej)
    const need = Math.min(eligible, Math.max(3, Math.ceil(0.15 * eligible)))
    if (sample.length < need) openOr(p, `sample has ${sample.length} candidate(s); at least ${need} needed (max(3, 15 %) of ${eligible} batched candidates not rejected)`)
  }
  for (const fp of sample) if (!knownFps.has(fp)) err(p, `sample references unknown fingerprint ${fp}`)
  for (const fp of changed) if (!sample.includes(fp)) err(p, `changed fingerprint ${fp} is not in the sample`)
  if (changed.length && cs.escalated !== true) err(p, `${changed.length} sampled verdict(s) changed — every batched confirmation must be re-verified singly (escalated: true)`)
  const byFp = new Map(findings.map(f => [f.fingerprint, f]))
  for (const fp of sample) { const f = byFp.get(fp); if (f && !f.verification?.single_recheck) openOr(`finding ${f.id}`, 'sampled for confirmation sampling but has no verification.single_recheck') }
  if (cs.escalated) for (const f of findings) if (f.verification?.batch && !f.verification?.single_recheck) openOr(`finding ${f.id}`, 'confirmation sampling escalated: this batched finding needs verification.single_recheck')
}
for (const f of findings) {
  const sr = f.verification?.single_recheck
  if (!sr) continue
  if (verificationMode !== 'batched') err(`finding ${f.id}`, 'verification.single_recheck only exists in batched mode')
  if (sr.verdict === 'rejected') err(`finding ${f.id}`, 'verification.single_recheck rejected it — a single rejection goes through the rejection check; it is not a finding unless the arbiter overturns it')
  if (sr.method === 'parent' && !noSubagents) err(`finding ${f.id}`, 'verification.single_recheck done by "parent" — needs a fresh agent (if sub-agents cannot be started here, say so in run.limitations)')
}

// Dismissed-signal sampling totals (per control in the ledger's signal_triage).
const ss = run.signal_sampling
if (ss) {
  const p = '$.run.signal_sampling'
  if (ss.sampled > ss.dismissed) err(p, `sampled (${ss.sampled}) exceeds dismissed (${ss.dismissed})`)
  if (ss.sample_candidates > ss.sampled) err(p, `sample_candidates (${ss.sample_candidates}) exceeds sampled (${ss.sampled})`)
  if (ss.sample_candidates > 0 && !(ss.reopened_controls || []).length) err(p, 'the sample turned up candidates — reopen their controls (reopened_controls) and triage their dismissed signals again')
  if (ss.dismissed > 0 && ss.sampled === 0) openOr(p, `${ss.dismissed} dismissed signal(s) and none sampled — a random sample per control goes to a fresh signal re-checker`)
}
if (run.agents) {
  const seconds = rejected.filter(r => r.rejection_check?.second).length + rcCounts.overturned
  const arbiters = rejected.filter(r => r.rejection_check?.arbiter).length + rcCounts.overturned
  if (seconds && run.agents.rejection_checkers !== undefined && run.agents.rejection_checkers < seconds) warn('$.run.agents.rejection_checkers', `${run.agents.rejection_checkers} recorded, but ${seconds} second verdict(s) in the report`)
  if (arbiters && run.agents.arbiters !== undefined && run.agents.arbiters < arbiters) warn('$.run.agents.arbiters', `${run.agents.arbiters} recorded, but ${arbiters} arbiter verdict(s) in the report`)
}

if (nonIndependent && !(run.limitations || []).some(l => /independent|bağımsız/i.test(l))) warn('$.run.limitations', `${nonIndependent} finding(s) not verified by an independent agent — say why in limitations`)
if (doc.fixed_since_prior?.length && !priorRuns.length) err('$.fixed_since_prior', 'requires run.prior_runs')
for (const oa of doc.owner_actions || []) for (const id of oa.finding_ids || []) if (!byId.has(id)) err(`owner action ${oa.id}`, `unknown finding ${id}`)
for (const f of findings) if (f.fix?.status === 'owner-action' && !(doc.owner_actions || []).some(oa => (oa.finding_ids || []).includes(f.id))) err(`finding ${f.id}`, 'fix.status "owner-action" requires an owner_actions entry that references it')
for (const c of controls) if (c.status === 'needs-verification' && !(doc.needs_verification || []).some(n => n.control === c.id)) warn(`control ${c.id}`, 'needs-verification status without a needs_verification entry')
if (run.run_status === 'incomplete' && !run.incomplete_reason) err('$.run', 'run_status "incomplete" requires incomplete_reason')
if (run.run_status === 'complete' && run.incomplete_reason) err('$.run', 'incomplete_reason set on a complete run')
if (run.budget && run.agents) { const used = ['hunters', 'critics', 'verifiers', 'rejection_checkers', 'arbiters', 'signal_checkers'].reduce((n, k) => n + (run.agents[k] || 0), 0); if (used > run.budget) err('$.run.agents', `${used} agent invocations exceed budget ${run.budget}`) }
if (mode === 'harden' && findings.some(f => f.fix?.status === 'fixed') && run.sandbox?.kind === 'not-needed') err('$.run.sandbox', 'harden mode with fixes: record how target code was (or was not) run — "not-needed" is only for runs that execute no target code')

// ---------- coverage ledger (optional) ----------
let ledgerSummary = null
let ledgerRaw = null
if (args.ledger) {
  const L = readJson(args.ledger)
  ledgerRaw = JSON.stringify(L)
  const before = errors.length
  check(L, schema.$defs.ledger, '$ledger')
  const units = Array.isArray(L.units) ? L.units : []
  const waves = Array.isArray(L.waves) ? L.waves : []
  if (L.profile && profile && L.profile !== profile) err('$ledger.profile', `ledger profile ${L.profile} differs from report profile ${profile}`)
  const seenU = new Set()
  for (const u of units) { if (seenU.has(u.id)) err(`unit ${u.id}`, 'duplicate id'); seenU.add(u.id) }
  for (const u of units) {
    const p = `unit ${u.id}`
    if (complete && ['planned', 'assigned', 'candidate'].includes(u.status)) err(p, `status "${u.status}" left open in a complete run — cover it, defer it with a reason, or mark the run incomplete`)
    if (['deferred', 'blocked', 'out-of-scope'].includes(u.status) && (!u.reason || u.reason.length < 10)) err(p, `status "${u.status}" needs a reason`)
    if (u.status === 'covered' && !(u.evidence || []).length) err(p, 'covered unit needs evidence (what was read or run)')
    if (u.status === 'covered' && !u.owner) warn(p, 'covered unit without owner')
    const c = controlById.get(u.control)
    if (c && ['not-applicable', 'not-assessed'].includes(c.status) && u.status === 'covered') warn(p, `covered unit under ${c.id} which is ${c.status}`)
  }
  for (const c of controls) {
    if (!['pass', 'partial', 'fail'].includes(c.status)) continue
    if (!units.some(u => u.control === c.id && u.status === 'covered')) err(`control ${c.id}`, `status "${c.status}" but no covered ledger unit for it`)
  }
  const unitFps = new Set(units.flatMap(u => u.fingerprints || []))
  for (const f of findings) if (f.fingerprint && !unitFps.has(f.fingerprint)) err(`finding ${f.id}`, `fingerprint ${f.fingerprint} is not linked to any ledger unit`)
  if (complete) {
    if (!waves.length) err('$ledger.waves', 'a complete run has at least one hunting wave with a critic pass')
    else if (waves[waves.length - 1].critic?.result !== 'clean' && profile !== 'quick') err('$ledger.waves', `${profile} profile: the last critic pass must be "clean" (or mark the run incomplete)`)
    if (profile === 'quick' && waves.length > 1) warn('$ledger.waves', 'quick profile runs exactly one hunting wave; record later discoveries as deferred units')
    const critics = waves.filter(w => w.critic).length
    if (run.agents && run.agents.critics !== undefined && run.agents.critics < critics) warn('$.run.agents.critics', `fewer critics (${run.agents.critics}) than waves with a critic pass (${critics})`)
  }
  // dismissed-signal sampling per control
  const tri = Array.isArray(L.signal_triage) ? L.signal_triage : null
  if (ss && ss.dismissed > 0 && !tri) err('$ledger', `run.signal_sampling counts ${ss.dismissed} dismissed signal(s) but the ledger has no signal_triage`)
  if (tri) {
    const seenC = new Set()
    const sum = { dismissed: 0, sampled: 0, sample_candidates: 0 }
    for (const t of tri) {
      const p = `$ledger.signal_triage ${t.control}`
      if (seenC.has(t.control)) err(p, 'duplicate control'); seenC.add(t.control)
      for (const k of Object.keys(sum)) sum[k] += Number.isInteger(t[k]) ? t[k] : 0
      if (t.sampled > t.dismissed) err(p, `sampled (${t.sampled}) exceeds dismissed (${t.dismissed})`)
      if (t.sample_candidates > t.sampled) err(p, `sample_candidates (${t.sample_candidates}) exceeds sampled (${t.sampled})`)
      if (t.sample_candidates > 0 && t.reopened !== true) err(p, 'the sample turned up a candidate — reopen the control (reopened: true) and triage its dismissed signals again')
      const need = Math.min(t.dismissed, Math.max(3, Math.ceil(0.05 * t.dismissed)))
      if (t.sampled < need) {
        if (complete) err(p, `${t.sampled} of ${t.dismissed} dismissed signals sampled; at least ${need} needed (max(3, 5 %))`)
        else if (!t.reason || t.reason.length < 10) err(p, `sample below the rule (${t.sampled} of ${need}) needs a reason`)
        else warn(p, `sample below the rule (${t.sampled} of ${need}) in an incomplete run`)
      }
    }
    if (ss) {
      for (const k of Object.keys(sum)) if (sum[k] !== ss[k]) err('$.run.signal_sampling', `${k} is ${ss[k]} but the ledger's signal_triage adds up to ${sum[k]}`)
      const reopenedL = tri.filter(t => t.reopened).map(t => t.control).sort().join(',')
      const reopenedR = [...(ss.reopened_controls || [])].sort().join(',')
      if (reopenedL !== reopenedR) err('$.run.signal_sampling.reopened_controls', `[${reopenedR}] differs from the ledger's reopened controls [${reopenedL}]`)
    }
  }
  const knownUnitIds = new Set(units.map(u => u.id))
  for (const w of waves) for (const id of w.critic?.added_units || []) if (!knownUnitIds.has(id)) err(`$ledger.waves[${w.n}]`, `critic added unknown unit ${id}`)
  const byStatus = units.reduce((a, u) => (a[u.status] = (a[u.status] || 0) + 1, a), {})
  ledgerSummary = { units: units.length, by_status: byStatus, waves: waves.length, errors: errors.length - before }
}

// ---------- secret leakage check ----------
const SECRET_RES = [
  /\b(AKIA|ASIA)[0-9A-Z]{16}\b/, /-----BEGIN [A-Z ]*PRIVATE KEY-----/, /\b(sk|rk)_live_[0-9a-zA-Z]{10,}/, /\b(sk|rk)_test_[0-9a-zA-Z]{10,}/,
  /\bgh[pousr]_[A-Za-z0-9]{36,}/, /\bgithub_pat_[A-Za-z0-9_]{50,}/, /\bxox[baprs]-[A-Za-z0-9-]{10,}/, /\bAIza[0-9A-Za-z_-]{35}\b/,
  /\bsk-(proj-|ant-|svcacct-)?[A-Za-z0-9_-]{20,}/, /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/,
  /\b(postgres(ql)?|mysql|mongodb(\+srv)?|redis|amqps?):\/\/[^:\s'"/@]+:(?!\*|…|<|\$\{|password@|pass@|\.\.\.)[^@\s'"]{6,}@/i,
]
// Provider patterns from the rule packs (scripts/rules/*.mjs, `secret: true`) are added here, so a key format the
// scanner learns is refused in every report artifact too. Rules with a value group (generic assignments) are skipped:
// they need the scanner's placeholder logic and would flag redacted evidence.
for (const r of await loadRulePacks()) if (r.secret && !r.valueGroup) SECRET_RES.push(r.re)
const secretHits = (text) => SECRET_RES.filter(re => re.test(text))
for (const re of secretHits(JSON.stringify(doc))) err('$', `possible unredacted secret in report (pattern ${re.source.slice(0, 40)}…): redact to the first 4 chars + "…"`)
// The coverage ledger is a report artifact too: unit evidence and notes quote source lines, so it can leak the same keys.
if (ledgerRaw !== null) for (const re of secretHits(ledgerRaw)) err('$ledger', `possible unredacted secret in coverage ledger (pattern ${re.source.slice(0, 40)}…): redact to the first 4 chars + "…"`)

// ---------- REPORT.md consistency (optional) ----------
if (args.report) {
  let md = ''
  // "--report -" reads the report from stdin, for environments where REPORT.md cannot be written to disk.
  try { md = readFileSync(args.report === '-' || args.report === true ? 0 : args.report, 'utf8') } catch (e) { err('--report', `cannot read ${args.report}: ${e.message}`) }
  if (md) {
    for (const f of findings) if (!md.includes(f.id)) err('REPORT.md', `finding ${f.id} is not mentioned`)
    for (const c of controls) if (!md.includes(c.id)) err('REPORT.md', `control ${c.id} is missing from the scorecard`)
    for (const oa of doc.owner_actions || []) if (!md.includes(oa.id)) warn('REPORT.md', `owner action ${oa.id} is not mentioned`)
    if (run.run_status === 'incomplete' && !/incomplete|eksik|eksİk|tamamlanmad/i.test(md.slice(0, 1500))) err('REPORT.md', 'incomplete run: say so at the top of the report')
    // Release decision: present, and never "ready" while critical/high findings are open.
    const decision = /^#+\s*(release decision|yayın kararı|yayin karari)[^\n]*\n([\s\S]*?)(?=^#+\s|$(?![\s\S]))/im.exec(md)
    if (!decision) warn('REPORT.md', 'no "Release decision" / "Yayın kararı" section (see REPORTING.md template)')
    else {
      const blocking = findings.filter(f => OPEN(f) && ['critical', 'high'].includes(f.severity))
      const saysReady = /ready to release|yayına hazır|yayina hazir/i.test(decision[2]) && !/fix (these|this) first|önce (bunlar|şunlar)|once (bunlar|sunlar)/i.test(decision[2])
      if (saysReady && blocking.length) err('REPORT.md', `release decision says ready while ${blocking.length} critical/high finding(s) are open: ${blocking.map(f => f.id).join(', ')}`)
      for (const f of blocking) if (!decision[2].includes(f.id)) warn('REPORT.md', `blocking finding ${f.id} is not listed in the release decision`)
    }
    // Rejections that did not get their second check must be listed, not buried in the rejected-candidates table.
    if (uncheckedRejections.length) {
      const sec = /^#+\s*(rejections not second-checked|unchecked rejections|[iİ]kinci kontrolden ge[çc]memi[şs] retler)[^\n]*\n([\s\S]*?)(?=^#+\s|$(?![\s\S]))/im.exec(md)
      if (!sec) err('REPORT.md', `${uncheckedRejections.length} rejection(s) not second-checked, but no "Rejections not second-checked" / "İkinci kontrolden geçmemiş retler" section`)
      else for (const fp of uncheckedRejections) if (!sec[2].includes(fp)) err('REPORT.md', `rejection ${fp} is not second-checked and not listed in the "Rejections not second-checked" section`)
    }
    if (ss && ss.dismissed > 0 && !/dismissed signal|elenen sinyal/i.test(md)) warn('REPORT.md', 'coverage section does not state the dismissed-signal sampling (n dismissed · n sampled · n candidates from the sample)')
    if (cs?.triggered && !/confirmation sampl|onay örnekle|onay ornekle/i.test(md)) warn('REPORT.md', 'confirmation sampling ran but the report does not mention it')
    for (const re of secretHits(md)) err('REPORT.md', `possible unredacted secret (pattern ${re.source.slice(0, 40)}…)`)
  }
}

// ---------- output ----------
const counts = {}
for (const f of findings) { const k = `${f.severity}${OPEN(f) ? '' : ' (fixed)'}`; counts[k] = (counts[k] || 0) + 1 }
const statusCounts = controls.reduce((a, c) => (a[c.status] = (a[c.status] || 0) + 1, a), {})
const out = { script_version: SCRIPT_VERSION, valid: errors.length === 0, errors, warnings, summary: { controls: statusCounts, findings: counts, total_findings: findings.length, rejected_candidates: rejected.length, verification: verificationMode, rejection_check: rcCounts, confirmation_sampling: cs || null, signal_sampling: ss || null, ledger: ledgerSummary } }
if (args.json) { console.log(JSON.stringify(out, null, 2)) } else {
  console.log(errors.length ? `INVALID — ${errors.length} error(s)` : 'VALID')
  for (const e of errors) console.log(`  ✗ ${e}`)
  for (const w of warnings) console.log(`  ⚠ ${w}`)
  console.log(`controls: ${JSON.stringify(statusCounts)}  findings: ${JSON.stringify(counts)}  rejected: ${rejected.length}  rejection check: ${JSON.stringify(rcCounts)}${ledgerSummary ? `  ledger: ${JSON.stringify(ledgerSummary.by_status)}` : ''}`)
}
process.exit(errors.length ? 1 : 0)
