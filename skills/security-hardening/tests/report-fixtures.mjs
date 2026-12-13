// Shared fixtures for the validate-report.mjs tests: a valid findings.json + ledger, and a runner. Not a test file.
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { spawnSync } from 'node:child_process'
import { CONTROLS } from '../scripts/lib/catalog.mjs'

export const SCRIPT = join(dirname(fileURLToPath(import.meta.url)), '..', 'scripts', 'validate-report.mjs')
export const clone = (o) => JSON.parse(JSON.stringify(o))

export function baseDoc() {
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
      verification: 'per-candidate',
      signal_sampling: { dismissed: 0, sampled: 0, sample_candidates: 0, reopened_controls: [] },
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
    rejected_candidates: [{ fingerprint: 'C04:src/db.js:raw-sql', control: 'C04', title: 'Raw SQL in report query', reason: 'Tagged template, parameterized by the driver.',
      rejection_check: { status: 'upheld', second: { verdict: 'rejected', method: 'independent-agent', evidence: 'src/db.js:4 tagged template; values bound by the driver.' } } }],
    owner_actions: [], needs_verification: [],
  }
}
export function baseLedger() {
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

export const dirs = []
export function run(doc, { ledger, report, root, stdin } = {}) {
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
export const errText = (r) => (r.out?.errors || []).join('\n')
process.on('exit', () => { for (const d of dirs) try { rmSync(d, { recursive: true, force: true }) } catch {} })
