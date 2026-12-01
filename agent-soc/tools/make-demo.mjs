#!/usr/bin/env node
// Builds public/demo/clinic-harden.jsonl: a scripted replay of a four-agent team hardening the
// fictional clinic-api, using the real findings from a security-hardening skill run
// (tools/demo-findings.json). Deterministic: the same seed gives the same recording.
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)))
const { findings } = JSON.parse(readFileSync(join(ROOT, 'tools', 'demo-findings.json'), 'utf8'))

let seed = 7
const rand = () => ((seed = (seed * 16807) % 2147483647) / 2147483647)
const between = (a, b) => Math.round(a + rand() * (b - a))

const T0 = Date.UTC(2026, 10, 30, 21, 0, 0)
let t = T0
const out = []
const AG = {
  lead: { agent: 'lead', label: 'Lead' },
  recon: { agent: 'recon', label: 'Recon' },
  analyst: { agent: 'analyst', label: 'Analyst' },
  engineer: { agent: 'engineer', label: 'Engineer' },
}
const emit = (who, ev, gap = [1500, 4000]) => {
  t += between(gap[0], gap[1])
  out.push({ t, ...AG[who], ...ev })
}

const FILES = ['app/main.py', 'app/config.py', 'app/security.py', 'app/db.py', 'app/models.py', 'app/routers/auth.py', 'app/routers/users.py', 'app/routers/patients.py', 'app/routers/appointments.py', 'app/routers/reports.py', 'app/routers/files.py', 'requirements.txt', '.env.example', '.gitignore']

// briefing
emit('lead', { kind: 'session_start', detail: 'session in clinic-api' }, [0, 0])
emit('lead', { kind: 'prompt', detail: 'Harden clinic-api; patient data, KVKK applies' })
emit('lead', { kind: 'read', target: 'skills/security-hardening/SKILL.md' })
emit('lead', { kind: 'read', target: 'references/REGULATED-DATA.md' })
emit('lead', { kind: 'delegate', target: 'recon', detail: 'Inventory entry points and run the signal scan' })
emit('recon', { kind: 'session_start', detail: 'sub-agent online' }, [300, 800])
emit('lead', { kind: 'delegate', target: 'analyst', detail: 'Assess controls C01 to C20' })
emit('analyst', { kind: 'session_start', detail: 'sub-agent online' }, [300, 800])

// recon sweep
emit('recon', { kind: 'run', detail: 'node inventory.mjs clinic-api (15 entry points)' })
emit('recon', { kind: 'run', detail: 'node scan.mjs clinic-api (24 signals)' }, [3000, 6000])
emit('recon', { kind: 'run', detail: 'gitleaks detect --redact' })
emit('recon', { kind: 'search', target: 'shell=True|text\\(f"|verify=False' })

// analysis: findings land when the analyst opens the file that holds them
const byFile = new Map()
for (const f of findings) {
  const key = f.path || 'requirements.txt'
  if (!byFile.has(key)) byFile.set(key, [])
  byFile.get(key).push(f)
}
for (const file of FILES) {
  emit('analyst', { kind: 'read', target: file }, [1200, 3500])
  if (rand() < 0.35) emit('analyst', { kind: 'search', target: file.endsWith('.py') ? 'Depends\\(|setattr|subprocess' : 'SECRET|==' })
  for (const f of byFile.get(file) || []) {
    emit('analyst', { kind: 'finding', finding: f.id, control: f.control, severity: f.severity, detail: f.title, target: `${f.path}${f.line ? `:${f.line}` : ''}` }, [1500, 3000])
  }
  if (file === 'app/routers/reports.py') emit('recon', { kind: 'web', target: 'wkhtmltopdf security advisories' })
}
for (const [file, list] of byFile) {
  if (FILES.includes(file)) continue
  emit('analyst', { kind: 'read', target: file })
  for (const f of list) emit('analyst', { kind: 'finding', finding: f.id, control: f.control, severity: f.severity, detail: f.title, target: file })
}
emit('analyst', { kind: 'edit', target: '.security-hardening/run/findings.json', detail: 'findings recorded' })
emit('analyst', { kind: 'verify', detail: 'node validate-report.mjs findings.json' })
emit('analyst', { kind: 'done', detail: 'assessment complete' })

// fixes, most severe first
emit('lead', { kind: 'delegate', target: 'engineer', detail: 'Fix critical and high findings first' }, [3000, 5000])
emit('engineer', { kind: 'session_start', detail: 'sub-agent online' }, [300, 800])
emit('engineer', { kind: 'verify', detail: 'python -m py_compile app (baseline)' })
const rank = { critical: 0, high: 1, medium: 2, low: 3, info: 4 }
const fixable = findings.filter((f) => f.fixed).sort((a, b) => rank[a.severity] - rank[b.severity])
for (const f of fixable) {
  for (const file of (f.fixFiles.length ? f.fixFiles : [f.path]).slice(0, 2)) emit('engineer', { kind: 'edit', target: file }, [2500, 6000])
  emit('engineer', { kind: 'fix', finding: f.id, control: f.control, severity: f.severity, detail: f.title }, [800, 1600])
  if (rand() < 0.3) emit('engineer', { kind: 'verify', detail: 'python -m unittest tests.test_policies' })
}
emit('engineer', { kind: 'verify', detail: 'python -m unittest tests.test_policies (9 passed)' })
emit('recon', { kind: 'verify', detail: 'node scan.mjs (re-scan after fixes)' })
emit('engineer', { kind: 'done', detail: 'fixes verified statically' })
emit('recon', { kind: 'done', detail: 'scan clean of fixed signals' })

// wrap-up
emit('lead', { kind: 'read', target: '.security-hardening/run/findings.json' })
emit('lead', { kind: 'edit', target: '.security-hardening/run/REPORT.md', detail: 'writing the report' }, [4000, 7000])
emit('lead', { kind: 'verify', detail: 'node validate-report.mjs --report REPORT.md' })
emit('lead', { kind: 'done', detail: 'report delivered, 6 owner actions' })

mkdirSync(join(ROOT, 'public', 'demo'), { recursive: true })
writeFileSync(join(ROOT, 'public', 'demo', 'clinic-harden.jsonl'), out.map((e) => JSON.stringify(e)).join('\n') + '\n')
console.log(`wrote ${out.length} events, ${Math.round((t - T0) / 1000)} s of activity`)
