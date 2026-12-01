// Loads every rule pack in this folder. A pack is an ES module whose default export is an array of rules:
//   { id, control, level: 'high'|'medium'|'low'|'info', re: RegExp, ext?: ['.js', ...] | null, files?: RegExp,
//     exclude?: RegExp, msg, examples: { unsafe: [...lines], safe: [...lines], file?: 'name.ext' } }
// `ext` limits the rule to file extensions, `files` to repository paths matching the regex (for Dockerfile,
// AndroidManifest.xml, workflow files, ...). Every rule must bring at least one unsafe and one safe example:
// tests/rule-packs.test.mjs scans them, so a rule that misses its own unsafe example or fires on its safe one fails CI.
import { readdirSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const DIR = dirname(fileURLToPath(import.meta.url))
const LEVELS = new Set(['high', 'medium', 'low', 'info'])

export function normalizeRule(r, pack) {
  const where = `${pack}:${r.id}`
  if (!/^C(0[1-9]|[12][0-9]|3[0-7])-[\w.-]+$/.test(r.id || '')) throw new Error(`${where}: id must look like C24-something`)
  if (!r.id.startsWith(`${r.control}-`)) throw new Error(`${where}: id must start with its control ${r.control}`)
  if (!(r.re instanceof RegExp)) throw new Error(`${where}: re must be a RegExp`)
  if (!LEVELS.has(r.level)) throw new Error(`${where}: level must be high | medium | low | info`)
  if (!r.msg) throw new Error(`${where}: msg required`)
  if (!r.examples?.unsafe?.length || !r.examples?.safe?.length) throw new Error(`${where}: examples.unsafe and examples.safe required`)
  const ext = r.ext === null || r.ext === undefined ? null : r.ext.map(e => (e.startsWith('.') ? e : `.${e}`).toLowerCase())
  const out = { ...r, ext, pack }
  if (r.files instanceof RegExp) { const re = r.files; out.file = (rel) => re.test(rel); out.files_re = re; out.ext = null }
  delete out.files
  return out
}

export async function loadRulePacks() {
  const rules = []
  const seen = new Set()
  for (const f of readdirSync(DIR).filter(n => n.endsWith('.mjs') && n !== 'index.mjs').sort()) {
    const mod = await import(pathToFileURL(join(DIR, f)).href)
    for (const r of mod.default || []) {
      const n = normalizeRule(r, f)
      if (seen.has(n.id)) throw new Error(`duplicate rule id ${n.id} (${f})`)
      seen.add(n.id)
      rules.push(n)
    }
  }
  return rules
}
