import { test, describe } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { spawnSync } from 'node:child_process'
import { scanFiles, makeFixture, cleanup, runScript, SCAN } from './helpers.mjs'
import { CASES } from './scan.cases.mjs'

const matches = (h, rule) => h.rule === rule || (h.also_matched || []).includes(rule)
const hit = (res, rule) => res.json.hits.find(h => matches(h, rule))
const rules = (res) => res.json.hits.map(h => h.rule)
const BT = '`'

// Fake, clearly non-live values, assembled at runtime so they match the patterns without being literal secrets in source.
const FAKE = {
  aws: 'AK' + 'IA' + 'ABCDEFGHIJKLMNOP',
  stripeLive: 'sk_' + 'live_' + 'FAKEFAKEFAKEFAKE1234',
  stripeTest: 'sk_' + 'test_' + 'FAKEFAKEFAKEFAKE5678',
  github: 'gh' + 'p_' + 'FAKE'.repeat(9),
  githubPat: 'github_' + 'pat_' + 'FAKE'.repeat(13),
  slack: 'xo' + 'xb-' + '1234567890-FAKEFAKEFAKE',
  google: 'AI' + 'za' + 'FAKE'.repeat(9).slice(0, 35),
  sk: 'sk' + '-' + 'FAKEFAKEFAKEFAKEFAKE1234',
  skAnt: 'sk' + '-ant-' + 'FAKEFAKEFAKEFAKEFAKE1234',
  jwt: 'ey' + 'Jhbgcifake1234' + '.ey' + 'Jzdwifake12345' + '.' + 'FAKESIGNATURE1234',
  dbPw: 'Sup3rFakeDbPw99',
  dbPw2: 'Zx9FakeQw8Er7Ty',
  generic: 'FakeCredential12345',
  envVal: 'FakeEnvSecretValue123',
  urlPw: 'Secr3tFakePass7',
}

// All unsafe fixtures go into one scan and all safe ones into another (each case in its own p<i>/ or n<i>/
// subdirectory), so ~190 assertions cost two process spawns. Rules are per-file, so cases cannot interact.
function batchScan(kind) {
  const files = {}
  CASES.forEach((c, i) => { for (const [f, content] of Object.entries(c[kind])) files[`${kind[0]}${i}/${f}`] = content })
  const res = scanFiles(files)
  assert.equal(res.status, 0, res.stderr)
  return res
}
let posRun, negRun
const hitsFor = (res, kind, i, rule) => res.json.hits.filter(h => matches(h, rule) && h.file.startsWith(`${kind[0]}${i}/`))

describe('scan: rule positives and negatives', () => {
  CASES.forEach((c, i) => {
    const label = c.name ? `${c.rule} (${c.name})` : c.rule
    test(`${label} hits on the unsafe fixture`, () => {
      posRun ||= batchScan('pos')
      const h = hitsFor(posRun, 'pos', i, c.rule)[0]
      const got = posRun.json.hits.filter(x => x.file.startsWith(`p${i}/`)).map(x => x.rule).join(', ') || '(none)'
      assert.ok(h, `expected ${c.rule}; got ${got}`)
      assert.equal(h.control, c.control)
      assert.ok(['high', 'medium', 'low', 'info'].includes(h.level))
      assert.equal(typeof h.line, 'number')
      assert.equal(typeof h.snippet, 'string')
    })
    test(`${label} does not hit on the safe variant`, () => {
      negRun ||= batchScan('neg')
      const h = hitsFor(negRun, 'neg', i, c.rule)[0]
      assert.equal(h, undefined, `unexpected ${c.rule}: ${JSON.stringify(h)}`)
    })
  })
})

describe('scan: known-bug candidates', () => {
  test('C18-db-port-published must not fire on a 127.0.0.1-bound port (rule message recommends this)', () => {
    const res = scanFiles({ 'docker-compose.yml': 'services:\n  db:\n    ports:\n      - "127.0.0.1:5432:5432"' })
    assert.equal(hit(res, 'C18-db-port-published'), undefined)
  })

  test('non-registry source on any package is flagged', () => {
    const res = scanFiles({ 'package.json': JSON.stringify({ dependencies: { 'left-pad': 'github:someone/left-pad' } }) })
    assert.ok(res.json.dependencies.find(d => d.package === 'left-pad' && d.kind === 'non-registry-source'))
  })
})

describe('scan: specific behaviours', () => {
  test('JSON shape: script_version, root, files_scanned, hits, presence, dependencies', () => {
    const dir = makeFixture({ 'app.js': 'eval(x)' })
    try {
      const { json } = runScript(SCAN, dir)
      assert.match(json.script_version, /^\d+\.\d+\.\d+$/)
      assert.equal(json.root, dir)
      assert.equal(json.files_scanned, 1)
      assert.ok(Array.isArray(json.hits) && Array.isArray(json.dependencies))
      assert.equal(Object.keys(json.presence).length, 20)
      assert.deepEqual(Object.keys(json.presence).slice(0, 3), ['C01', 'C02', 'C03'])
      const h = json.hits[0]
      for (const k of ['rule', 'control', 'level', 'file', 'line', 'snippet', 'note']) assert.ok(k in h, k)
      assert.equal(h.file, 'app.js')
      assert.equal(h.line, 1)
    } finally { cleanup(dir) }
  })

  test('missing target argument exits 2 with usage', () => {
    const r = spawnSync(process.execPath, [SCAN], { encoding: 'utf8' })
    assert.equal(r.status, 2)
    assert.match(r.stderr, /usage/)
  })

  test('reports the correct 1-based line number', () => {
    const res = scanFiles({ 'app.js': 'const a = 1\nconst b = 2\neval(x)\n' })
    assert.equal(hit(res, 'C24-eval').line, 3)
  })

  test('--out writes the same JSON to a file', () => {
    const dir = makeFixture({ 'app.js': 'eval(x)' })
    const outDir = mkdtempSync(join(tmpdir(), 'sh-out-'))
    try {
      const out = join(outDir, 'sig.json')
      const r = runScript(SCAN, dir, ['--out', out])
      const fromFile = JSON.parse(readFileSync(out, 'utf8'))
      assert.equal(fromFile.hits.length, r.json.hits.length)
      assert.equal(fromFile.script_version, r.json.script_version)
    } finally { cleanup(dir); rmSync(outDir, { recursive: true, force: true }) }
  })

  test('non-JSON mode prints a human summary', () => {
    const dir = makeFixture({ 'app.js': 'eval(x)' })
    try {
      const r = spawnSync(process.execPath, [SCAN, dir], { encoding: 'utf8' })
      assert.equal(r.status, 0)
      assert.match(r.stdout, /# Signal scan/)
      assert.match(r.stdout, /C24-(js-)?eval/)
    } finally { cleanup(dir) }
  })

  test('SQL template interpolation inside a query() call hits both template rules', () => {
    const res = scanFiles({ 'app.js': 'db.query(' + BT + 'SELECT * FROM t WHERE id = ${id}' + BT + ')' })
    assert.ok(hit(res, 'C04-sql-template'))
    assert.ok(hit(res, 'C04-sql-call-template'))
  })

  test('Prisma tagged $queryRaw is not flagged by any C04 rule', () => {
    const res = scanFiles({ 'app.js': 'const r = await prisma.$queryRaw' + BT + 'SELECT * FROM users WHERE id = ${id}' + BT })
    assert.deepEqual(rules(res).filter(r => r.startsWith('C04')), [])
  })

  test('wildcard CORS with credentials (FastAPI) yields wildcard and credentials signals', () => {
    const res = scanFiles({ 'main.py': 'app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)' })
    assert.ok(hit(res, 'C07-cors-wildcard'))
    assert.ok(hit(res, 'C07-cors-credentials'))
  })

  test('reflected CORS origin via header echo', () => {
    const res = scanFiles({ 'app.js': "res.setHeader('Access-Control-Allow-Origin', req.headers.origin)" })
    assert.ok(hit(res, 'C07-cors-reflect'))
  })

  test('PyJWT decode with algorithms= is not flagged; verify_signature False is', () => {
    const ok = scanFiles({ 'a.py': 'jwt.decode(t, key, algorithms=["HS256"])' })
    assert.equal(hit(ok, 'C01-jwt-decode'), undefined)
    const bad = scanFiles({ 'a.py': 'jwt.decode(t, options={"verify_signature": False})' })
    assert.ok(hit(bad, 'C01-py-jwt-noverify'))
  })

  test('PLACEHOLDER values are not reported by generic secret assignment', () => {
    const lines = [
      'const password = "changeme-please"',
      'const api_key = "your-api-key-here"',
      'const secret = "<insert-secret>"',
      'const token_value = "${TOKEN_VALUE}"',
      'const apiKey = "xxxxxxxxxxxx"',
      'const client_secret = "placeholder1"',
      'const db_password = "dummy-password"',
    ]
    const res = scanFiles({ 'app.js': lines.join('\n') })
    assert.equal(hit(res, 'C12-generic-assignment'), undefined, JSON.stringify(res.json.hits))
  })

  test('process.env / os.environ based secrets are not reported as hardcoded', () => {
    const res = scanFiles({ 'app.js': 'const apiKey = process.env.API_KEY', 'a.py': 'password = os.environ["DB_PASSWORD"]' })
    assert.equal(hit(res, 'C12-generic-assignment'), undefined)
    assert.equal(hit(res, 'C12-secret-fallback'), undefined)
  })

  test('hardcoded credential-like assignment is reported', () => {
    const res = scanFiles({ 'app.js': 'const api_key = "' + FAKE.generic + '"' })
    const h = hit(res, 'C12-generic-assignment')
    assert.ok(h)
    assert.equal(h.control, 'C12')
  })

  test('connection string with a placeholder password is skipped; real-looking one is reported', () => {
    const ph = scanFiles({ 'app.js': "const u = 'postgres://app:changeme@localhost/db'", 'b.js': "const u = 'postgres://app:${DB_PASS}@localhost/db'" })
    assert.equal(hit(ph, 'C12-conn-string-password'), undefined)
    const real = scanFiles({ 'app.js': "const u = 'postgres://app_user:" + FAKE.dbPw + "@db.internal:5432/app'" })
    assert.ok(hit(real, 'C12-conn-string-password'))
  })

  test('C12-secret-fallback: python os.getenv with a default', () => {
    const res = scanFiles({ 'a.py': 'k = os.getenv("API_KEY", "dev-key")' })
    assert.ok(hit(res, 'C12-secret-fallback'))
  })

  test('env file values: reported in .env, skipped in .env.example', () => {
    const real = scanFiles({ '.env': 'STRIPE_SECRET=' + FAKE.envVal + '\n' })
    assert.ok(hit(real, 'C12-env-file-value'))
    const ex = scanFiles({ '.env.example': 'STRIPE_SECRET=' + FAKE.envVal + '\n' })
    assert.equal(hit(ex, 'C12-env-file-value'), undefined)
  })

  test('AWS key in a .env file is reported (ANY rules apply to env files)', () => {
    const res = scanFiles({ '.env': 'AWS_ACCESS_KEY_ID=' + FAKE.aws + '\n' })
    assert.ok(hit(res, 'C12-aws-key'))
  })
})

describe('scan: comment-line skipping', () => {
  test('commented-out code is not reported for non-secret rules', () => {
    const res = scanFiles({
      'a.js': "// const h = crypto.createHash('md5')\n/* eval(x) */\n * eval(y)\n",
      'b.py': '# result = pickle.loads(data)\n',
      'c.yml': '# on: pull_request_target\n',
      '.github/workflows/w.yml': 'permissions: {}\n# on:\n#   pull_request_target:\njobs: {}\n',
      'm.sql': '-- ALTER TABLE t DISABLE ROW LEVEL SECURITY;\n',
      'd.php': '<?php\n# $x = unserialize($y);\n',
    })
    assert.deepEqual(rules(res), [])
  })

  test('uncommented line next to a comment is still reported', () => {
    const res = scanFiles({ 'a.js': '// safe note\neval(x)\n' })
    assert.equal(hit(res, 'C24-eval').line, 2)
  })

  test('secrets inside comments are still reported (and redacted)', () => {
    const res = scanFiles({ 'a.js': '// old key ' + FAKE.aws + '\n' })
    assert.ok(hit(res, 'C12-aws-key'))
    assert.ok(!res.stdout.includes(FAKE.aws))
  })

  test('"#" is not a comment marker in JS files', () => {
    const res = scanFiles({ 'a.js': '#x = eval(y)\n' })
    assert.ok(hit(res, 'C24-eval'))
  })
})

describe('scan: secret redaction', () => {
  const one = (name, v) => ({ [name]: 'const t = "' + v + '"' })
  const SECRET_CASES = [
    { rule: 'C12-aws-key', files: (v) => one('config.js', v), value: FAKE.aws },
    { rule: 'C12-stripe-live', files: (v) => one('config.js', v), value: FAKE.stripeLive },
    { rule: 'C12-stripe-test', files: (v) => one('config.js', v), value: FAKE.stripeTest },
    { rule: 'C12-github-token', files: (v) => one('ci.js', v), value: FAKE.github },
    { rule: 'C12-github-token', name: 'fine-grained PAT', files: (v) => one('ci.js', v), value: FAKE.githubPat },
    { rule: 'C12-slack-token', files: (v) => one('bot.js', v), value: FAKE.slack },
    { rule: 'C12-google-api-key', files: (v) => one('maps.js', v), value: FAKE.google },
    { rule: 'C12-sk-api-key', files: (v) => one('ai.js', v), value: FAKE.sk },
    { rule: 'C12-sk-api-key', name: 'anthropic style', files: (v) => one('ai.js', v), value: FAKE.skAnt },
    { rule: 'C12-jwt-literal', files: (v) => one('tok.js', v), value: FAKE.jwt },
    { rule: 'C12-conn-string-password', files: (v) => ({ 'db.js': "const u = 'postgres://app_user:" + v + "@db.internal:5432/app'" }), value: FAKE.dbPw },
    { rule: 'C12-conn-string-password', name: 'mongodb+srv', files: (v) => ({ 'db.js': "const u = 'mongodb+srv://app_user:" + v + "@cluster0.example.net/app'" }), value: FAKE.dbPw2 },
    { rule: 'C12-generic-assignment', files: (v) => ({ 'cfg.py': 'client_secret = "' + v + '"' }), value: FAKE.generic },
    { rule: 'C12-env-file-value', files: (v) => ({ '.env': 'STRIPE_SECRET=' + v + '\n' }), value: FAKE.envVal },
    { rule: 'C12-aws-key', name: 'in markdown doc', files: (v) => ({ 'README.md': 'key: ' + v }), value: FAKE.aws },
  ]
  for (const c of SECRET_CASES) {
    test(`${c.rule}${c.name ? ' (' + c.name + ')' : ''}: reported, value never in output`, () => {
      const res = scanFiles(c.files(c.value))
      const h = hit(res, c.rule)
      assert.ok(h, `expected ${c.rule}; got ${rules(res).join(', ')}`)
      assert.equal(h.control, 'C12')
      assert.ok(h.snippet.includes('…('), `snippet not redacted: ${h.snippet}`)
      assert.ok(!res.stdout.includes(c.value), 'full secret leaked into JSON output')
      assert.ok(!res.stdout.includes(c.value.slice(-12)), 'tail of the secret leaked into JSON output')
    })
  }

  test('redaction keeps only the first 4 chars and the length', () => {
    const res = scanFiles({ 'config.js': 'const k = "' + FAKE.aws + '"' })
    assert.equal(hit(res, 'C12-aws-key').snippet, 'const k = "AKIA…(20 chars)"')
  })

  test('--out file also never contains the secret', () => {
    const dir = makeFixture({ 'config.js': 'const k = "' + FAKE.stripeLive + '"' })
    const outDir = mkdtempSync(join(tmpdir(), 'sh-out-'))
    try {
      const out = join(outDir, 's.json')
      runScript(SCAN, dir, ['--out', out])
      assert.ok(!readFileSync(out, 'utf8').includes(FAKE.stripeLive))
    } finally { cleanup(dir); rmSync(outDir, { recursive: true, force: true }) }
  })

  test('human (non-JSON) output never contains the secret either', () => {
    const dir = makeFixture({ 'config.js': 'const k = "' + FAKE.stripeLive + '"' })
    try {
      const r = spawnSync(process.execPath, [SCAN, dir], { encoding: 'utf8' })
      assert.ok(r.stdout.includes('C12-stripe-live'))
      assert.ok(!r.stdout.includes(FAKE.stripeLive))
    } finally { cleanup(dir) }
  })

  test('provider keys from the secrets pack are redacted; Cloudflare .dev.vars is scanned', () => {
    const resend = 're_' + 'Ab12Cd34_' + 'FAKEFAKEFAKEFAKEFAKE'
    const res = scanFiles({ 'lib/mail.ts': 'const r = new Resend("' + resend + '")', '.dev.vars': 'OPENAI_KEY=' + FAKE.sk + '\n' })
    assert.ok(hit(res, 'C12-resend-key'), rules(res).join(','))
    assert.ok(!res.stdout.includes(resend))
    const devVars = res.json.hits.find(h => h.file === '.dev.vars')
    assert.ok(devVars, 'no hit in .dev.vars')
    assert.ok(!res.stdout.includes(FAKE.sk))
  })

  test('human output lists high signals first and never hides them behind the 40-line cap', () => {
    const files = {}
    for (let i = 0; i < 45; i++) files[`a${String(i).padStart(2, '0')}.js`] = "const c = { password: 'FakePassword" + i + "x' }"
    files['zz.js'] = 'const k = "' + FAKE.aws + '"'
    const dir = makeFixture(files)
    try {
      const r = spawnSync(process.execPath, [SCAN, dir, '--controls', 'C12'], { encoding: 'utf8' })
      const section = r.stdout.slice(r.stdout.indexOf('## C12'))
      const first = section.split('\n').find(l => l.startsWith('['))
      assert.match(first, /^\[high\] C12-aws-key/)
      assert.match(section, /more \(lower signal\) in signals\.json/)
    } finally { cleanup(dir) }
  })

  test('non-secret rule snippets redact DB connection string passwords (C18-superuser)', () => {
    const res = scanFiles({ 'db.js': "const pool = new Pool({ connectionString: 'postgres://postgres:" + FAKE.dbPw2 + "@db/app' })" })
    assert.ok(hit(res, 'C18-superuser'), rules(res).join(','))
    assert.ok(!res.stdout.includes(FAKE.dbPw2))
  })

  test('non-secret rule snippets redact URL passwords for any scheme (C08-http-url)', () => {
    const res = scanFiles({ 'app.js': 'const u = "http://admin:' + FAKE.urlPw + '@intranet.corp/x"' })
    assert.ok(hit(res, 'C08-http-url'), rules(res).join(','))
    assert.ok(!res.stdout.includes(FAKE.urlPw))
  })

  test('non-secret rule snippets redact embedded API keys (C23-ssrf line carrying a key)', () => {
    const res = scanFiles({ 'app.js': 'fetch(req.query.url, { headers: { k: "' + FAKE.stripeLive + '" } })' })
    assert.ok(hit(res, 'C23-ssrf'), rules(res).join(','))
    assert.ok(!res.stdout.includes(FAKE.stripeLive))
  })

  test('non-secret rule snippets keep placeholder URL passwords readable', () => {
    const res = scanFiles({ 'app.js': 'const u = "http://admin:changeme@intranet.corp/x"' })
    assert.ok(hit(res, 'C08-http-url').snippet.includes('changeme'))
  })

  test('snippet is truncated to 220 chars', () => {
    const res = scanFiles({ 'app.js': 'eval(x) // ' + 'a'.repeat(500) })
    assert.ok(hit(res, 'C24-eval').snippet.length <= 220)
  })

  test('lines longer than 2000 chars are ignored', () => {
    const res = scanFiles({ 'app.js': 'eval(x) // ' + 'a'.repeat(2100) })
    assert.equal(hit(res, 'C24-eval'), undefined)
  })
})

describe('scan: --controls filter', () => {
  const files = { 'app.js': "const h = crypto.createHash('md5')\neval(x)\n" }
  test('without the flag both controls are reported', () => {
    const res = scanFiles(files)
    assert.ok(hit(res, 'C01-fast-hash') && hit(res, 'C24-eval'))
  })
  test('--controls C24 limits hits to C24', () => {
    const res = scanFiles(files, ['--controls', 'C24'])
    assert.ok(res.json.hits.length > 0)
    assert.ok(res.json.hits.every(h => h.control === 'C24'))
  })
  test('--controls is case-insensitive, comma separated, trims spaces', () => {
    const res = scanFiles(files, ['--controls', 'c01, c24'])
    assert.ok(hit(res, 'C01-fast-hash') && hit(res, 'C24-eval'))
  })
  test('--controls limits presence indicators too', () => {
    const res = scanFiles({ 'app.js': "const bcrypt = require('bcrypt')\nconst { z } = require('zod')\n" }, ['--controls', 'C01'])
    assert.ok(res.json.presence.C01.count >= 1)
    assert.equal(res.json.presence.C03.count, 0)
  })
  test('--controls without C17 skips dependency checks; with only C17 skips code rules', () => {
    const f = { 'package.json': JSON.stringify({ dependencies: { lodash: '4.17.0' } }), 'app.js': 'eval(x)' }
    const noDeps = scanFiles(f, ['--controls', 'C03'])
    assert.equal(noDeps.json.dependencies.length, 0)
    const onlyDeps = scanFiles(f, ['--controls', 'C17'])
    assert.equal(onlyDeps.json.hits.length, 0)
    assert.equal(onlyDeps.json.dependencies.length, 1)
  })
  test('C05 multi-line template check respects --controls', () => {
    const f = { 'app.js': 'res.send(' + BT + '\n<div>${name}</div>\n' + BT + ')' }
    assert.ok(hit(scanFiles(f, ['--controls', 'C05']), 'C05-html-template-interp'))
    assert.equal(hit(scanFiles(f, ['--controls', 'C01']), 'C05-html-template-interp'), undefined)
  })
})

describe('scan: walk and file selection', () => {
  test('skips node_modules, .git, dist, build and other SKIP_DIRS', () => {
    const f = {}
    for (const d of ['node_modules/p', '.git', 'dist', 'build', '.next', 'vendor', 'venv', '__pycache__']) f[`${d}/x.js`] = 'eval(x)'
    f['src/ok.js'] = 'const a = 1'
    const res = scanFiles(f)
    assert.deepEqual(rules(res), [])
    assert.equal(res.json.files_scanned, 1)
  })

  test('test paths are skipped by default and tagged in_test with --include-tests', () => {
    const f = { 'src/app.test.js': 'eval(x)', 'tests/a.js': 'eval(y)', '__tests__/b.js': 'eval(z)' }
    assert.equal(scanFiles(f).json.hits.length, 0)
    const inc = scanFiles(f, ['--include-tests'])
    assert.equal(inc.json.hits.length, 3)
    assert.ok(inc.json.hits.every(h => h.in_test === true))
  })

  test('lockfiles are not scanned', () => {
    const res = scanFiles({ 'package-lock.json': '{"x":"' + FAKE.aws + '"}', 'yarn.lock': FAKE.aws })
    assert.deepEqual(rules(res), [])
  })

  test("the skill's own files (skills/security-hardening/) are skipped", () => {
    const res = scanFiles({ 'skills/security-hardening/scripts/x.js': 'eval(x)', 'other/x.js': 'eval(x)' })
    assert.equal(res.json.hits.length, 1)
    assert.equal(res.json.hits[0].file, 'other/x.js')
  })

  test('markdown and text docs only get secret rules', () => {
    const res = scanFiles({ 'README.md': 'run eval(x) and key ' + FAKE.aws, 'notes.txt': 'password = "' + FAKE.generic + '"' })
    assert.deepEqual(rules(res).sort(), ['C12-aws-key', 'C12-generic-assignment'])
  })

  test('rules respect file extensions (JS-only rule ignores .py, Python rule ignores .js)', () => {
    const res = scanFiles({ 'a.py': 'x = Math.random()', 'b.js': 'x = random.randint(1, 2)' })
    assert.equal(hit(res, 'C26-math-random'), undefined)
    assert.equal(hit(res, 'C26-py-random'), undefined)
  })

  test('workflow-only rules apply only to CI files', () => {
    const res = scanFiles({ 'notes.yml': 'on:\n  pull_request_target:\n' })
    assert.equal(hit(res, 'C20-pull-request-target'), undefined)
  })

  test('files containing a NUL byte are skipped', () => {
    const res = scanFiles({ 'a.js': 'eval(x)\u0000' })
    assert.deepEqual(rules(res), [])
  })

  test('empty target directory yields an empty, well-formed result', () => {
    const res = scanFiles({})
    assert.equal(res.json.files_scanned, 0)
    assert.deepEqual(res.json.hits, [])
    assert.deepEqual(res.json.dependencies, [])
  })

  test('per-rule cap of 200 hits', () => {
    const res = scanFiles({ 'a.js': 'eval(x)\n'.repeat(250) })
    assert.equal(res.json.hits.filter(h => matches(h, 'C24-eval')).length, 200)
  })
})

describe('scan: dependencies (C17)', () => {
  const pkg = (deps, dev = {}) => JSON.stringify({ name: 'x', dependencies: deps, devDependencies: dev })
  const dep = (res, name, kind) => res.json.dependencies.find(d => d.package === name && (!kind || d.kind === kind))

  test('known-vulnerable pinned npm versions are flagged with fixed_in and prod flag', () => {
    const res = scanFiles({ 'package.json': pkg({ jsonwebtoken: '8.5.1', express: '^4.17.1', lodash: '4.17.20' }, { moment: '2.29.0' }) })
    const jwt = dep(res, 'jsonwebtoken', 'known-vulnerable')
    assert.equal(jwt.fixed_in, '9.0.0')
    assert.equal(jwt.spec, '8.5.1')
    assert.equal(jwt.prod, true)
    assert.equal(jwt.file, 'package.json')
    assert.equal(dep(res, 'express', 'known-vulnerable').fixed_in, '4.20.0')
    assert.equal(dep(res, 'lodash', 'known-vulnerable').fixed_in, '4.17.21')
    assert.equal(dep(res, 'moment', 'known-vulnerable').prod, false)
  })

  test('patched versions are not flagged', () => {
    const res = scanFiles({ 'package.json': pkg({ jsonwebtoken: '9.0.2', lodash: '^4.17.21', express: '4.21.0', axios: '1.12.0' }) })
    // C17 only: the fixture imports nothing, so C33 reports these as unused (covered in exposure.test.mjs)
    assert.deepEqual(res.json.dependencies.filter(d => d.kind !== 'unused-dependency'), [])
  })

  test('major-scoped rules: Next 14.2.0 is vulnerable, 14.2.25 is not; 15.x gets a verify note', () => {
    const vuln = scanFiles({ 'package.json': pkg({ next: '14.2.0' }) })
    assert.equal(dep(vuln, 'next', 'known-vulnerable').fixed_in, '14.2.25')
    const fixed = scanFiles({ 'package.json': pkg({ next: '14.2.25' }) })
    assert.deepEqual(fixed.json.dependencies, [])
    const v15 = scanFiles({ 'package.json': pkg({ next: '15.3.0' }) })
    assert.equal(v15.json.dependencies.length, 1)
    assert.equal(v15.json.dependencies[0].kind, 'verify')
  })

  test('deprecated packages are flagged regardless of version', () => {
    const res = scanFiles({ 'package.json': pkg({ request: '^2.88.2', csurf: '1.11.0' }) })
    assert.ok(dep(res, 'request', 'deprecated'))
    assert.ok(dep(res, 'csurf', 'deprecated'))
  })

  test('nested package.json is analysed and reported with its relative path', () => {
    const res = scanFiles({ 'apps/web/package.json': pkg({ axios: '1.6.0' }) })
    assert.equal(dep(res, 'axios', 'known-vulnerable').file, 'apps/web/package.json')
  })

  test('invalid package.json is ignored without crashing', () => {
    const res = scanFiles({ 'package.json': '{ not json' })
    assert.equal(res.status, 0)
    assert.deepEqual(res.json.dependencies, [])
  })

  test('non-registry source on a known package with a version is flagged', () => {
    const res = scanFiles({ 'package.json': pkg({ express: 'git+https://github.com/expressjs/express.git#4.17.1' }) })
    assert.ok(dep(res, 'express', 'non-registry-source'))
  })

  test('PyPI pinned known-vulnerable versions are flagged (name matched case-insensitively)', () => {
    const res = scanFiles({ 'requirements.txt': 'Django==4.2.0\nrequests==2.31.0\nPyJWT==2.3.0\nPyYAML==5.3\nflask==3.0.0\n' })
    const by = Object.fromEntries(res.json.dependencies.filter(d => d.kind === 'known-vulnerable').map(d => [d.package, d]))
    assert.equal(by.django.fixed_in, '4.2.17')
    assert.equal(by.requests.fixed_in, '2.32.4')
    assert.equal(by.pyjwt.fixed_in, '2.4.0')
    assert.equal(by.pyyaml.fixed_in, '5.4')
    assert.equal(by.flask, undefined)
    assert.equal(by.django.file, 'requirements.txt')
    assert.equal(by.django.prod, true)
  })

  test('PyPI: patched versions and other Django majors are not flagged', () => {
    const res = scanFiles({ 'requirements.txt': 'django==5.0.0\nrequests==2.32.4\njinja2==3.1.6\n' })
    assert.deepEqual(res.json.dependencies, [])
  })

  test('PyPI: extras syntax is handled', () => {
    const res = scanFiles({ 'requirements.txt': 'requests[security]==2.30.0\n' })
    assert.ok(dep(res, 'requests', 'known-vulnerable'))
  })

  test('requirements without == pins are reported as unpinned', () => {
    const res = scanFiles({ 'requirements.txt': 'flask\nrequests>=2\n' })
    const d = dep(res, '(all)', 'unpinned')
    assert.ok(d)
    assert.equal(d.spec, 'unpinned')
  })
})

describe('scan: presence indicators', () => {
  test('C01 / C05 / C15 presence counts files and records file:line examples', () => {
    const res = scanFiles({
      'auth.js': "const x = 1\nconst bcrypt = require('bcrypt')\n",
      'view.js': 'const clean = DOMPurify.sanitize(html)\n',
      'server.js': 'app.use(helmet())\n',
    })
    const p = res.json.presence
    assert.equal(p.C01.count, 1)
    assert.deepEqual(p.C01.examples, ['auth.js:2'])
    assert.equal(p.C05.count, 1)
    assert.deepEqual(p.C05.examples, ['view.js:1'])
    assert.equal(p.C15.count, 1)
    assert.equal(p.C09.count, 0)
    assert.deepEqual(p.C09.examples, [])
  })

  test('presence counts one per file, examples capped at 6', () => {
    const f = {}
    for (let i = 0; i < 9; i++) f[`f${i}.js`] = 'bcrypt.hash(a, 12)\nbcrypt.hash(b, 12)\n'
    const p = scanFiles(f).json.presence
    assert.equal(p.C01.count, 9)
    assert.equal(p.C01.examples.length, 6)
  })

  test('presence ignores markdown docs', () => {
    const res = scanFiles({ 'README.md': 'we use bcrypt and helmet' })
    assert.equal(res.json.presence.C01.count, 0)
    assert.equal(res.json.presence.C15.count, 0)
  })

  test('C04 presence recognises Prisma tagged templates', () => {
    const res = scanFiles({ 'a.js': 'await prisma.$queryRaw' + BT + 'SELECT 1' + BT })
    assert.equal(res.json.presence.C04.count, 1)
  })

  test('C17 presence from dependabot config; C20 from CI config', () => {
    const res = scanFiles({ '.github/dependabot.yml': 'version: 2\nupdates: []\n', '.github/workflows/ci.yml': 'permissions: {}\njobs:\n  a:\n    steps:\n      - run: npm audit\n' })
    assert.ok(res.json.presence.C17.count >= 1)
    assert.ok(res.json.presence.C20.count >= 1)
  })
})
