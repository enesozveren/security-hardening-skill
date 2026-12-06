#!/usr/bin/env node
// security-hardening · inventory.mjs
// Maps a repository's stacks, entry points, surfaces (GraphQL, WebSocket, queues, AI, IaC, mobile, desktop, native)
// and security-relevant configuration, and gives an applicability signal for each of the 37 controls.
// Usage: node inventory.mjs <target> [--out inventory.json] [--json]
// Output is a map for the assessor, not a verdict: regex detection can miss dynamic routes.
import { writeFileSync } from 'node:fs'
import { walk, readText, gitInfo, lineOf, parseArgs, isTestPath, basename, SCRIPT_VERSION } from './lib/files.mjs'
import { detectSurfaces } from './lib/surfaces.mjs'
import { detectSpring, detectAspNet, detectRails, detectRust, detectGo, detectElectronIpc } from './lib/entrypoints.mjs'

const args = parseArgs(process.argv.slice(2))
const root = args._[0]
if (!root) { console.error('usage: node inventory.mjs <target> [--out file] [--json]'); process.exit(2) }

const files = walk(root)
const git = gitInfo(root)
const tracked = new Set(git.tracked || [])

// ---------- stacks, frameworks, manifests ----------
const FRAMEWORK_DEPS = {
  next: 'nextjs', react: 'react', vue: 'vue', nuxt: 'nuxt', svelte: 'svelte', '@sveltejs/kit': 'sveltekit', astro: 'astro',
  express: 'express', fastify: 'fastify', '@nestjs/core': 'nestjs', koa: 'koa', hono: 'hono', '@hapi/hapi': 'hapi', '@remix-run/node': 'remix',
  prisma: 'prisma', '@prisma/client': 'prisma', 'drizzle-orm': 'drizzle', mongoose: 'mongoose', sequelize: 'sequelize', typeorm: 'typeorm', knex: 'knex',
  pg: 'postgres', mysql2: 'mysql', mysql: 'mysql', mongodb: 'mongodb', redis: 'redis', ioredis: 'redis', '@supabase/supabase-js': 'supabase', firebase: 'firebase', 'firebase-admin': 'firebase',
  'next-auth': 'next-auth', '@auth/core': 'authjs', lucia: 'lucia', '@clerk/nextjs': 'clerk', passport: 'passport', jsonwebtoken: 'jsonwebtoken', jose: 'jose',
  'express-session': 'express-session', helmet: 'helmet', cors: 'cors', 'express-rate-limit': 'express-rate-limit', '@nestjs/throttler': 'nestjs-throttler',
  '@upstash/ratelimit': 'upstash-ratelimit', zod: 'zod', joi: 'joi', yup: 'yup', 'class-validator': 'class-validator', multer: 'multer',
  bcrypt: 'bcrypt', bcryptjs: 'bcrypt', argon2: 'argon2', '@node-rs/argon2': 'argon2', 'isomorphic-dompurify': 'dompurify', dompurify: 'dompurify', 'sanitize-html': 'sanitize-html',
  pino: 'pino', winston: 'winston', 'csrf-csrf': 'csrf-csrf', csurf: 'csurf', graphql: 'graphql', '@apollo/server': 'apollo', stripe: 'stripe', openai: 'openai', '@anthropic-ai/sdk': 'anthropic',
}
const PY_DEPS = { django: 'django', djangorestframework: 'drf', fastapi: 'fastapi', flask: 'flask', sqlalchemy: 'sqlalchemy', pydantic: 'pydantic', celery: 'celery', 'django-cors-headers': 'django-cors-headers', 'flask-cors': 'flask-cors', slowapi: 'slowapi', 'django-ratelimit': 'django-ratelimit', 'django-axes': 'django-axes', 'django-csp': 'django-csp', 'flask-talisman': 'flask-talisman', 'flask-limiter': 'flask-limiter', bcrypt: 'bcrypt', 'argon2-cffi': 'argon2', psycopg2: 'postgres', 'psycopg2-binary': 'postgres', psycopg: 'postgres', pymongo: 'mongodb' }

const stacks = new Set(), frameworks = new Set(), manifests = [], lockfiles = [], dependencies = []
const LOCKS = { 'package-lock.json': 'npm', 'npm-shrinkwrap.json': 'npm', 'pnpm-lock.yaml': 'pnpm', 'yarn.lock': 'yarn', 'bun.lockb': 'bun', 'bun.lock': 'bun', 'poetry.lock': 'poetry', 'uv.lock': 'uv', 'Pipfile.lock': 'pipenv', 'composer.lock': 'composer', 'go.sum': 'go', 'Cargo.lock': 'cargo', 'Gemfile.lock': 'bundler' }

for (const f of files) {
  const name = basename(f)
  if (LOCKS[name]) lockfiles.push({ path: f, manager: LOCKS[name] })
  if (name === 'package.json') {
    let pkg; try { pkg = JSON.parse(readText(root, f)) } catch { continue }
    stacks.add('node'); manifests.push({ path: f, type: 'npm', name: pkg.name || null })
    for (const [section, prod] of [['dependencies', true], ['devDependencies', false], ['optionalDependencies', true], ['peerDependencies', true]]) {
      for (const [dep, version] of Object.entries(pkg[section] || {})) {
        dependencies.push({ manifest: f, name: dep, version: String(version), prod })
        if (FRAMEWORK_DEPS[dep]) frameworks.add(FRAMEWORK_DEPS[dep])
      }
    }
    if (pkg.scripts) for (const s of ['preinstall', 'install', 'postinstall', 'prepare']) if (pkg.scripts[s]) manifests[manifests.length - 1][`script_${s}`] = pkg.scripts[s]
  } else if (/^requirements.*\.txt$/i.test(name) || name === 'pyproject.toml' || name === 'Pipfile' || name === 'setup.py') {
    stacks.add('python'); manifests.push({ path: f, type: 'python' })
    const text = readText(root, f).toLowerCase()
    for (const [dep, fw] of Object.entries(PY_DEPS)) if (new RegExp(`(^|[\\s"'\\[])${dep.replace(/[-]/g, '[-_]')}\\s*([=<>~!]|$|["'\\]])`, 'm').test(text)) frameworks.add(fw)
    for (const m of text.matchAll(/^([a-z0-9_.-]+)\s*==\s*([0-9][^\s;#]*)/gm)) dependencies.push({ manifest: f, name: m[1], version: m[2], prod: true })
  } else if (name === 'composer.json') {
    stacks.add('php'); manifests.push({ path: f, type: 'composer' })
    let c; try { c = JSON.parse(readText(root, f)) } catch { continue }
    for (const [dep, version] of Object.entries({ ...(c.require || {}) })) { dependencies.push({ manifest: f, name: dep, version: String(version), prod: true }); if (dep === 'laravel/framework') frameworks.add('laravel'); if (dep === 'symfony/framework-bundle') frameworks.add('symfony') }
  } else if (name === 'go.mod') { stacks.add('go'); manifests.push({ path: f, type: 'go' }) }
  else if (name === 'Gemfile') { stacks.add('ruby'); manifests.push({ path: f, type: 'ruby' }) }
  else if (name === 'Cargo.toml') { stacks.add('rust'); manifests.push({ path: f, type: 'cargo' }) }
  else if (name === 'pom.xml' || /^build\.gradle(\.kts)?$/.test(name)) { stacks.add('jvm'); manifests.push({ path: f, type: 'jvm' }) }
}
if (files.some(f => /(^|\/)manage\.py$/.test(f))) frameworks.add('django')
if (files.some(f => /(^|\/)artisan$/.test(f)) || files.some(f => /(^|\/)routes\/web\.php$/.test(f))) { stacks.add('php'); frameworks.add('laravel') }

// ---------- entry points ----------
const entryPoints = [], mounts = []
const entryFlags = {} // cross-file facts collected by the stack detectors (method security enabled, fallback policy, ...)
const METHOD_RE = 'get|post|put|patch|delete|all|options|head'
const STATE = new Set(['POST', 'PUT', 'PATCH', 'DELETE', 'ALL', 'ANY', 'ACTION'])
const CLIENT_IDS = new Set(['axios', 'http', 'https', 'request', 'superagent', 'client', 'apiClient', 'api_client', 'ky', 'got', '$http', 'cy', 'supertest', 'agent', 'fetcher', 'instance', 'mock', 'nock', 'msw', 'rest', 'graphql', 'map', 'params', 'searchParams', 'headers', 'cookies', 'cache', 'store', 'redis', 'localStorage', 'sessionStorage', 'formData', 'url', 'query', 'res', 'response', 'Reflect', 'self', 'window', 'document', 'process', 'env', 'config', 'settings', 'os', 'dict', 'kwargs', 'data', 'result', 'obj', 'json', 'session', 'request.args', 'request.form'])

const SIG = {
  auth: /\b(auth\(\)|await auth\b|getServerSession|getSession\(|getCurrentUser|currentUser\(|requireAuth|requireUser|requireLogin|isAuthenticated|ensureAuth|ensureLoggedIn|authenticate\b|authenticated\b|verifyToken\(|verifyJwt\(|passport\.authenticate|withAuth|protect\b|@UseGuards|AuthGuard|login_required|LoginRequiredMixin|IsAuthenticated|permission_classes|Depends\(\s*get_current|Depends\(\s*require_\w+|Depends\(\s*\w*(auth|user|staff|admin|login)\w*\s*\)|current_user|middleware\(\s*['"](auth|verified)|auth:sanctum|auth:api|session\.user|session\?\.user|req\.user|request\.user|getAuth\(|supabase\.auth\.getUser|clerkClient|getToken\()/,
  role: /(\.role\s*(===|!==|==|!=)|\brole\s*(===|!==|==|!=|in\b)|['"]role['"]\s*\]\s*(===|==)|\b(isAdmin|is_admin|is_staff|is_superuser|hasRole|hasPermission|checkPermission|can\(|authorize\(|@Roles|RolesGuard|has_perm|Gate::|->can\(|policy|requireRole|requireAdmin|adminOnly|IsAdminUser|permission_required|user_passes_test|require_staff|require_admin|require_role)\b)/,
  validation: /(\b\w+\s*:\s*[A-Z]\w*(In|Create|Update|Body|Schema|Request|Payload|Input|Model)\b|Annotated\[|Query\(|Path\(|z\.object|z\.string|\.parse\(|\.safeParse\(|\.parseAsync\(|Joi\.|yup\.|valibot|\bv\.object|class-validator|ValidationPipe|@Body\(\)\s+\w+\s*:\s*\w+Dto|BaseModel|serializer|Serializer\(|->validate\(|validated\(\)|FormRequest|validateRequest|validate\(|ajv|schema\s*:)/,
  rate_limit: /(rateLimit|rate-limit|RateLimit|limiter|Limiter|throttle|Throttle|slowapi|ratelimit|@Throttle)/,
  upload: /(multer|upload\.(single|array|fields|any)|as File\b|instanceof File|busboy|formidable|UploadFile|request\.FILES|->file\(|hasFile\(|multipart)/,
  csrf: /(csrf|xsrf|sec-fetch-site|Sec-Fetch-Site|assertSameOrigin|sameOrigin|verifyOrigin|checkOrigin)/i,
  ownership: /(userId\s*:\s*(session|user|req\.user|ctx)|\{\s*id\s*,\s*(userId|ownerId|authorId|tenantId)\s*\}|["`]?userId["`]?\s*=\s*(\$\{|\$\d|\?)|user_id\s*=\s*(\$\d|\?|:user|%s|request\.user)|owner\s*=\s*request\.user|ownerId|tenantId\s*:\s*(session|user|req)|\.user_id\s*(===|!==|==|!=)|authorId\s*:\s*(session|user)|->user\(\)->|where\(\s*['"]user_id['"]|filter\(\s*owner|isOwner|AND\s+user_id\s*=|\.eq\(\s*['"](user_id|owner_id|author_id|tenant_id|org_id|created_by)['"]|\beq\(\s*\w+\.(userId|ownerId|authorId|tenantId|orgId|createdBy|user_id|owner_id|author_id)\b)/i,
}
const ID_IN_PATH = /(:\w*id\b|\[\w*id\]|\{\w*id\}|<(int:|uuid:|str:)?\w*id>|:\w+|\[\w+\]|\{\w+\})/i
const ID_IN_CODE = /(function\s+\w+\s*\(\s*\w*[iI]d\b|params\.\w*[iI]d\b|params\[['"]\w*id['"]\]|req\.params\.\w+|searchParams\.get\(\s*['"]\w*[iI]d['"]\)|body\.\w*[iI]d\b|query\.\w*[iI]d\b|\$request->(input|get|route)\(\s*['"]\w*id['"]|kwargs\[['"]\w*pk['"]\]|\bpk\b)/

function windowSignals(lines, start, end) {
  const chunk = lines.slice(start, end).join('\n')
  const s = {}
  for (const [k, re] of Object.entries(SIG)) s[k] = re.test(chunk)
  s.id_in_code = ID_IN_CODE.test(chunk)
  return s
}

function nextRoutePath(rel) {
  const m = rel.match(/(^|\/)(src\/)?app\/(.*)\/route\.(t|j)sx?$/) || rel.match(/(^|\/)(src\/)?app\/route\.(t|j)sx?$/)
  if (!m) return null
  const inner = m[3] || ''
  return '/' + inner.split('/').filter(seg => seg && !/^\(.*\)$/.test(seg) && !seg.startsWith('@')).join('/')
}
function pagesApiPath(rel) {
  const m = rel.match(/(^|\/)(src\/)?pages\/(api\/.*)\.(t|j)sx?$/)
  return m ? '/' + m[3].replace(/\/index$/, '') : null
}

for (const rel of files) {
  if (isTestPath(rel)) continue
  const text = readText(root, rel)
  if (!text) continue
  const lines = text.split('\n')
  const ext = rel.slice(rel.lastIndexOf('.')).toLowerCase()
  const isJs = ['.js', '.mjs', '.cjs', '.ts', '.mts', '.cts', '.jsx', '.tsx'].includes(ext)
  const fileEntries = []
  const push = (e) => {
    e.state_changing = String(e.method).toUpperCase().split('|').some(x => STATE.has(x))
    entryPoints.push(e)
    fileEntries.push(e)
  }
  // Signals are computed per entry over [its line, next entry's line) so neighbours do not bleed in.
  // Router-level guards (router.use(requireAuth), @UseGuards on the class, Route groups) apply to later routes.
  const finalizeFile = () => {
    fileEntries.sort((a, b) => a.line - b.line)
    const guardLines = []
    for (const m of text.matchAll(/\b(router|app|r|api|server|fastify)\.(use|addHook)\(\s*(['"`][^'"`]*['"`]\s*,\s*)?([^)]*)\)/g)) if (SIG.auth.test(m[4]) || /auth|guard|protect|session|jwt|login/i.test(m[4])) guardLines.push(lineOf(text, m.index))
    // @UseGuards anywhere in the decorator stack directly above the class (other decorators may sit in between).
    const classGuard = /@UseGuards\([^)]*\)\s*(@\w+(\([^)]*\))?\s*)*(export\s+)?(default\s+)?(abstract\s+)?class\b/.test(text) || /APP_GUARD/.test(text)
    fileEntries.forEach((e, i) => {
      // _gstart: entry owns the annotation block above its line; _single: window is the entry's own line (see lib/entrypoints.mjs)
      const start = Math.max(0, (e._gstart || e.line) - 1)
      const nxt = e._gstart ? fileEntries.slice(i + 1).find(x => x.line !== e.line) : fileEntries[i + 1]
      let end = Math.min(lines.length, nxt ? Math.max(start + 1, (nxt._gstart || nxt.line) - 1) : start + 80)
      if (e._single) end = Math.min(end, start + 1)
      // A router-level guard registered after this route applies to later routes only: stop the window before it.
      const nextGuard = guardLines.find(l => l > e.line)
      if (nextGuard !== undefined) end = Math.min(end, Math.max(start + 1, nextGuard - 1))
      e.signals = windowSignals(lines, start, end)
      e.signals.id_params = (!String(e.path).startsWith('action:') && ID_IN_PATH.test(e.full_path || e.path || '')) || e.signals.id_in_code
      delete e.signals.id_in_code
      if (!e.signals.auth && (guardLines.some(l => l < e.line) || classGuard)) { e.signals.auth = true; e.auth_source = 'router-level guard' }
      if (e._hint) { // explicit hint from an annotation / filter / middleware: wins over the window heuristics
        const h = e._hint
        if (h.auth === true) { e.signals.auth = true; e.auth_source = h.source } else if (h.auth === false) { e.signals.auth = false; delete e.auth_source; if (h.note) e.auth_note = h.note }
        if (h.role) e.signals.role = true
      }
      delete e._hint; delete e._gstart; delete e._single
    })
  }

  const ctx = { rel, text, push, files, read: (r) => readText(root, r), flags: entryFlags, addStack: (x) => stacks.add(x), addFramework: (x) => frameworks.add(x) }
  ;(() => {
  // Next.js App Router route handlers
  const np = isJs && nextRoutePath(rel)
  if (np) {
    for (const m of text.matchAll(/export\s+(async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b|export\s+const\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s*=/g))
      push({ kind: 'next-route-handler', method: m[2] || m[3], path: np, file: rel, line: lineOf(text, m.index) })
    return
  }
  // Next.js Pages API
  const pp = isJs && pagesApiPath(rel)
  if (pp) {
    const m = text.match(/export\s+default/)
    const methods = [...new Set([...text.matchAll(/req\.method\s*(===|==|!==|!=)\s*['"](\w+)['"]/g)].map(x => x[2]))]
    push({ kind: 'next-pages-api', method: methods.length ? methods.join('|') : 'ALL', path: pp, file: rel, line: m ? lineOf(text, m.index) : 1 })
    entryPoints[entryPoints.length - 1].state_changing = methods.length === 0 || methods.some(x => STATE.has(x.toUpperCase()))
    return
  }
  // Server Actions
  if (isJs && /^\s*(\/\/[^\n]*\n|\/\*[\s\S]*?\*\/\s*)*\s*['"]use server['"]/.test(text)) {
    for (const m of text.matchAll(/export\s+(async\s+)?function\s+(\w+)|export\s+const\s+(\w+)\s*=\s*async/g))
      push({ kind: 'server-action', method: 'ACTION', path: `action:${m[2] || m[3]}`, file: rel, line: lineOf(text, m.index) })
    return
  }
  if (isJs && /['"]use server['"]/.test(text) && !/^\s*['"]use client['"]/.test(text)) {
    for (const m of text.matchAll(/['"]use server['"]/g)) push({ kind: 'server-action-inline', method: 'ACTION', path: 'action:inline', file: rel, line: lineOf(text, m.index) })
  }
  // Electron IPC channels (main process)
  if (isJs) detectElectronIpc(ctx)
  // Express / Koa / Hono / Fastify style
  if (isJs && /(require\(\s*['"](express|koa|@koa\/router|koa-router|fastify|hono|restify|polka|@hapi\/hapi)['"]\s*\)|from\s+['"](express|koa|@koa\/router|koa-router|fastify|hono|hono\/[\w-]+|restify|polka)['"]|\bRouter\(\)|express\.Router|new Hono|FastifyInstance|FastifyPluginAsync)/.test(text)) {
    const re = new RegExp(`\\b([A-Za-z_$][\\w$]*)\\.(${METHOD_RE})\\(\\s*(['"\`])(\\/[^'"\`]*)\\3`, 'g')
    for (const m of text.matchAll(re)) {
      if (CLIENT_IDS.has(m[1])) continue
      push({ kind: 'http-route', method: m[2].toUpperCase(), path: m[4], router: m[1], file: rel, line: lineOf(text, m.index) })
    }
    for (const m of text.matchAll(/\.route\(\s*\{[^}]*?method\s*:\s*\[?\s*['"](\w+)['"][^}]*?url\s*:\s*['"]([^'"]+)['"]/gs))
      push({ kind: 'http-route', method: m[1].toUpperCase(), path: m[2], file: rel, line: lineOf(text, m.index) })
    for (const m of text.matchAll(/\b([A-Za-z_$][\w$]*)\.(use|register)\(\s*(['"`])(\/[^'"`]*)\3\s*,\s*([^)]*)\)/g))
      mounts.push({ file: rel, line: lineOf(text, m.index), prefix: m[4], handlers: m[5].trim().slice(0, 120) })
    for (const m of text.matchAll(/\b(app|server|router)\.use\(\s*([A-Za-z_$][\w$.]*(\([^)]*\))?)\s*\)/g))
      mounts.push({ file: rel, line: lineOf(text, m.index), prefix: '*', handlers: m[2] })
  }
  // NestJS
  if (isJs && /@Controller\(/.test(text)) {
    const prefix = (text.match(/@Controller\(\s*['"`]?([^'"`)]*)['"`]?\s*\)/) || [])[1] || ''
    for (const m of text.matchAll(/@(Get|Post|Put|Patch|Delete|All)\(\s*(['"`]([^'"`]*)['"`])?\s*\)/g))
      push({ kind: 'nest-controller', method: m[1].toUpperCase(), path: ('/' + [prefix, m[3] || ''].filter(Boolean).join('/')).replace(/\/+/g, '/'), file: rel, line: lineOf(text, m.index) })
  }
  // Python: Flask / FastAPI
  if (ext === '.py') {
    for (const m of text.matchAll(/@([\w.]+)\.(route|get|post|put|patch|delete|api_route)\(\s*['"]([^'"]*)['"]([^)]*)\)/g)) {
      let method = m[2].toUpperCase()
      if (method === 'ROUTE' || method === 'API_ROUTE') { const ms = (m[4].match(/methods\s*=\s*\[([^\]]*)\]/) || [])[1]; method = ms ? ms.replace(/['"\s]/g, '').toUpperCase().replace(/,/g, '|') : 'GET' }
      push({ kind: 'python-route', method, path: m[3], file: rel, line: lineOf(text, m.index) })
      entryPoints[entryPoints.length - 1].state_changing = method.split('|').some(x => STATE.has(x))
    }
    if (/(^|\/)urls\.py$/.test(rel)) for (const m of text.matchAll(/\b(re_)?path\(\s*r?['"]([^'"]*)['"]\s*,\s*([\w.]+(\.as_view\(\))?|include\([^)]*\))/g))
      push({ kind: 'django-url', method: 'ANY', path: '/' + m[2], view: m[3], file: rel, line: lineOf(text, m.index) })
    if (/router\.register\(/.test(text)) for (const m of text.matchAll(/router\.register\(\s*r?['"]([^'"]*)['"]\s*,\s*([\w.]+)/g))
      push({ kind: 'drf-viewset', method: 'ANY', path: '/' + m[1], view: m[2], file: rel, line: lineOf(text, m.index) })
  }
  // Laravel
  if (ext === '.php' && /Route::/.test(text)) {
    for (const m of text.matchAll(/Route::(get|post|put|patch|delete|any|match|resource|apiResource)\(\s*(\[[^\]]*\]\s*,\s*)?['"]([^'"]+)['"]/g))
      push({ kind: 'laravel-route', method: m[1].toUpperCase().replace('APIRESOURCE', 'RESOURCE'), path: '/' + m[3].replace(/^\//, ''), file: rel, line: lineOf(text, m.index) })
    for (const m of text.matchAll(/->middleware\(\s*(\[[^\]]*\]|['"][^'"]+['"])\s*\)/g)) mounts.push({ file: rel, line: lineOf(text, m.index), prefix: 'group', handlers: m[1] })
  }
  // Go (net/http, chi, gorilla, gin, echo, fiber)
  if (ext === '.go') detectGo(ctx)
  // Java / Kotlin Spring
  if (ext === '.java' || ext === '.kt') detectSpring(ctx)
  // C# ASP.NET Core
  if (ext === '.cs') detectAspNet(ctx)
  // Ruby on Rails routes
  if (ext === '.rb') detectRails(ctx)
  // Rust: axum / actix-web / rocket
  if (ext === '.rs') detectRust(ctx)
  })()
  finalizeFile()
}
for (const e of entryPoints) if (['ANY', 'RESOURCE', 'MATCH'].includes(String(e.method).toUpperCase())) e.state_changing = true
for (const e of entryPoints) {
  if (e.kind === 'spring-route' && e.auth_source && !entryFlags.springMethodSecurity) e.auth_warning = 'no @EnableMethodSecurity / @EnableGlobalMethodSecurity found: method annotations are inert without it (check SecurityFilterChain rules)'
  if (e.kind === 'aspnet-route' && !e.signals.auth && entryFlags.aspnetFallbackPolicy) e.auth_note = e.auth_note || 'a FallbackPolicy exists in the repo: routes without [Authorize] may still require authentication'
}

// Resolve Express-style mount prefixes: app.use('/admin', [middleware...], adminRouter) where adminRouter = require('./routes/admin')
{
  const fileSet = new Set(files)
  const resolveModule = (fromFile, spec) => {
    const base = fromFile.includes('/') ? fromFile.slice(0, fromFile.lastIndexOf('/')) : ''
    const parts = (base ? base.split('/') : [])
    for (const seg of spec.split('/')) { if (seg === '.' || seg === '') continue; if (seg === '..') parts.pop(); else parts.push(seg) }
    const p = parts.join('/')
    for (const c of [p, `${p}.js`, `${p}.ts`, `${p}.mjs`, `${p}.cjs`, `${p}/index.js`, `${p}/index.ts`]) if (fileSet.has(c)) return c
    return null
  }
  const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
  const isGuard = (h) => SIG.auth.test(h) || /auth|guard|protect|jwt|session|login/i.test(h)
  // Global guards registered with app.use([prefix,] guard): order matters — only mounts AFTER them are covered.
  const globalGuards = mounts.filter(m => (m.prefix === '*' || m.prefix.startsWith('/')) && m.handlers.split(',').length === 1 && isGuard(m.handlers) && !/require\(/.test(m.handlers))
  for (const m of mounts.filter(x => x.prefix.startsWith('/'))) {
    const text = readText(root, m.file)
    const ids = m.handlers.split(',').map(s => s.trim()).filter(Boolean)
    const last = ids[ids.length - 1] || ''
    let spec = (last.match(/^require\(\s*['"](\.[^'"]+)['"]/) || [])[1]
    if (!spec && /^[A-Za-z_$][\w$]*$/.test(last)) {
      const id = escapeRe(last)
      const req = text.match(new RegExp(`(?:const|let|var)\\s+${id}\\s*=\\s*require\\(\\s*['"](\\.[^'"]+)['"]\\s*\\)`)) || text.match(new RegExp(`import\\s+${id}\\s+from\\s+['"](\\.[^'"]+)['"]`))
      spec = req && req[1]
    }
    const target = spec && resolveModule(m.file, spec)
    if (!target) continue
    m.resolves_to = target
    const mountGuard = ids.slice(0, -1).some(isGuard)
    const coveringBefore = globalGuards.filter(g => g.file === m.file && g.line < m.line && (g.prefix === '*' || m.prefix.startsWith(g.prefix)))
    const coveringAfter = globalGuards.filter(g => g.file === m.file && g.line > m.line && (g.prefix === '*' || m.prefix.startsWith(g.prefix)))
    for (const e of entryPoints.filter(x => x.file === target && x.kind === 'http-route')) {
      e.full_path = (m.prefix.replace(/\/$/, '') + (e.path === '/' ? '' : e.path)) || '/'
      if (mountGuard && !e.signals.auth) { e.signals.auth = true; e.auth_source = `mount guard at ${m.file}:${m.line}` }
      else if (coveringBefore.length && !e.signals.auth) { e.signals.auth = true; e.auth_source = `global guard at ${m.file}:${coveringBefore[0].line}` }
      if (!mountGuard && !coveringBefore.length && coveringAfter.length) e.order_warning = `mounted at ${m.file}:${m.line}, BEFORE the auth guard at line ${coveringAfter[0].line} — the guard does not run for these routes`
    }
  }
}

// FastAPI: app.include_router(module.router, prefix="/x") with `from .routers import module`
{
  for (const rel of files.filter(f => f.endsWith('.py'))) {
    const text = readText(root, rel)
    for (const m of text.matchAll(/include_router\(\s*([\w.]+?)(?:\.router)?\s*,[^)]*prefix\s*=\s*['"]([^'"]+)['"]/g)) {
      const mod = m[1].split('.').pop()
      const candidates = files.filter(f => f.endsWith(`/${mod}.py`) && /APIRouter\(/.test(readText(root, f)))
      if (candidates.length !== 1) continue
      for (const e of entryPoints.filter(x => x.file === candidates[0] && x.kind === 'python-route')) e.full_path = (m[2].replace(/\/$/, '') + (e.path === '/' ? '' : e.path)) || '/'
    }
  }
}

// ---------- configuration ----------
const cfg = (re) => files.filter(f => re.test(f))
const config = {
  next_config: cfg(/(^|\/)next\.config\.(js|mjs|cjs|ts)$/),
  // Next.js request interceptor: middleware.ts (<= 15) or proxy.ts (16+, same role, renamed; runs on the Node.js runtime).
  // A root proxy.ts is only counted when it looks like the Next.js one, since other tools use that name for dev proxies.
  middleware: cfg(/(^|\/)(src\/)?(middleware|proxy)\.(t|j)s$/).map(f => {
    const t = readText(root, f)
    const kind = /(^|\/)proxy\.(t|j)s$/.test(f) ? 'proxy' : 'middleware'
    if (kind === 'proxy' && !/export\s+(default\s+)?(async\s+)?function\s+proxy\b|export\s+(const|\{)[^\n]*\bproxy\b|NextResponse|NextRequest|next\/server|matcher\s*:/.test(t)) return null
    const matcher = (t.match(/matcher\s*:\s*(\[[\s\S]*?\]|['"][^'"]+['"])/) || [])[1]
    return { path: f, kind, matcher: matcher ? matcher.replace(/\s+/g, ' ').slice(0, 300) : null }
  }).filter(Boolean),
  docker: cfg(/(^|\/)(Dockerfile[^/]*|Containerfile)$/),
  compose: cfg(/(^|\/)(docker-)?compose[^/]*\.ya?ml$/),
  ci: cfg(/(^|\/)(\.github\/workflows\/[^/]+\.ya?ml|\.gitlab-ci\.yml|\.circleci\/config\.yml|bitbucket-pipelines\.yml|azure-pipelines\.yml|Jenkinsfile)$/),
  dependency_bots: cfg(/(^|\/)(\.github\/dependabot\.ya?ml|renovate\.json5?|\.renovaterc(\.json)?)$/),
  iac: cfg(/\.(tf|tfvars|hcl)$|(^|\/)(serverless\.ya?ml|template\.ya?ml|cdk\.json|Pulumi\.ya?ml|fly\.toml|render\.yaml|app\.yaml|vercel\.json|netlify\.toml|_headers)$/),
  proxy: cfg(/(^|\/)(nginx[^/]*\.conf|Caddyfile|[^/]*\.nginx)$/),
  orm_schema: cfg(/(^|\/)schema\.prisma$|(^|\/)drizzle\.config\.(t|j)s$|(^|\/)models\.py$/),
  migrations: cfg(/(^|\/)(migrations|migrate|database\/migrations|prisma\/migrations|supabase\/migrations)\//).slice(0, 50),
  baas_rules: cfg(/(^|\/)(firestore\.rules|storage\.rules|database\.rules\.json)$|(^|\/)supabase\/.*\.sql$/),
  framework_settings: cfg(/(^|\/)(settings(\/[^/]+)?\.py|config\/(app|session|cors|database|auth)\.php|bootstrap\/app\.php|app\/Http\/Kernel\.php|main\.ts|app\.module\.ts|server\.(t|j)s|app\.(t|j)s|index\.(t|j)s)$/).filter(f => !f.includes('/components/')).slice(0, 40),
  error_pages: cfg(/(^|\/)app\/(.*\/)?(error|global-error)\.(t|j)sx?$/),
}
const envFiles = files.filter(f => /(^|\/)\.env(\.|$)/.test(basename(f)) || /(^|\/)(\.env[^/]*|\.dev\.vars)$/.test(f)).map(f => ({ path: f, tracked: git.is_repo ? tracked.has(f) : null, example: /example|sample|template|dist/i.test(f) }))
const gitignore = readText(root, '.gitignore')
const dockerignore = readText(root, '.dockerignore')
const trackedSensitive = git.is_repo ? (git.tracked || []).filter(f => /(^|\/)\.env(?!\.(example|sample|template|dist)$)[^/]*$|\.(pem|key|p12|pfx|jks|keystore)$|(^|\/)id_(rsa|ed25519|ecdsa)$|\.(sql|dump|bak|backup)$|credentials\.json$|service-account[^/]*\.json$/i.test(f)) : []

const surfaceInfo = detectSurfaces(files, (rel) => readText(root, rel), { isTestPath })
const inventory = {
  script_version: SCRIPT_VERSION,
  generated_at: new Date().toISOString(),
  root,
  git: { is_repo: git.is_repo, head: git.head || null, dirty: git.dirty ?? null, tracked_files: git.tracked ? git.tracked.length : null },
  stacks: [...stacks].sort(),
  frameworks: [...frameworks].sort(),
  manifests, lockfiles,
  lockfile_missing_for: manifests.filter(m => m.type === 'npm' && !lockfiles.some(l => ['npm', 'pnpm', 'yarn', 'bun'].includes(l.manager) && (l.path.includes('/') ? l.path.slice(0, l.path.lastIndexOf('/')) : '') === (m.path.includes('/') ? m.path.slice(0, m.path.lastIndexOf('/')) : ''))).map(m => m.path),
  dependency_count: dependencies.length,
  dependencies,
  entry_points: entryPoints,
  mounts,
  config,
  env_files: envFiles,
  gitignore: { exists: !!gitignore, covers_env: /^\s*\/?\.env(\*|\.\*|$|\s)/m.test(gitignore) || /^\s*\*\.env/m.test(gitignore) || /^\s*\.env\*?\s*$/m.test(gitignore) },
  dockerignore: { exists: !!dockerignore, covers_env: /\.env/.test(dockerignore) },
  tracked_sensitive_files: trackedSensitive,
  surfaces: surfaceInfo.surfaces,
  surface_counts: surfaceInfo.surface_counts,
  applicability: surfaceInfo.applicability,
  file_count: files.length,
}

if (args.out) writeFileSync(args.out, JSON.stringify(inventory, null, 2))
if (args.json) { process.stdout.write(JSON.stringify(inventory, null, 2)); process.exit(0) }

// ---------- human summary ----------
const by = (arr, k) => arr.reduce((a, x) => (a[x[k]] = (a[x[k]] || 0) + 1, a), {})
const p = (...a) => console.log(...a)
p(`# Inventory: ${root}  (security-hardening scripts v${SCRIPT_VERSION})`)
p(`git: ${git.is_repo ? `HEAD ${git.head || '(no commits)'}${git.dirty ? ' (dirty)' : ''}, ${inventory.git.tracked_files} tracked files` : 'not a git repository'}`)
p(`stacks: ${inventory.stacks.join(', ') || '-'} | frameworks: ${inventory.frameworks.join(', ') || '-'}`)
p(`manifests: ${manifests.map(m => m.path).join(', ') || '-'} | lockfiles: ${lockfiles.map(l => l.path).join(', ') || 'NONE'}${inventory.lockfile_missing_for.length ? ` | missing lockfile for: ${inventory.lockfile_missing_for.join(', ')}` : ''}`)
const installScripts = manifests.filter(m => Object.keys(m).some(k => k.startsWith('script_')))
if (installScripts.length) p(`install scripts: ${installScripts.map(m => `${m.path} (${Object.keys(m).filter(k => k.startsWith('script_')).map(k => k.slice(7)).join(',')})`).join('; ')}`)
p(`\n## Entry points: ${entryPoints.length} ${JSON.stringify(by(entryPoints, 'kind'))}`)
const flag = (b) => (b ? 'y' : '-')
p('method | path | file:line | auth role valid rate idp upload csrf owner')
for (const e of entryPoints.slice(0, 200)) {
  const s = e.signals
  p(`${e.method} | ${e.full_path || e.path} | ${e.file}:${e.line} | ${flag(s.auth)}    ${flag(s.role)}    ${flag(s.validation)}     ${flag(s.rate_limit)}    ${flag(s.id_params)}   ${flag(s.upload)}      ${flag(s.csrf)}    ${flag(s.ownership)}`)
}
if (entryPoints.length > 200) p(`... ${entryPoints.length - 200} more in inventory.json`)
const noAuthState = entryPoints.filter(e => e.state_changing && !e.signals.auth)
const orderWarnings = entryPoints.filter(e => e.order_warning)
if (orderWarnings.length) { p(`\n!! ROUTE ORDER: ${orderWarnings.length} route(s) are mounted before the global auth guard (fine for public routes like login; a bypass for anything that needs auth — check each, and check that any role middleware on them fails closed when req.user is missing):`); for (const e of orderWarnings) p(`   ${e.method} ${e.full_path || e.path} (${e.file}:${e.line}) — ${e.order_warning}`) }
if (noAuthState.length) p(`\nstate-changing entry points with NO auth hint (verify each): ${noAuthState.length}`)
const idNoOwner = entryPoints.filter(e => e.signals.id_params && !e.signals.ownership && !e.signals.role)
if (idNoOwner.length) p(`entry points taking an id with NO ownership/role hint (verify for IDOR): ${idNoOwner.length}`)
if (mounts.length) { p(`\n## Middleware / mounts (${mounts.length})`); for (const m of mounts.slice(0, 60)) p(`${m.file}:${m.line}  ${m.prefix}  ${m.handlers}`) }
p('\n## Config')
for (const [k, v] of Object.entries(config)) p(`${k}: ${v.length ? v.map(x => (typeof x === 'string' ? x : `${x.path}${x.matcher ? ` matcher=${x.matcher}` : ''}`)).slice(0, 15).join(', ') : '-'}`)
p(`env files: ${envFiles.map(e => `${e.path}${e.tracked ? ' [TRACKED]' : ''}`).join(', ') || '-'}`)
p(`.gitignore covers .env: ${inventory.gitignore.covers_env} | .dockerignore covers .env: ${inventory.dockerignore.covers_env}`)
if (trackedSensitive.length) p(`TRACKED sensitive-looking files: ${trackedSensitive.join(', ')}`)
p('\n## Applicability signals (assess = always in scope; present = surface found; - = nothing found: decide and give a reason)')
p(Object.entries(surfaceInfo.applicability).map(([c, a]) => `${c}:${a.signal === 'assess' ? 'assess' : a.signal === 'present' ? `present${a.kinds?.length ? `(${a.kinds.join('+')})` : ''}` : '-'}`).join('  '))
if (surfaceInfo.surfaces.length) p(`surfaces: ${JSON.stringify(surfaceInfo.surface_counts)}`)
p(`\nNote: hints are regex-based. Missing routes (dynamic registration, decorators in other files) and wrong auth hints are possible — confirm in source.`)
