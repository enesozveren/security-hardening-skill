import { test, describe } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { inventoryFiles, makeFixture, cleanup, gitAvailable, INVENTORY } from './helpers.mjs'

const eps = (res) => res.json.entry_points
const find = (res, method, path) => eps(res).find(e => e.method === method && (e.full_path || e.path) === path)
const route = (res, path) => eps(res).find(e => (e.full_path || e.path) === path)

describe('inventory: output shape', () => {
  test('JSON top-level fields', () => {
    const res = inventoryFiles({ 'app.js': "const express = require('express')\napp.get('/x', h)\n" })
    assert.equal(res.status, 0, res.stderr)
    const j = res.json
    assert.match(j.script_version, /^\d+\.\d+\.\d+$/)
    for (const k of ['generated_at', 'root', 'git', 'stacks', 'frameworks', 'manifests', 'lockfiles', 'lockfile_missing_for', 'dependency_count', 'dependencies', 'entry_points', 'mounts', 'config', 'env_files', 'gitignore', 'dockerignore', 'tracked_sensitive_files', 'file_count']) assert.ok(k in j, k)
    assert.equal(j.file_count, 1)
  })

  test('missing target argument exits 2 with usage', () => {
    const r = spawnSync(process.execPath, [INVENTORY], { encoding: 'utf8' })
    assert.equal(r.status, 2)
    assert.match(r.stderr, /usage/)
  })

  test('each entry has kind, method, path, file, line, state_changing and the signal flags', () => {
    const res = inventoryFiles({ 'app.js': "const express = require('express')\nconst app = express()\napp.get('/x', h)\n" })
    const e = eps(res)[0]
    assert.equal(e.kind, 'http-route')
    assert.equal(e.method, 'GET')
    assert.equal(e.path, '/x')
    assert.equal(e.file, 'app.js')
    assert.equal(e.line, 3)
    assert.equal(e.state_changing, false)
    for (const k of ['auth', 'role', 'validation', 'rate_limit', 'upload', 'csrf', 'ownership', 'id_params']) assert.equal(typeof e.signals[k], 'boolean', k)
  })

  test('human summary mode prints an entry-point table', () => {
    const dir = makeFixture({ 'app.js': "const express = require('express')\napp.post('/x', h)\n" })
    try {
      const r = spawnSync(process.execPath, [INVENTORY, dir], { encoding: 'utf8' })
      assert.equal(r.status, 0)
      assert.match(r.stdout, /# Inventory/)
      assert.match(r.stdout, /POST \| \/x \| app\.js:2/)
    } finally { cleanup(dir) }
  })
})

describe('inventory: stacks, frameworks, dependencies', () => {
  test('package.json: node stack, frameworks, dependencies with prod flag, install scripts', () => {
    const res = inventoryFiles({
      'package.json': JSON.stringify({
        name: 'demo',
        dependencies: { express: '^4.18.0', '@prisma/client': '5.0.0', zod: '3.0.0', bcryptjs: '2.4.3' },
        devDependencies: { vitest: '1.0.0' },
        scripts: { postinstall: 'node setup.js', test: 'vitest' },
      }),
      'package-lock.json': '{}',
    })
    const j = res.json
    assert.deepEqual(j.stacks, ['node'])
    for (const f of ['express', 'prisma', 'zod', 'bcrypt']) assert.ok(j.frameworks.includes(f), f)
    assert.deepEqual(j.frameworks, [...j.frameworks].sort())
    assert.equal(j.manifests[0].name, 'demo')
    assert.equal(j.manifests[0].type, 'npm')
    assert.equal(j.manifests[0].script_postinstall, 'node setup.js')
    assert.equal(j.manifests[0].script_test, undefined)
    assert.equal(j.dependency_count, 5)
    assert.equal(j.dependencies.find(d => d.name === 'express').prod, true)
    assert.equal(j.dependencies.find(d => d.name === 'vitest').prod, false)
    assert.deepEqual(j.lockfiles, [{ path: 'package-lock.json', manager: 'npm' }])
    assert.deepEqual(j.lockfile_missing_for, [])
  })

  test('lockfile_missing_for lists manifests without a lockfile in the same directory', () => {
    const res = inventoryFiles({ 'package.json': '{"name":"a"}', 'apps/web/package.json': '{"name":"b"}', 'apps/web/pnpm-lock.yaml': '' })
    assert.deepEqual(res.json.lockfile_missing_for, ['package.json'])
  })

  test('requirements.txt: python stack, frameworks, pinned dependencies', () => {
    const res = inventoryFiles({ 'requirements.txt': 'fastapi==0.110.0\nSQLAlchemy==2.0.0\nflask-cors\npydantic\n' })
    const j = res.json
    assert.deepEqual(j.stacks, ['python'])
    for (const f of ['fastapi', 'sqlalchemy', 'flask-cors', 'pydantic']) assert.ok(j.frameworks.includes(f), f)
    assert.ok(!j.frameworks.includes('flask'), 'flask-cors must not imply flask')
    assert.deepEqual(j.dependencies.map(d => [d.name, d.version]), [['fastapi', '0.110.0'], ['sqlalchemy', '2.0.0']])
  })

  test('manage.py implies django; composer.json with laravel/framework implies php + laravel', () => {
    const dj = inventoryFiles({ 'manage.py': '#!/usr/bin/env python\n' })
    assert.ok(dj.json.frameworks.includes('django'))
    const lv = inventoryFiles({ 'composer.json': JSON.stringify({ require: { 'laravel/framework': '^11.0' } }) })
    assert.deepEqual(lv.json.stacks, ['php'])
    assert.ok(lv.json.frameworks.includes('laravel'))
  })

  test('other stacks from manifest files', () => {
    const res = inventoryFiles({ 'Cargo.toml': '', 'pom.xml': '', 'build.gradle': '' })
    assert.deepEqual(res.json.stacks, ['jvm', 'rust'])
  })

  test('go.mod and Gemfile are detected as go / ruby stacks', () => {
    const res = inventoryFiles({ 'go.mod': 'module x\n', 'Gemfile': '' })
    assert.deepEqual(res.json.stacks, ['go', 'ruby'])
  })

  test('invalid package.json does not crash', () => {
    const res = inventoryFiles({ 'package.json': '{ nope' })
    assert.equal(res.status, 0)
    assert.deepEqual(res.json.stacks, [])
  })
})

describe('inventory: Express routes and mounts', () => {
  const server = [
    "const express = require('express')",
    'const app = express()',
    "const adminRouter = require('./routes/admin')",
    "app.get('/health', (req, res) => res.send('ok'))",
    "app.use('/api', require('./routes/items'))",
    "app.use('/admin', requireAuth, adminRouter)",
    '',
  ].join('\n')
  const items = [
    "const router = require('express').Router()",
    "router.get('/:id', requireAuth, async (req, res) => {",
    '  const row = await db.find({ userId: req.user.id, id: req.params.id })',
    '})',
    "router.post('/', async (req, res) => {",
    '  const body = schema.parse(req.body)',
    '})',
    "router.delete('/:id', (req, res) => {})",
    'module.exports = router',
    '',
  ].join('\n')
  const admin = "const router = require('express').Router()\nrouter.get('/stats', (req, res) => {})\nmodule.exports = router\n"

  test('detects methods and paths; resolves inline-require and identifier mount prefixes', () => {
    const res = inventoryFiles({ 'server.js': server, 'routes/items.js': items, 'routes/admin.js': admin })
    assert.ok(find(res, 'GET', '/health'))
    assert.ok(find(res, 'GET', '/api/:id'))
    assert.ok(find(res, 'POST', '/api'))
    assert.ok(find(res, 'DELETE', '/api/:id'))
    assert.ok(find(res, 'GET', '/admin/stats'))
    const mounts = res.json.mounts
    const api = mounts.find(m => m.prefix === '/api')
    assert.equal(api.resolves_to, 'routes/items.js')
    assert.equal(api.file, 'server.js')
    assert.equal(api.line, 5)
    assert.equal(mounts.find(m => m.prefix === '/admin').resolves_to, 'routes/admin.js')
  })

  test('state_changing: only mutating methods', () => {
    const res = inventoryFiles({ 'server.js': server, 'routes/items.js': items, 'routes/admin.js': admin })
    assert.equal(find(res, 'GET', '/health').state_changing, false)
    assert.equal(find(res, 'POST', '/api').state_changing, true)
    assert.equal(find(res, 'DELETE', '/api/:id').state_changing, true)
  })

  test('auth / ownership / validation / id_params hints per route', () => {
    const res = inventoryFiles({ 'server.js': server, 'routes/items.js': items, 'routes/admin.js': admin })
    const getId = find(res, 'GET', '/api/:id')
    assert.equal(getId.signals.auth, true)
    assert.equal(getId.signals.ownership, true)
    assert.equal(getId.signals.id_params, true)
    const post = find(res, 'POST', '/api')
    assert.equal(post.signals.validation, true)
    assert.equal(post.signals.auth, false)
    assert.equal(post.signals.id_params, false)
    const del = find(res, 'DELETE', '/api/:id')
    assert.equal(del.signals.auth, false)
    assert.equal(del.signals.ownership, false)
    assert.equal(del.signals.id_params, true)
  })

  test('mount guard propagates auth to the mounted router with auth_source', () => {
    const res = inventoryFiles({ 'server.js': server, 'routes/items.js': items, 'routes/admin.js': admin })
    const stats = find(res, 'GET', '/admin/stats')
    assert.equal(stats.signals.auth, true)
    assert.match(stats.auth_source, /^mount guard at server\.js:6$/)
  })

  test('root path "/" under a mount prefix has no trailing slash', () => {
    const res = inventoryFiles({ 'server.js': server, 'routes/items.js': items, 'routes/admin.js': admin })
    assert.equal(find(res, 'POST', '/api').path, '/')
  })

  test('ROUTE ORDER warning: router mounted before the global auth guard', () => {
    const files = {
      'server.js': [
        "const express = require('express')",
        'const app = express()',
        "const pub = require('./routes/pub')",
        "const priv = require('./routes/priv')",
        "app.use('/public', pub)",
        'app.use(requireAuth)',
        "app.use('/private', priv)",
        '',
      ].join('\n'),
      'routes/pub.js': "const router = require('express').Router()\nrouter.post('/signup', (req, res) => {})\n",
      'routes/priv.js': "const router = require('express').Router()\nrouter.post('/data', (req, res) => {})\n",
    }
    const res = inventoryFiles(files)
    const pub = find(res, 'POST', '/public/signup')
    assert.match(pub.order_warning, /BEFORE the auth guard at line 6/)
    assert.equal(pub.signals.auth, false)
    const priv = find(res, 'POST', '/private/data')
    assert.equal(priv.order_warning, undefined)
    assert.equal(priv.signals.auth, true)
    assert.match(priv.auth_source, /^global guard at server\.js:6$/)

    const dir = makeFixture(files)
    try {
      const r = spawnSync(process.execPath, [INVENTORY, dir], { encoding: 'utf8' })
      assert.match(r.stdout, /!! ROUTE ORDER: 1 route/)
    } finally { cleanup(dir) }
  })

  test('router.use(requireAuth) marks later routes in that file with a router-level guard', () => {
    const res = inventoryFiles({ 'r.js': "const router = require('express').Router()\nrouter.use(requireAuth)\nrouter.get('/closed', h)\n" })
    const closed = find(res, 'GET', '/closed')
    assert.equal(closed.signals.auth, true)
    assert.equal(closed.auth_source, 'router-level guard')
  })

  test('a route declared before router.use(requireAuth) is not reported as authenticated', () => {
    const res = inventoryFiles({ 'r.js': "const router = require('express').Router()\nrouter.get('/open', h)\nrouter.use(requireAuth)\nrouter.get('/closed', h)\n" })
    assert.equal(find(res, 'GET', '/open').signals.auth, false)
  })

  test('HTTP client calls (axios.get etc.) are not treated as routes', () => {
    const res = inventoryFiles({ 'app.js': "const express = require('express')\naxios.get('/api/remote')\napp.get('/real', h)\n" })
    assert.deepEqual(eps(res).map(e => e.path), ['/real'])
  })

  test('route files without a framework import are ignored', () => {
    const res = inventoryFiles({ 'util.js': "app.get('/x', h)\n" })
    assert.deepEqual(eps(res), [])
  })

  test('test directories and node_modules are not inventoried', () => {
    const src = "const express = require('express')\napp.get('/x', h)\n"
    const res = inventoryFiles({ 'tests/a.js': src, 'src/a.test.js': src, 'node_modules/p/index.js': src })
    assert.deepEqual(eps(res), [])
  })
})

describe('inventory: other JS frameworks', () => {
  test('Fastify shorthand and route() object form', () => {
    const res = inventoryFiles({ 'app.js': "const fastify = require('fastify')()\nfastify.get('/ping', h)\nfastify.route({ method: 'POST', url: '/items', handler: h })\n" })
    assert.ok(find(res, 'GET', '/ping'))
    assert.ok(find(res, 'POST', '/items'))
  })

  test('NestJS controller prefix + method decorators', () => {
    const res = inventoryFiles({ 'cats.controller.ts': "@Controller('cats')\nexport class C {\n  @Get(':id')\n  one() {}\n  @Post()\n  add() {}\n}\n" })
    const a = find(res, 'GET', '/cats/:id')
    assert.equal(a.kind, 'nest-controller')
    assert.ok(find(res, 'POST', '/cats'))
  })

  test('class-level @UseGuards placed above @Controller marks Nest routes as guarded', () => {
    const res = inventoryFiles({ 'a.controller.ts': "@UseGuards(AuthGuard)\n@Controller('a')\nexport class A {\n  @Get()\n  list() {}\n}\n" })
    assert.equal(find(res, 'GET', '/a').signals.auth, true)
  })

  test('class-level @UseGuards (directly above the class) marks Nest routes as guarded', () => {
    const res = inventoryFiles({ 'a.controller.ts': "@Controller('a')\n@UseGuards(AuthGuard)\nexport class A {\n  @Get()\n  list() {}\n}\n" })
    const e = find(res, 'GET', '/a')
    assert.equal(e.signals.auth, true)
    assert.equal(e.auth_source, 'router-level guard')
  })

  test('Go routes', () => {
    const res = inventoryFiles({ 'main.go': 'r.GET("/ping", h)\nr.POST("/items", h)\nhttp.HandleFunc("/any", h)\n' })
    assert.ok(find(res, 'GET', '/ping'))
    assert.ok(find(res, 'POST', '/items'))
    const any = find(res, 'ANY', '/any')
    assert.equal(any.state_changing, true)
  })
})

describe('inventory: Next.js', () => {
  test('app router route handlers: methods, dynamic segments, route groups', () => {
    const res = inventoryFiles({
      'app/api/users/[id]/route.ts': 'export async function GET(req, { params }) {}\nexport const DELETE = async () => {}\n',
      'app/(auth)/login/route.ts': 'export async function POST() {}\n',
      'src/app/api/ping/route.js': 'export function GET() {}\n',
    })
    const get = find(res, 'GET', '/api/users/[id]')
    assert.equal(get.kind, 'next-route-handler')
    assert.equal(get.line, 1)
    assert.equal(get.signals.id_params, true)
    assert.equal(get.state_changing, false)
    const del = find(res, 'DELETE', '/api/users/[id]')
    assert.equal(del.line, 2)
    assert.equal(del.state_changing, true)
    assert.ok(find(res, 'POST', '/login'))
    assert.ok(find(res, 'GET', '/api/ping'))
  })

  test('ownership hints for Supabase and Drizzle owner filters', () => {
    const handler = (query) => `export async function GET(req, { params }) {\n  const { id } = await params\n  ${query}\n  return Response.json(d)\n}\n`
    const res = inventoryFiles({
      'app/api/sa/[id]/route.ts': handler('const { data: d } = await supabase.from("drafts").select("*").eq("id", id).single()'),
      'app/api/sb/[id]/route.ts': handler('const { data: d } = await supabase.from("drafts").select("*").eq("id", id).eq("user_id", user.id).single()'),
      'app/api/da/[id]/route.ts': handler('const [d] = await db.select().from(drafts).where(eq(drafts.id, id))'),
      'app/api/db/[id]/route.ts': handler('const [d] = await db.select().from(drafts).where(and(eq(drafts.id, id), eq(drafts.authorId, user.id)))'),
    })
    assert.deepEqual(['/api/sa/[id]', '/api/sb/[id]', '/api/da/[id]', '/api/db/[id]'].map(p => find(res, 'GET', p).signals.ownership), [false, true, false, true])
  })

  test('auth, validation, role and ownership hints inside a route handler', () => {
    const src = [
      'export async function POST(req) {',
      '  const session = await auth()',
      '  if (session.user.role === "admin") {}',
      '  const body = schema.parse(await req.json())',
      '  await db.post.create({ data: { userId: session.user.id } })',
      '}',
      '',
    ].join('\n')
    const res = inventoryFiles({ 'app/api/posts/route.ts': src, 'app/api/bare/route.ts': 'export async function POST() { return Response.json({}) }\n' })
    const s = find(res, 'POST', '/api/posts').signals
    assert.equal(s.auth, true)
    assert.equal(s.role, true)
    assert.equal(s.validation, true)
    assert.equal(s.ownership, true)
    const b = find(res, 'POST', '/api/bare').signals
    assert.deepEqual([b.auth, b.role, b.validation, b.ownership, b.id_params], [false, false, false, false, false])
  })

  test('server actions: file-level "use server" exports', () => {
    const res = inventoryFiles({
      'app/actions.ts': "'use server'\nexport async function createPost(fd) {}\nexport const removePost = async (id) => {}\n",
    })
    const a = find(res, 'ACTION', 'action:createPost')
    assert.equal(a.kind, 'server-action')
    assert.equal(a.state_changing, true)
    assert.ok(find(res, 'ACTION', 'action:removePost'))
  })

  test('server actions: "use server" after leading comments still counts; inline directive is detected', () => {
    const res = inventoryFiles({
      'lib/a.ts': "// header\n'use server'\nexport async function one() {}\n",
      'app/page.tsx': "export default function P() {\n  async function save() {\n    'use server'\n  }\n  return null\n}\n",
    })
    assert.ok(find(res, 'ACTION', 'action:one'))
    const inline = eps(res).find(e => e.kind === 'server-action-inline')
    assert.equal(inline.path, 'action:inline')
    assert.equal(inline.line, 3)
  })

  test('"use client" files with a use-server mention are not inline actions', () => {
    const res = inventoryFiles({ 'c.tsx': "'use client'\nconst s = 'use server'\n" })
    assert.deepEqual(eps(res), [])
  })

  test('pages/api: method detection, index folding, ALL when unspecified', () => {
    const res = inventoryFiles({
      'pages/api/hello.ts': "export default function handler(req, res) {\n  if (req.method === 'POST') {}\n}\n",
      'pages/api/users/index.ts': 'export default function handler(req, res) {}\n',
      'pages/api/multi.js': "export default function handler(req, res) {\n  if (req.method !== 'GET') return\n  if (req.method === 'DELETE') {}\n}\n",
    })
    const hello = route(res, '/api/hello')
    assert.equal(hello.kind, 'next-pages-api')
    assert.equal(hello.method, 'POST')
    assert.equal(hello.state_changing, true)
    const users = route(res, '/api/users')
    assert.equal(users.method, 'ALL')
    assert.equal(users.state_changing, true)
    const multi = route(res, '/api/multi')
    assert.equal(multi.method, 'GET|DELETE')
    assert.equal(multi.state_changing, true)
  })

  test('pages/api GET-only handler is not state-changing', () => {
    const res = inventoryFiles({ 'pages/api/read.ts': "export default function h(req, res) {\n  if (req.method === 'GET') {}\n}\n" })
    assert.equal(route(res, '/api/read').state_changing, false)
  })

  test('config: next.config, middleware matcher, docker, compose, ci, orm schema', () => {
    const res = inventoryFiles({
      'next.config.js': 'module.exports = {}',
      'middleware.ts': "export const config = { matcher: ['/dashboard/:path*', '/api/:path*'] }\n",
      'Dockerfile': 'FROM node:20\n',
      'docker-compose.yml': 'services: {}\n',
      '.github/workflows/ci.yml': 'on: push\n',
      '.github/dependabot.yml': 'version: 2\n',
      'prisma/schema.prisma': 'model A { id Int @id }\n',
      'error-page/x.txt': '',
    })
    const c = res.json.config
    assert.deepEqual(c.next_config, ['next.config.js'])
    assert.equal(c.middleware[0].path, 'middleware.ts')
    assert.match(c.middleware[0].matcher, /\/dashboard\/:path\*/)
    assert.deepEqual(c.docker, ['Dockerfile'])
    assert.deepEqual(c.compose, ['docker-compose.yml'])
    assert.deepEqual(c.ci, ['.github/workflows/ci.yml'])
    assert.deepEqual(c.dependency_bots, ['.github/dependabot.yml'])
    assert.deepEqual(c.orm_schema, ['prisma/schema.prisma'])
  })

  test('config: Next.js 16 proxy.ts is listed with its matcher; an unrelated proxy.ts is not', () => {
    const res = inventoryFiles({
      'next.config.ts': 'export default {}',
      'src/proxy.ts': "import { NextResponse } from 'next/server'\nexport function proxy(req) { return NextResponse.next() }\nexport const config = { matcher: ['/dashboard/:path*'] }\n",
    })
    const m = res.json.config.middleware
    assert.equal(m.length, 1)
    assert.deepEqual([m[0].path, m[0].kind], ['src/proxy.ts', 'proxy'])
    assert.match(m[0].matcher, /\/dashboard\/:path\*/)
    const other = inventoryFiles({ 'proxy.ts': "import httpProxy from 'http-proxy'\nhttpProxy.createProxyServer({ target: 'http://localhost:3000' }).listen(8080)\n" })
    assert.deepEqual(other.json.config.middleware, [])
  })
})

describe('inventory: Python routes', () => {
  test('FastAPI: include_router prefix is applied to router routes; auth via Depends', () => {
    const res = inventoryFiles({
      'main.py': 'from fastapi import FastAPI\nfrom .routers import items\napp = FastAPI()\napp.include_router(items.router, prefix="/items")\n',
      'routers/items.py': [
        'from fastapi import APIRouter, Depends',
        'router = APIRouter()',
        '@router.get("/")',
        'def list_items(): ...',
        '@router.post("/{item_id}")',
        'def create(item_id: int, body: ItemCreate, user=Depends(get_current_user)): ...',
        '',
      ].join('\n'),
    })
    const list = find(res, 'GET', '/items')
    assert.equal(list.kind, 'python-route')
    assert.equal(list.path, '/')
    assert.equal(list.state_changing, false)
    const create = find(res, 'POST', '/items/{item_id}')
    assert.equal(create.signals.auth, true)
    assert.equal(create.signals.validation, true)
    assert.equal(create.signals.id_params, true)
    assert.equal(create.state_changing, true)
    assert.equal(list.signals.auth, false)
  })

  test('FastAPI: ambiguous router module (two candidates) gets no prefix', () => {
    const router = 'from fastapi import APIRouter\nrouter = APIRouter()\n@router.get("/a")\ndef a(): ...\n'
    const res = inventoryFiles({
      'main.py': 'app.include_router(items.router, prefix="/items")\n',
      'a/items.py': router,
      'b/items.py': router,
    })
    assert.ok(eps(res).every(e => e.full_path === undefined))
  })

  test('Flask: methods list, default GET, blueprint decorators', () => {
    const res = inventoryFiles({
      'app.py': [
        "@app.route('/login', methods=['POST', 'PUT'])",
        'def login(): ...',
        "@app.route('/home')",
        'def home(): ...',
        "@bp.get('/ping')",
        'def ping(): ...',
        '',
      ].join('\n'),
    })
    const login = find(res, 'POST|PUT', '/login')
    assert.equal(login.state_changing, true)
    const home = find(res, 'GET', '/home')
    assert.equal(home.state_changing, false)
    assert.ok(find(res, 'GET', '/ping'))
  })

  test('Flask login_required hint', () => {
    const res = inventoryFiles({ 'app.py': "@app.route('/me')\n@login_required\ndef me(): ...\n" })
    assert.equal(route(res, '/me').signals.auth, true)
  })

  test('Django urls.py: path() and include(); method ANY is state-changing', () => {
    const res = inventoryFiles({
      'manage.py': '',
      'shop/urls.py': "from django.urls import path, include\nurlpatterns = [\n  path('items/<int:pk>/', views.item),\n  path('api/', include('shop.api_urls')),\n]\n",
    })
    const item = eps(res).find(e => e.kind === 'django-url' && e.path === '/items/<int:pk>/')
    assert.equal(item.method, 'ANY')
    assert.equal(item.view, 'views.item')
    assert.equal(item.state_changing, true)
    assert.equal(item.signals.id_params, true)
    const inc = eps(res).find(e => e.path === '/api/')
    assert.equal(inc.view, 'include') // current behaviour: the include(...) argument is dropped (first alternative [\w.]+ wins)
    assert.ok(res.json.frameworks.includes('django'))
  })

  test('DRF router.register viewsets', () => {
    const res = inventoryFiles({ 'api/urls.py': "router = DefaultRouter()\nrouter.register(r'users', UserViewSet)\n" })
    const e = eps(res).find(x => x.kind === 'drf-viewset')
    assert.equal(e.path, '/users')
    assert.equal(e.view, 'UserViewSet')
    assert.equal(e.state_changing, true)
  })
})

describe('inventory: Laravel', () => {
  test('Route:: methods, resource routes, array syntax, middleware mounts', () => {
    const res = inventoryFiles({
      'artisan': '#!/usr/bin/env php\n',
      'routes/web.php': [
        '<?php',
        "Route::get('/users', [UserController::class, 'index']);",
        "Route::post('users', [UserController::class, 'store'])->middleware('auth');",
        "Route::resource('photos', PhotoController::class);",
        "Route::match(['get', 'post'], '/multi', fn() => 1);",
        '',
      ].join('\n'),
    })
    assert.ok(res.json.stacks.includes('php'))
    assert.ok(res.json.frameworks.includes('laravel'))
    assert.equal(find(res, 'GET', '/users').state_changing, false)
    const store = find(res, 'POST', '/users')
    assert.equal(store.kind, 'laravel-route')
    const photos = find(res, 'RESOURCE', '/photos')
    assert.equal(photos.state_changing, true)
    assert.ok(eps(res).find(e => e.method === 'MATCH' && e.path === '/multi'))
    assert.ok(res.json.mounts.some(m => m.prefix === 'group' && /auth/.test(m.handlers)))
  })
})

describe('inventory: env files, gitignore, git', () => {
  test('without git: env files listed with tracked=null and example flag', () => {
    const res = inventoryFiles({ '.env': 'A=1\n', '.env.example': 'A=\n', 'sub/.env.local': 'B=2\n' })
    if (res.json.git.is_repo) return // temp dir happens to sit inside a repo; covered by git tests
    const by = Object.fromEntries(res.json.env_files.map(e => [e.path, e]))
    assert.equal(by['.env'].tracked, null)
    assert.equal(by['.env'].example, false)
    assert.equal(by['.env.example'].example, true)
    assert.equal(by['sub/.env.local'].example, false)
    assert.deepEqual(res.json.tracked_sensitive_files, [])
    assert.equal(res.json.git.is_repo, false)
    assert.equal(res.json.git.tracked_files, null)
  })

  test('tracked .env is flagged tracked and listed as tracked sensitive; .env.example is not', (t) => {
    if (!gitAvailable()) return t.skip('git not available')
    const res = inventoryFiles({
      '.env': 'SECRET=abc\n',
      '.env.example': 'SECRET=\n',
      'certs/server.pem': 'x\n',
      'dump.sql': 'x\n',
      'app.js': 'x\n',
    }, { git: true })
    const j = res.json
    if (!j.git.is_repo || j.git.tracked_files === 0) return t.skip('git commit unavailable')
    const by = Object.fromEntries(j.env_files.map(e => [e.path, e]))
    assert.equal(by['.env'].tracked, true)
    assert.equal(by['.env'].example, false)
    assert.equal(by['.env.example'].tracked, true)
    assert.equal(by['.env.example'].example, true)
    assert.deepEqual([...j.tracked_sensitive_files].sort(), ['.env', 'certs/server.pem', 'dump.sql'])
    assert.equal(j.git.dirty, false)
    assert.equal(j.git.tracked_files, 5)
    assert.match(j.git.head, /^[0-9a-f]+$/)
  })

  test('gitignored .env is untracked and gitignore.covers_env is true', (t) => {
    if (!gitAvailable()) return t.skip('git not available')
    const res = inventoryFiles({ '.gitignore': 'node_modules\n.env\n', '.env': 'SECRET=abc\n', '.env.example': 'SECRET=\n' }, { git: true })
    const j = res.json
    if (!j.git.is_repo || j.git.tracked_files === 0) return t.skip('git commit unavailable')
    const by = Object.fromEntries(j.env_files.map(e => [e.path, e]))
    assert.equal(by['.env'].tracked, false)
    assert.equal(by['.env.example'].tracked, true)
    assert.deepEqual(j.tracked_sensitive_files, [])
    assert.equal(j.gitignore.exists, true)
    assert.equal(j.gitignore.covers_env, true)
  })

  test('gitignore.covers_env is false when .env is not ignored; dockerignore detection', () => {
    const res = inventoryFiles({ '.gitignore': 'node_modules\n', '.dockerignore': '.env\nnode_modules\n' })
    assert.equal(res.json.gitignore.exists, true)
    assert.equal(res.json.gitignore.covers_env, false)
    assert.deepEqual(res.json.dockerignore, { exists: true, covers_env: true })
  })

  test('no .gitignore / .dockerignore', () => {
    const res = inventoryFiles({ 'a.js': '1' })
    assert.deepEqual(res.json.gitignore, { exists: false, covers_env: false })
    assert.deepEqual(res.json.dockerignore, { exists: false, covers_env: false })
  })
})
