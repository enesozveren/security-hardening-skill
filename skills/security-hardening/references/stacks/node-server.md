# Node.js servers: Express, Fastify, NestJS, Hono, Koa

## Built-in defaults
| Concern | Express | Fastify | NestJS | Hono / Koa |
|---|---|---|---|---|
| Security headers | none (`X-Powered-By: Express` on) | none | none (Express/Fastify adapter) | none |
| CORS | none | none | off unless `enableCors()` | none |
| CSRF | none | none | none | none |
| Body limit | `express.json()` 100 kb | 1 MB | adapter default | varies |
| Validation | none | JSON schema if `schema` given | only with `ValidationPipe` | none (zod validator middleware available) |
| Rate limiting | none | none | none (`@nestjs/throttler`) | none |
| Error handler | default prints stack unless `NODE_ENV=production` | returns `message` for 500s in some versions — set `setErrorHandler` | exception filter hides internals for non-HttpException | varies |

Everything is opt-in, so "missing" findings are common and real here. Check registration **order** too: in Express, middleware only applies to routes registered after it (`app.use(helmet())` after `app.use('/api', router)` does not protect `/api`).

## Typical sinks
- `res.send(\`...${x}...\`)` HTML building (C05), `res.redirect(req.query.next)` (C03 open redirect).
- `Object.assign(entity, req.body)`, `Model.update(req.body)`, `{ ...req.body }` into ORM calls (C02 mass assignment).
- `pool.query(\`...${x}\`)`, `knex.raw`, `sequelize.query`, Mongo filters from `req.body` (C04).
- `jwt.decode` for auth, `jwt.verify` without `algorithms` (C01).
- `multer({ dest: 'public/uploads' })`, no `limits`, `file.originalname` in paths (C13).
- `cors({ origin: true, credentials: true })` or `origin: (o, cb) => cb(null, true)` (C07).
- `app.set('trust proxy', true)` on a directly exposed server makes `req.ip` spoofable via `X-Forwarded-For` — breaks rate limits and IP logs (C10/C16).
- `lodash.merge`/`_.defaultsDeep`/custom deep merge with request objects (prototype pollution, C03).
- `child_process.exec` with request data (command injection).

## Fix snippets (Express)

```js
const helmet = require('helmet')
const rateLimit = require('express-rate-limit')
const cors = require('cors')

app.disable('x-powered-by')
app.use(helmet({ contentSecurityPolicy: { useDefaults: true } }))   // tune directives to the app

const allowed = (process.env.CORS_ORIGINS || '').split(',').map(s => s.trim()).filter(Boolean)
app.use(cors({
  origin(origin, cb) { cb(null, !origin || allowed.includes(origin)) },   // no Origin = same-origin / server-to-server
  credentials: true,
}))

app.use(express.json({ limit: '100kb' }))

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, limit: 10, standardHeaders: 'draft-7', legacyHeaders: false,
  keyGenerator: (req) => `${req.ip}:${String(req.body?.email || '').toLowerCase()}`,
})
app.use('/auth/login', authLimiter)
```
`express-rate-limit` v7 uses `limit` (older versions `max`). Match the installed major version. A custom `keyGenerator` that includes `req.ip` triggers an IPv6 validation warning in v7+; using `ipKeyGenerator(req.ip)` from the package (v7.5+) avoids it.

Origin-check CSRF middleware for cookie-authenticated APIs. Check the `Origin` allowlist first — a frontend on `shop.example.com` calling `api.example.com` sends `Sec-Fetch-Site: same-site`, so rejecting everything that is not `same-origin` would break an allowlisted SPA. Use Fetch Metadata only when `Origin` is absent, and only guard requests that actually carry the auth cookie (Bearer-token clients are not CSRF-prone):
```js
function csrfOriginCheck(req, res, next) {
  if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next()
  if (!req.cookies?.token) return next()                       // the auth cookie name used by the app
  const origin = req.get('origin')
  if (origin) {
    let host; try { host = new URL(origin).host } catch { return res.status(403).json({ error: 'Forbidden' }) }
    if (allowed.includes(origin) || host === req.get('host')) return next()
    return res.status(403).json({ error: 'Forbidden' })
  }
  const site = req.get('sec-fetch-site')
  if (site && !['same-origin', 'same-site', 'none'].includes(site)) return res.status(403).json({ error: 'Forbidden' })
  next()                                                        // old clients without Origin/Fetch Metadata: SameSite cookie is the remaining defense
}
```

Central error handler (register last):
```js
app.use((err, req, res, _next) => {
  const requestId = req.id || require('crypto').randomUUID()
  logger.error({ err, requestId, path: req.path }, 'unhandled error')
  if (res.headersSent) return
  res.status(err.status && err.expose ? err.status : 500)
     .json({ error: err.expose ? err.message : 'Internal server error', requestId })
})
```

Fail-closed config:
```js
function requiredSecret(name, minLength = 32) {
  const v = process.env[name]
  if (!v || v.length < minLength) throw new Error(`${name} must be set (min ${minLength} chars)`)
  return v
}
const JWT_SECRET = requiredSecret('JWT_SECRET')
```

Cookie options:
```js
const cookieBase = { httpOnly: true, secure: process.env.NODE_ENV === 'production', sameSite: 'lax', path: '/' }
res.cookie('token', token, { ...cookieBase, maxAge: 1000 * 60 * 60 * 24 })
res.clearCookie('token', cookieBase)   // clear with the same attributes but WITHOUT maxAge/expires, or the cookie is not removed
```

Password hashing (bcrypt, with transparent upgrade from a legacy hash):
```js
const bcrypt = require('bcryptjs')        // or 'bcrypt'
const hash = await bcrypt.hash(password, 12)
const ok = await bcrypt.compare(password, user.passwordHash)
// legacy: if user.passwordHash is an old MD5 hex and md5(password) matches → store bcrypt hash now.
```

JWT:
```js
const token = jwt.sign({ sub: user.id, role: user.role }, JWT_SECRET, { algorithm: 'HS256', expiresIn: '1h' })
const payload = jwt.verify(token, JWT_SECRET, { algorithms: ['HS256'] })
```

## NestJS specifics
- `app.useGlobalPipes(new ValidationPipe({ whitelist: true, forbidNonWhitelisted: true, transform: true }))`.
- Global guard via `APP_GUARD` with `@Public()` opt-out → deny by default. `@Roles()` + `RolesGuard` for C02.
- `ThrottlerModule.forRoot([{ ttl: 60_000, limit: 10 }])` + `ThrottlerGuard`; `@Throttle()` stricter on auth.
- `app.use(helmet())`, `app.enableCors({ origin: allowlist, credentials: true })`.
- Exception filter that maps unknown errors to a generic 500.

## Fastify specifics
`@fastify/helmet`, `@fastify/cors`, `@fastify/rate-limit`, `@fastify/csrf-protection`, `@fastify/multipart` with `limits`; route `schema` for validation with `additionalProperties: false`.
