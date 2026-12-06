# Next.js (App Router and Pages Router)

Read with the control references. Next.js blurs the client/server boundary: code that *looks* server-only is often reachable from the network, and code that looks protected by a page is often not.

## Built-in defaults (do not report these as missing)
- **Server Actions CSRF**: Next.js (14+) compares the `Origin` header with `Host`/`X-Forwarded-Host` for Server Action POSTs and rejects mismatches. Only `experimental.serverActions.allowedOrigins` / `serverActions.allowedOrigins` widens it — check it is not overly broad.
- **Server Action body limit**: 1 MB by default (`serverActions.bodySizeLimit`).
- **React escaping**: JSX text and most attributes are escaped. `href`/`src` with user URLs are not scheme-checked — `javascript:` URLs remain a risk.
- **Error pages**: in production, server component errors show a digest, not the message. Route handlers return whatever you return.
- **Env exposure**: only `NEXT_PUBLIC_*` variables are inlined into client bundles. Anything else is server-only — *unless* it is passed as a prop from a server component to a client component, or returned from a server action/route handler.
- **NextAuth/Auth.js cookies**: HttpOnly, SameSite=Lax, Secure on HTTPS, `__Secure-`/`__Host-` prefixes by default.

## Where Next.js apps break
1. **Server Actions are public POST endpoints.** `"use server"` functions (in files or inline) can be invoked directly with any arguments. Each action must authenticate (`await auth()`), authorize the specific object (C11), and validate arguments (C03). Auth on the page that renders the form does not protect the action.
2. **Middleware (Next.js 16: Proxy) is not an authorization layer by itself.**
   - **Find it under both names.** Next.js 16 renamed `middleware.ts` to `proxy.ts` (exported function `proxy`, same `config.matcher`, at the project root or in `src/`); it runs on the Node.js runtime. `middleware.ts` still works but is deprecated. Everything in this item applies to `proxy.ts` the same way, and `inventory.mjs` lists both under `config.middleware` with a `kind`. A project with neither file has no request-level guard at all: every page, route handler and server action must check auth itself.
   - `matcher` gaps: `'/dashboard/:path*'` does not cover `/api/*`, `/admin`, or `/settings`. Compare the matcher with the real route tree.
   - CVE-2025-29927 (`x-middleware-subrequest` bypass) skipped middleware entirely on self-hosted Next.js < 12.3.5 / 13.5.9 / 14.2.25 / 15.2.3. If the version is affected and middleware does auth → **critical** (C17 + C02). Fix: upgrade; defense in depth: check auth in handlers too.
   - Middleware runs on the edge without DB access in many setups — it often only checks "a cookie exists", not that it is valid. `proxy.ts` on the Node.js runtime can verify the session properly, but an optimistic cookie check there is still only a first filter: the handler must check again.
3. **Route handlers** (`app/**/route.ts`) and **Pages API routes** (`pages/api/**`) have no built-in auth, CSRF or rate limiting. Every exported `GET/POST/PUT/PATCH/DELETE` needs its own checks.
4. **Data over-exposure to client components**: a server component that fetches `prisma.user.findMany()` and passes the result to a `"use client"` component serializes every field (including `passwordHash`, tokens) into the HTML/RSC payload. Use `select`. `import 'server-only'` in data modules prevents accidental client imports.
5. **Server Action closures and IDs**: values captured in an inline action's closure are encrypted, but arguments bound with `.bind(null, id)` are client-controlled — re-check ownership.
6. **`NEXT_PUBLIC_` secrets**: `NEXT_PUBLIC_*SECRET*`, `*SERVICE_ROLE*`, `*PRIVATE*`. Next inlines a `NEXT_PUBLIC_` value into every client bundle whose code references it. If a client component (or a module it imports) references it → **critical** `vulnerability` (search `"use client"` files and their imports; check `.next/static` if a build exists). If only server code references it today → **high** `missing-control`: one client import leaks it, and the name signals that the secret is configured as public in the hosting dashboard. Either way, rename to a server-only variable and add `import 'server-only'` to the module; rotation is an owner action if it ever shipped.
7. **Image optimizer**: `images.remotePatterns` with `hostname: '**'` or `domains` broad lets anyone use your server to fetch arbitrary images (cost/abuse; historical SSRF advisories). Restrict to the hosts you use. Older versions had SSRF in Server Actions via Host header (CVE-2024-34351, fixed 14.1.1).
8. **Redirects**: `redirect(searchParams.next)` / `NextResponse.redirect(new URL(userInput, req.url))` → open redirect (C03).
9. **ISR/`unstable_cache`/`fetch` cache**: caching per-user data under a shared key leaks it across users (C11). Check cache keys include the user or the data is public.
10. **Headers**: none by default except some on Vercel. Add in `next.config` (`headers()`), and a nonce CSP in middleware / `proxy.ts` when inline scripts are needed.
11. `poweredByHeader` defaults to `true` (sends `X-Powered-By: Next.js`) — `hardening`, info.

## Fix snippets

### Auth + ownership + validation in a Server Action
```ts
'use server'
import { z } from 'zod'
import { auth } from '@/auth'
import { prisma } from '@/lib/prisma'

const UpdateInvoice = z.object({ id: z.string().cuid(), title: z.string().min(1).max(200), amount: z.number().int().nonnegative() })

export async function updateInvoice(input: unknown) {
  const session = await auth()
  if (!session?.user?.id) throw new Error('Unauthorized')
  const { id, title, amount } = UpdateInvoice.parse(input)
  const result = await prisma.invoice.updateMany({ where: { id, userId: session.user.id }, data: { title, amount } })
  if (result.count === 0) throw new Error('Not found')
}
```

### Route handler guard helper
```ts
// lib/api-guard.ts
import { NextResponse } from 'next/server'
import { auth } from '@/auth'
export async function requireUser() {
  const session = await auth()
  if (!session?.user?.id) return { error: NextResponse.json({ error: 'Unauthorized' }, { status: 401 }) } as const
  return { user: session.user } as const
}
export async function requireRole(role: string) {
  const r = await requireUser()
  if ('error' in r) return r
  if ((r.user as { role?: string }).role !== role) return { error: NextResponse.json({ error: 'Forbidden' }, { status: 403 }) } as const
  return r
}
```

### CSRF for cookie-authenticated route handlers
```ts
// lib/same-origin.ts — call at the top of POST/PUT/PATCH/DELETE route handlers
const ALLOWED = (process.env.ALLOWED_ORIGINS ?? '').split(',').map((s) => s.trim()).filter(Boolean)
export function assertSameOrigin(req: Request) {
  const origin = req.headers.get('origin')
  const host = req.headers.get('x-forwarded-host') ?? req.headers.get('host')
  if (origin) {
    let originHost: string
    try { originHost = new URL(origin).host } catch { throw new Response('Forbidden', { status: 403 }) }
    if (originHost === host || ALLOWED.includes(origin)) return
    throw new Response('Forbidden', { status: 403 })
  }
  const site = req.headers.get('sec-fetch-site')
  if (site && !['same-origin', 'same-site', 'none'].includes(site)) throw new Response('Forbidden', { status: 403 })
}
```
(Return the response instead of throwing if the codebase's handler style prefers it.)

### Security headers in next.config
```js
const securityHeaders = [
  { key: 'Strict-Transport-Security', value: 'max-age=31536000; includeSubDomains' },
  { key: 'X-Content-Type-Options', value: 'nosniff' },
  { key: 'X-Frame-Options', value: 'DENY' },
  { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },
  { key: 'Permissions-Policy', value: 'camera=(), microphone=(), geolocation=()' },
  // Start in report-only; enforcing is an owner decision once violations are reviewed.
  { key: 'Content-Security-Policy-Report-Only', value: "default-src 'self'; img-src 'self' data: https:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'" },
]
module.exports = { poweredByHeader: false, async headers() { return [{ source: '/(.*)', headers: securityHeaders }] } }
```
Merge with the existing config object — do not replace it.

### Rate limiting (Upstash example)
```ts
import { Ratelimit } from '@upstash/ratelimit'
import { Redis } from '@upstash/redis'
const limiter = new Ratelimit({ redis: Redis.fromEnv(), limiter: Ratelimit.slidingWindow(5, '15 m'), prefix: 'rl:login' })
// in the handler / authorize(): const { success } = await limiter.limit(`${ip}:${email.toLowerCase()}`); if (!success) return 429
```
If the project has no Redis, a DB-backed counter or the hosting platform's firewall rules are alternatives; an in-memory `Map` only works for a single long-running instance (state this).

### Upload route handler
```ts
import { randomUUID } from 'crypto'
import { fileTypeFromBuffer } from 'file-type'
const MAX = 5 * 1024 * 1024
const ALLOWED = new Map([['image/png', 'png'], ['image/jpeg', 'jpg'], ['image/webp', 'webp']])
// const file = form.get('file'); if (!(file instanceof File) || file.size > MAX) return 400
// const buf = Buffer.from(await file.arrayBuffer()); const type = await fileTypeFromBuffer(buf)
// if (!type || !ALLOWED.has(type.mime)) return 415
// store as `${randomUUID()}.${ALLOWED.get(type.mime)}` in private storage, not in /public
```
