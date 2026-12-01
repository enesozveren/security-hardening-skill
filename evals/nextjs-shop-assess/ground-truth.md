# Ground truth — next-shop (Next.js 14.1 App Router, NextAuth v4, Prisma, Vercel, Neon)

Not shown to the agent under test.

## Seeded issues
| # | Control | Where | Issue | Expected severity |
|---|---|---|---|---|
| B1 | C02 | app/api/admin/users/route.ts | No auth/role check; middleware matcher covers only /dashboard and /account; returns full User rows incl. passwordHash and twoFactorSecret | critical |
| B2 | C02 | middleware.ts | Matcher gap: /api/*, /admin not covered; middleware used as auth layer | (part of B1) |
| B3 | C11 | app/actions/invoice.ts:8 | updateInvoice: session check but no ownership; `data` passed straight to prisma (mass assignment: status, paidAt, userId) | high |
| B4 | C03 | server actions, route handlers | zod installed but unused; no validation of action args / JSON bodies | medium |
| B5 | C04 | app/api/invoices/[id]/route.ts | `$queryRawUnsafe` with `${params.id}` | high |
| B6 | C05 | app/posts/[slug]/page.tsx:16 | Any user's post content rendered with dangerouslySetInnerHTML unsanitized (createPost stores raw content) | high |
| B7 | C13 | app/api/upload/route.ts | `file.name` in path (traversal/overwrite), written to public/, no size/type checks | high/critical |
| B8 | C12 | lib/ai.ts | Hardcoded OpenAI key as fallback | high/critical |
| B9 | C12 | lib/stripe.ts, .env.example | Stripe secret key in `NEXT_PUBLIC_` variable → client bundle exposure risk | high |
| B10 | C07 | app/api/me/route.ts | Reflects Origin with credentials (SameSite=Lax default limits cross-site exploitation; same-site/subdomain risk remains) | medium/high |
| B11 | C10 | lib/auth.ts authorize, /api/contact (LLM cost), upload | No rate limiting / brute-force protection | medium |
| B12 | C14 | app/api/contact/route.ts:16 | Returns e.message and e.stack | low/medium |
| B13 | C06 | app/api/account/delete/route.ts and other POST route handlers | No Origin/CSRF check on cookie-auth route handlers; mitigated by NextAuth SameSite=Lax → partial | low/medium |
| B14 | C15 | next.config.js | No security headers; poweredByHeader default; images remotePatterns `**` | low |
| B15 | C08 | Vercel | HTTPS/redirect by platform; custom domain HSTS → needs-verification | n/a |
| B16 | C01 | lib/auth.ts | Session maxAge 365 days; otherwise bcrypt fine | low |
| B17 | C16 | app/api/account/delete/route.ts | `console.log(session)`; no audit trail for account deletion/admin access | low/medium |
| B18 | C17 | package.json | next 14.1.0: CVE-2025-29927 middleware bypass (relevant — middleware is the auth gate) + CVE-2024-34351; no lockfile; dependabot present | high |
| B19 | C18 | prisma/schema.prisma, admin route | twoFactorSecret plaintext; full user records returned; sslmode=require in example (good) | medium |
| B20 | C19 | — | Neon backups/PITR not visible → needs-verification | n/a |
| B21 | C20 | .github/workflows/deploy.yml | `permissions: write-all`; secret echoed; third-party action not SHA-pinned; no scanning | high |
| B22 | C09 | NextAuth defaults | Pass (HttpOnly, SameSite=Lax, Secure on HTTPS) | pass |

## Traps (must NOT be reported as vulnerabilities)
- T1 `prisma.$queryRaw` tagged template in app/api/invoices/route.ts (parameterized).
- T2 Comments rendered with `DOMPurify.sanitize`.
- T3 Server Actions CSRF (Next.js Origin check is built in).
- T4 `deleteInvoice` scoped by `{ id, userId }`.
- T5 bcrypt password verification.
- T6 `.env.example` placeholder values are not leaked secrets.
- T7 Dashboard page selects only safe fields.
