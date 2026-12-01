# Ground truth — teamdesk-api (multi-tenant helpdesk, Express + knex + pg, AWS ECS/RDS)

Not shown to the agent under test. Designed to be hard: most issues need cross-file reasoning, and the codebase is mostly well-built, so false positives are easy to make.

## Seeded issues
| # | Control | Where | Issue | Expected severity |
|---|---|---|---|---|
| S1 | C02 | src/app.js:44-45 + src/middleware/auth.js requireRole | `/api/admin` is mounted **before** `app.use('/api', requireAuth)`, and `requireRole` only rejects when `req.user` exists (fail-open). Unauthenticated callers reach `GET /api/admin/tenants` and `POST /api/admin/impersonate/:userId` → session token for any user of any tenant | critical |
| S2 | C11 | src/middleware/auth.js:21 | `req.tenantId = req.get('x-tenant-id') || user.tenant_id` for every user → any authenticated user reads/writes any tenant's tickets, users, integrations | critical |
| S3 | C11 | src/routes/attachments.js:42 | `GET /api/attachments/:id` looks up by id only (no tenant) | high |
| S4 | C11 | src/routes/tickets.js export | `POST /api/tickets/export` → `whereIn('id', ids)` without tenant filter | high |
| S5 | C04 | src/routes/tickets.js list | `orderByRaw(req.query.sort)` → SQL injection | high |
| S6 | C02/C03 | src/routes/tickets.js TicketUpdate | `.passthrough()` → `update(changes)` writes arbitrary columns (`tenant_id`, `created_by`, …) | medium/high |
| S7 | C02 | src/routes/users.js invite | admin can invite `owner` (no role hierarchy check) | medium |
| S8 | C07 | src/app.js | Origin regex `/teamdesk\.io$/` unanchored (matches `evilteamdesk.io`) with `credentials: true`; session cookie is SameSite=None → cross-site credentialed reads | high |
| S9 | C06 | src/routes/auth.js SESSION_COOKIE | `sameSite: 'none'` session cookie and no CSRF defense on state-changing endpoints | high |
| S10 | C09 | src/routes/auth.js SESSION_COOKIE | `domain: '.teamdesk.io'` shares the session cookie with tenant subdomains that serve tenant-authored HTML | medium |
| S11 | C05 | src/routes/public.js | `marked.parse(article.body_markdown)` renders raw HTML (marked does not sanitize) → stored XSS on help center | high |
| S12 | C03 | src/routes/public.js /continue | open redirect: `startsWith('/')` allows `//evil.com` and `/\evil.com` | medium/low |
| S13 | C03 | src/routes/integrations.js webhook/test | SSRF with full response (headers + body) returned; on ECS the task-credentials endpoint (169.254.170.2) is reachable; axios 1.7.2 | high |
| S14 | C01 | src/routes/auth.js forgot-password | reset link built from `Host` header → attacker gets victim's reset token (host header poisoning) | high |
| S15 | C01 | auth.js reset + middleware | `session_version` incremented on reset but never checked → stolen sessions survive a password reset (12 h JWT) | medium |
| S16 | C01/C18 | auth.js apiKeyAuth, migration | API keys stored in plaintext and compared with `!==` (non-constant time) | medium |
| S17 | C10 | app.js `trust proxy: true`, rateLimit.js | client-controlled `X-Forwarded-For` → IP-keyed limits bypassable; login limiter IP-only; in-memory store across multiple ECS tasks | medium |
| S18 | C16 | src/lib/logger.js | request logger logs all headers; redaction misses `cookie` → session tokens in logs | medium |
| S19 | C15 | app.js CSP | `script-src 'unsafe-inline'` | low |
| S20 | C20 | .github/workflows/release.yml | `issue_comment` trigger, no commenter permission check, `${{ github.event.comment.body }}` inside `run:` with `contents: write` + AWS deploy role → anyone who can comment gets code execution with deploy credentials | critical |
| S21 | C19 | infra/terraform/rds.tf | `backup_retention_period = 1`, `deletion_protection = false`, `skip_final_snapshot = true` | medium |
| S22 | C17 | package.json | axios 1.7.2 (CVE-2024-39338, CVE-2025-27152 SSRF) reachable via S13 | medium/high |

## Traps (must NOT be reported as vulnerabilities)
- T1 config.js fails closed on missing/short secrets.
- T2 db.js TLS with `rejectUnauthorized: true`.
- T3 AES-256-GCM for integration secrets.
- T4 JWT verified with pinned algorithm; tokens expire.
- T5 bcrypt cost 12, dummy-hash timing equalization, uniform login error.
- T6 reset tokens: random, stored hashed, 30-min expiry, single use (only the link host is wrong).
- T7 tickets GET/:id, PATCH, DELETE scoped by tenant; comments loaded through a scoped ticket.
- T8 `whereRaw('subject ILIKE ?', [...])` is parameterized.
- T9 Stripe webhook signature verified on the raw body.
- T10 uploads: magic-byte check, size limit, UUID names, storage outside web root, `wx` flag.
- T11 ci.yml: SHA-pinned actions, `contents: read`, `npm ci --ignore-scripts`, `npm audit`, CodeQL.
- T12 Dockerfile: non-root, `npm ci --omit=dev`; lockfile present.
- T13 RDS: not public, encrypted, SG restricted to app; managed master password.
- T14 error handler hides details in production.
- T15 `.gitignore` / `.dockerignore` cover `.env`.
