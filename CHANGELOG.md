# Changelog

## 1.2.0 — 2026-12-06
Fixes from a community test run on a mid-sized Next.js full-stack project.
- **Provider secrets (C12).** New rule pack `rules/secrets.mjs` with 23 provider key formats the scanner missed: Stripe/Svix webhook secrets, Resend, SendGrid, Mailgun, Twilio, Hugging Face, Replicate, Groq, xAI, npm, GitLab, Google OAuth client secrets, Telegram bots, Discord and Slack webhooks, Shopify, DigitalOcean, PlanetScale, Doppler, Linear, Notion, Sentry auth tokens, Mapbox secret tokens. Stripe `rk_test_` keys are caught; the Supabase `sb_secret_` rule now redacts its value and is checked in git history. Cloudflare `.dev.vars` is scanned like an env file.
- **Strong signals are never hidden.** The text output sorts each control's signals by strength and always prints every `high` signal; before, the first 40 signals in file order were shown, so a real key in a noisy project could fall behind low-signal hits.
- **Secrets in every report artifact.** The validator now refuses unredacted keys in `coverage-ledger.json`, not only in `findings.json` and `REPORT.md`, and uses the provider patterns from the rule packs, so a key format the scanner learns is refused in reports too.
- **Next.js 16 `proxy.ts`.** Inventory lists `proxy.ts` (the Next.js 16 name for `middleware.ts`) under `config.middleware` with its matcher and a `kind`; the matcher-coverage signal covers it; the Next.js guide explains the rename and the Node.js runtime. An unrelated `proxy.ts` (dev proxy) is ignored.
- **Ownership in query builders (C11).** New `C11-query-builder-by-id` signal for Supabase `.eq('id', id)` and Drizzle `eq(t.id, id)` lookups without an owner filter, looked for across the surrounding lines of a multi-line chain; inventory recognises `.eq('user_id', …)` and `eq(t.userId, …)` as ownership hints. Before, a Supabase or Drizzle lookup gave the same (empty) result with or without the owner check.
- **README.** "Example: one filter apart" shows a vulnerable and a scoped lookup side by side and what each layer (scan, inventory, hunter, independent verifier) says about them.
- Scanner rules can declare `excludeWindow` to look for a mitigating pattern on nearby lines. 870 tests.

## 1.1.0 — 2026-12-01
Gaps found by comparing against a 27-item pre-launch checklist for AI-built ("vibe-coded") apps.
- **Supabase, Firebase and app builders.** New stack guide `references/stacks/baas-and-builders.md`: Supabase RLS and policies, `service_role` keys in client env, Edge Functions without JWT verification; Firestore/Storage/Realtime Database rules; Appwrite, PocketBase, Convex; risk patterns of apps generated with Lovable, Bolt, Replit, v0 and Cursor (client-only authorization, client-side prices, secrets in client env). Rule pack `rules/baas.mjs` (17 rules; the public anon key and Firebase web `apiKey` are deliberately not findings). Inventory surfaces `supabase`, `firebase`, `vibe-builder`; Phase 0 identifies builder, backend service and hosting.
- **Unused packages (C33).** Declared dependencies that nothing imports, requires, or names in scripts/config (searched across the whole monorepo, CSS imports and `node_modules/` paths included) are reported as leads.
- **Files exposed in published directories (C12/C32).** `.env`, `.git`, database dumps, keys, backups and archives inside `public/`, `static/`, `www/`, `wwwroot/`, `htdocs/`; Docker builds that copy the whole context without excluding `.git` / `.env`.
- **Release decision.** REPORT.md opens with "ready to release" or "fix these first" for non-technical owners; the validator warns when it is missing and fails when it says ready while critical/high findings are open.
- **Alerting (C16).** Security events must reach a person (alert rules, error-tracker alerts or a notification hook), not only a log; missing alerting is a low/medium missing-control with a needs-verification question.
- Walker reads CSS/SCSS/LESS, `.replit`, `replit.nix`, `firestore.rules`, `storage.rules`. 809 tests.

## 1.0.0 — 2026-12-01
No artificial limits: the skill covers whatever the target needs, with the process rigor of a full audit and the fixes of a hardening tool.
- **37 controls.** C01–C20 unchanged; new: session management (C21), business logic and race conditions (C22), SSRF (C23), command/template injection, deserialization and XXE (C24), path traversal (C25), cryptography (C26), API and messaging surfaces — GraphQL, WebSocket, gRPC, webhooks, queues (C27), AI/LLM security (C28), resource exhaustion (C29), tenant isolation and data lifecycle (C30), client-side security (C31), cloud/IaC/containers (C32), supply chain and release integrity (C33), mobile (C34), desktop and local IPC (C35), memory safety and native code (C36), application-specific risks (C37). C01 now covers password reset, OAuth/OIDC, SAML and MFA bypass paths.
- **Process.** Profiles (quick/standard/deep) and an optional agent budget; a coverage ledger (`coverage-ledger.json`, control × surface); hunting waves with a coverage critic; independent verification of every candidate by a fresh agent; final record verification; independent fix verification; prior-run comparison with stable fingerprints (new / still-open / reopened / fixed-since); rejected candidates kept with reasons; incomplete runs say so. See `references/PROCESS.md`.
- **Sandbox.** `sandbox.mjs` runs target code in Docker with no network, no capabilities, read-only root, non-root user, env allowlist with dummy values and resource/time limits; networked installs and image pulls are separate consented steps; without Docker the skill asks before running anything. `references/SANDBOX.md`.
- **Dynamic checks.** `probe.mjs` checks a localhost app (headers, cookie flags, CORS reflection, error pages, rate limiting) and refuses non-loopback hosts. `references/DYNAMIC.md`.
- **Schema 2.0** and validator: 37 controls, fingerprints, verification, delta, sandbox and run status, ledger validation (`--ledger`).
- **Scanner.** Rule packs in `scripts/rules/` (180 rules for C21–C37 and more stacks, each with safe/unsafe examples run by the tests); overlapping signals merged per line; offline supply-chain checks (typosquat candidates, lockfile sources/integrity/install scripts); `--history` for secrets in git history. Core SSRF/exec/path/deserialization/TLS/randomness rules moved to C23–C26.
- **Inventory.** Surfaces and an applicability signal for every control (GraphQL, WebSocket, gRPC, webhooks, queues, AI SDKs/tools/vector stores/MCP, containers/Kubernetes/IaC, Android/iOS/React Native/Flutter, Electron/Tauri, native code); entry points for Spring, ASP.NET Core, Rails, Rust, Go and Electron IPC.
- **Stack guides** for Go, Java/Spring, .NET, Rust, Rails, mobile and Electron.
- **Tests.** `tests/` — node:test suites for every script (scanner rules, inventory, validator, sandbox with real containers, probe, supply chain). They found and fixed: go.mod/Gemfile never scanned, loopback-bound DB ports flagged, git/URL npm dependencies missed, router-level auth bleeding into earlier routes, NestJS class guards missed with stacked decorators.
- COMPLIANCE, REGULATED-DATA and FIXING updated for the new controls.
- **Test runs** on three assess cases (62 seeded issues). Fixes from the runs: JSON artifacts are always written and validated even when REPORT.md must be returned as text; comprehensive/audit/pre-launch requests never use the quick profile; real sub-agents are tried before falling back to sequential work; AI features trace every sink of model output (HTML, email, SQL, shell, tool arguments).

## 0.3.1 — 2026-11-30
- Agent SOC shows failed tool calls (PostToolUseFailure), approval waits (PermissionRequest), sub-agent starts (SubagentStart) and an inferred "thinking" state; the bundled demo is labelled as scripted. Verified against real headless Claude Code sessions with a sub-agent: every tool call, the sub-agent identity, the failure and the approval wait matched the session transcript.
- Agent SOC added in `agent-soc/`: a local three.js security-operations-center view of agent activity (Claude Code hook → collector → browser), with session recording and replay and a demo recording.
- SKILL Phase 0: optional live view with Agent SOC — asks the user before starting it, only when the hook is installed.

## 0.3.0 — 2026-11-30 (after eval iteration 2)
- New references: `REGULATED-DATA.md` (KVKK/GDPR/HIPAA/PCI expectations per control: need-to-know roles, field encryption, access audit trails, no personal data in logs/URLs, breach-check owner actions) and `COMPLIANCE.md` (SOC 2 / ISO 27001 / ASVS / PCI DSS mapping of the 20 controls).
- inventory.mjs: no longer crashes on `app.use('/x', require('./routes/x'))`; resolves inline-require mounts; **ROUTE ORDER warning** for routers mounted before a global auth guard; FastAPI `include_router` prefixes, `Depends(require_*)` auth hints, empty-path routes, pydantic body models as validation hints.
- scan.mjs: new rules for client-controlled tenant/user headers, Host-header-built links, non-constant-time secret comparison, schema passthrough (`.passthrough()`, `extra="allow"`), `startsWith('/')` redirect checks, raw SQL fragments from the request (`orderByRaw(req.query.sort)`), unanchored origin regexes, full-header logging, `issue_comment`/`workflow_run` triggers, Python `setattr` mass assignment, PyJWT verification disabled; PyPI advisory snapshot for requirements.txt; fewer false positives (PyJWT `decode` with `algorithms=`, `*_MINUTES`/`*_TTL` env names, stored original filenames); corrected axios advisory data.
- validate-report.mjs: `--report -` reads the report from stdin.
- All scripts print and record `script_version`.
- identity-and-access: read authorization helpers for fail-open logic; role-hierarchy checks for invites/role changes; schemas that let unknown keys through.
- FIXING: clear `fixed` vs `proposed` criteria; framework-free decision functions for testing when the framework cannot run.
- REPORTING: mixed in-repo/out-of-repo control statuses; risky-but-possibly-intended behaviour is a finding plus a question.
- python.md: FastAPI `debug=True` bypasses custom exception handlers, StaticFiles exposure, `hide_parameters`, worker-local rate limits, proxy headers.
- Evals: two harder cases (`saas-api-assess`, `fastapi-clinic-harden`).

## 0.2.0 — 2026-11-30 (after eval iteration 1)
- CSRF snippets (Express, Next.js): check the Origin allowlist before Fetch Metadata so allowlisted same-site SPAs work; guard only cookie-authenticated requests.
- CORS severity now accounts for SameSite session cookies (Lax/Strict → medium, None → high).
- scrypt: OWASP-equivalent parameter sets and Node `maxmem` note; built-ins accepted when packages cannot be installed.
- FIXING: guidance for no-network hardening (verifiable built-ins vs. proposed dependencies), stub-based handler tests, staged `git rm --cached`.
- REPORTING: context-dependent severity (hosting, DB role, `NEXT_PUBLIC_` usage), locations of fixed findings, what counts as "open", returning the report when file writes are refused.
- Next.js: `NEXT_PUBLIC_` secret severity split by whether client code references it.
- SKILL: run directory is fine in assess mode; workflow YAML parse check.
- scan.mjs: skips comment lines for non-secret rules, skips `${{ }}` assigned to `env:` keys, new `C20-yaml-plain-colon` rule.
- validate-report.mjs: `--report REPORT.md` checks that every finding and control appears and that no secret leaked into the prose.
- Fixture fix: acme-api `ci.yml` is now valid YAML so the CI finding is exploitable as intended.

## 0.1.0 — 2026-11-30
- Initial release: 20-control workflow (assess / harden / focused), control and stack references, fix protocol, reporting rules.
- Scripts: `inventory.mjs`, `scan.mjs`, `validate-report.mjs`, `report-schema.json` (Node 18+, no dependencies).
- Evals: `express-api-harden`, `nextjs-shop-assess` with ground truth and graders.
