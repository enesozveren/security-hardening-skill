---
name: security-hardening
description: Security assessment and hardening for applications — web apps, APIs, AI/LLM features, mobile and desktop apps, infrastructure-as-code and native code. Checks 37 controls (authentication, sessions, authorization, IDOR, input validation, SQL/NoSQL/command/template injection, deserialization, XSS, CSRF, CORS, SSRF, path traversal, business logic and race conditions, GraphQL/WebSocket/gRPC/webhooks, prompt injection and AI agents, cryptography, secrets, file upload, rate limiting and DoS, tenant isolation, headers, cookies, TLS, logging, dependencies and supply chain, CI/CD, cloud/Docker/Kubernetes/Terraform, mobile, Electron, memory safety, backups, and app-specific risks), with a coverage ledger, hunting waves, a coverage critic and independent verification of every finding; produces a scorecard and evidence-backed findings, and applies minimal fixes verified in a sandbox when asked. Use whenever the user wants to find and fix security problems in their own code, harden before launch, asks "is my app secure", wants a security review, audit, pentest-style review, OWASP check or checklist, reviews a PR for security, or says "güvenlik açıklarını bul ve düzelt", "zafiyet taraması yap", "güvenlik kontrolü", "uygulamayı güvenli hale getir", "harden this repo" — even if no specific control is named. Works for any stack; has dedicated guides for Next.js, Node, Python, PHP/Laravel, Go, Java/Spring, Rails, .NET, Rust, mobile and Electron.
---

# Security Hardening

Assess an application against 37 security controls, prove every gap with source evidence that an independent agent has re-checked, keep an explicit record of what was and was not examined, and — when the user wants it — close the gaps with the smallest safe changes, verified by running the project's own checks in a sandbox.

It reports exploitable vulnerabilities **and** missing or misconfigured defenses, labelled honestly so a missing header never looks like a critical bug. Coverage grows with the target: controls that do not apply are marked not-applicable with a reason, and anything real that fits no control goes to C37 instead of being dropped.

## When the request arrives

Pick the mode from the user's words. If it is genuinely unclear whether code may be changed, ask once before editing anything.

| Mode | Trigger words | What happens |
|---|---|---|
| **assess** | "tara", "kontrol et", "rapor", "audit", "review", "check", "sadece raporla" | Phases 0–6. No target source is modified. |
| **harden** | "düzelt", "fixle", "güvenli hale getir", "fix", "harden", "remediate" | Phases 0–8. Findings are fixed, verified and re-scored. |
| **focused** | names one or a few controls or a diff ("CORS'u kontrol et", "bu PR'ı incele", "rate limit var mı") | Only those controls or that diff (scoped run). Same evidence, verification and fix rules; everything else `not-assessed` / `out-of-scope`, and the report says it is partial. |

Pick the **profile** (breadth and redundancy, never the evidence bar) — see [PROCESS.md](references/PROCESS.md):
- `quick` — only when the user asks for a quick look ("hızlı bak", "kısaca") or for a re-run of a small change.
- `standard` — default, and the minimum whenever the user asks for a comprehensive review, an audit or a pre-launch check ("kapsamlı", "denetim", "audit", "SOC 2", "canlıya çıkmadan önce", "tüm repo").
- `deep` — high stakes: payments, health or other regulated data, "derinlemesine", "her şeyi", or the user asks for maximum rigor.

Pick the **verification mode** (`run.verification`) — see [PROCESS.md](references/PROCESS.md#verification-mode):
- `per-candidate` — default: one fresh verifier per candidate.
- `batched` — only when the user asks for lower cost or batched verification ("gruplu doğrula", "maliyeti düşür"), or agrees to it when a set budget cannot fund per-candidate verification. Critical and high candidates are still verified one by one; medium, low and info share a verifier, at most 6 per verifier.

The user must own the code or be authorized to assess it. This skill works on source, local configuration and — with permission — an app the user runs on their own machine. It never attacks deployed systems, never sends traffic to production or shared environments, and never uses real user data.

## The controls

C01–C20 are the core checklist; C21–C37 extend it. Each control has a stable ID used in findings, the ledger, the scorecard and commit messages. Read the reference section for a control before assessing it — the pass criteria, false-positive traps and severity guides there are what make the result trustworthy. The catalog in code: [scripts/lib/catalog.mjs](scripts/lib/catalog.mjs).

| ID | Control | Reference |
|---|---|---|
| C01 | Authentication (incl. password reset, OAuth/OIDC, SAML, MFA) | [identity-and-access.md](references/controls/identity-and-access.md) |
| C02 | Authorization (RBAC / permissions) | identity-and-access.md |
| C10 | Rate limiting & abuse protection | identity-and-access.md |
| C11 | IDOR / ownership checks | identity-and-access.md |
| C21 | Session management | identity-and-access.md |
| C22 | Business logic, workflow integrity & race conditions | [business-logic.md](references/controls/business-logic.md) |
| C03 | Input validation | [input-and-injection.md](references/controls/input-and-injection.md) |
| C04 | SQL / NoSQL injection | input-and-injection.md |
| C05 | XSS | input-and-injection.md |
| C13 | File upload validation | input-and-injection.md |
| C23 | SSRF & outbound requests | input-and-injection.md |
| C24 | Command, code & template injection, unsafe deserialization, XXE | input-and-injection.md |
| C25 | Path traversal & filesystem safety | input-and-injection.md |
| C06 | CSRF | [browser-and-transport.md](references/controls/browser-and-transport.md) |
| C07 | CORS | browser-and-transport.md |
| C08 | HTTPS / HSTS / TLS | browser-and-transport.md |
| C09 | Secure cookies | browser-and-transport.md |
| C15 | Security headers | browser-and-transport.md |
| C31 | Client-side security | browser-and-transport.md |
| C12 | Secret management | [data-and-secrets.md](references/controls/data-and-secrets.md) |
| C18 | Database security | data-and-secrets.md |
| C19 | Backup & recovery | data-and-secrets.md |
| C26 | Cryptography usage | data-and-secrets.md |
| C30 | Tenant isolation & data lifecycle | data-and-secrets.md |
| C14 | Error / exception handling | [operations.md](references/controls/operations.md) |
| C16 | Logging & audit logs | operations.md |
| C17 | Dependency security (known vulnerabilities) | operations.md |
| C20 | CI/CD security | operations.md |
| C29 | Resource exhaustion & availability | operations.md |
| C33 | Supply chain & release integrity | operations.md |
| C27 | API & messaging surfaces (GraphQL, WebSocket, gRPC, webhooks, queues) | [api-and-messaging.md](references/controls/api-and-messaging.md) |
| C28 | AI / LLM security | [ai-and-llm.md](references/controls/ai-and-llm.md) |
| C32 | Cloud, IaC, container & deployment configuration | [platform.md](references/controls/platform.md) |
| C34 | Mobile app security | platform.md |
| C35 | Desktop apps & local IPC | platform.md |
| C36 | Memory safety & native code | platform.md |
| C37 | Application-specific risks | business-logic.md |

Cross-cutting references:
- [REGULATED-DATA.md](references/REGULATED-DATA.md) — health, national-ID, financial or children's data, or KVKK/GDPR/HIPAA/PCI mentioned: raises the bar for C02, C11, C12, C13, C16, C18, C19, C26, C28, C30.
- [COMPLIANCE.md](references/COMPLIANCE.md) — SOC 2, ISO 27001, ASVS, PCI DSS or an audit mentioned: mapping for a "Compliance mapping" report section.
- Stack guides in `references/stacks/`: [nextjs](references/stacks/nextjs.md), [node-server](references/stacks/node-server.md) (Express, Fastify, NestJS, Hono, Koa), [python](references/stacks/python.md) (Django, FastAPI, Flask), [php-laravel](references/stacks/php-laravel.md), [go](references/stacks/go.md), [java-spring](references/stacks/java-spring.md), [rails](references/stacks/rails.md), [dotnet](references/stacks/dotnet.md), [rust](references/stacks/rust.md), [mobile](references/stacks/mobile.md), [electron](references/stacks/electron.md), [baas-and-builders](references/stacks/baas-and-builders.md) (Supabase, Firebase, Appwrite, PocketBase, Convex; apps generated with Lovable, Bolt, Replit, v0, Cursor). Read the ones the inventory reports.

## Workflow

### Phase 0 — Scope and safety

1. Resolve the target root (absolute path) and confirm it is the user's application. Note `scope_paths` for scoped runs (named folders, one service, or a diff: `git diff --name-only <base>...HEAD`). Identify from the repository how the app was built and where it runs — app builder (Lovable, Bolt, Replit, v0), backend service (Supabase, Firebase), hosting — because that decides where the real security boundary is (for Supabase/Firebase apps it is the RLS policies and security rules, not the API code). Settings you cannot see become needs-verification items; ask the user only when the answer changes what you assess.
2. Record the git state: `git rev-parse HEAD`, `git status --porcelain`. In harden mode with a dirty tree, tell the user which files are already modified; do not mix your fixes into their uncommitted work without saying so.
3. Create the run directory `<target>/.security-hardening/run-<YYYYMMDD-HHMM>/` and add `.security-hardening/` to `<target>/.git/info/exclude` (local-only ignore; the project's `.gitignore` is untouched). Allowed in assess mode — the run directory is not part of the app. If the target is not a git repo, or the user asked for nothing to be written inside it, write the run directory outside the target and say where.
4. Choose the profile, the verification mode and, if the user set one, the budget (PROCESS.md). Look for prior runs in `<target>/.security-hardening/run-*/`.
5. Check the sandbox: `node <skill-dir>/scripts/sandbox.mjs detect`. Note whether target code can run isolated ([SANDBOX.md](references/SANDBOX.md)); ask the no-Docker question only when you actually need to run target code.
6. Never print a secret value anywhere — chat, report, ledger, logs. Redact to the first 4 characters plus `…` (for example `sk_l…`).
7. **Optional live view (Agent SOC).** Agent SOC (the `agent-soc/` folder of the security-hardening-skill repository) shows agents working in a 3D security operations center, fed by a Claude Code hook. Watching is the user's choice, so ask, and ask only when it is available:
   - Check whether the hook is installed: search the Claude Code settings files (`~/.claude/settings.json`, `<target>/.claude/settings.json`, `.claude/settings.local.json`) for `soc-hook.mjs`. Not found → say nothing about it and continue.
   - Check whether it is already running: `curl -s http://127.0.0.1:4317/api/health` (or `$AGENT_SOC_URL/api/health`). Running → just mention the view is live at `http://127.0.0.1:5173` and continue.
   - Installed but not running → ask once, in the user's language, before Phase 1: "Agent SOC is installed. Do you want to watch this run live in the 3D view?" Yes → start `npm run collector` and `npm run dev` in the Agent SOC folder (the folder of the `soc-hook.mjs` path you found) as background processes and give the URL. No, or a non-interactive run → continue without it; the hook stays silent when the collector is off.
   - Never install the hook, change settings, or start servers without that yes. The audit itself never depends on Agent SOC.

### Phase 1 — Inventory (deterministic)

```bash
node <skill-dir>/scripts/inventory.mjs <target> --out <run-dir>/inventory.json
```

It detects stacks and frameworks; lists entry points (HTTP routes, server actions, controllers, GraphQL, WebSocket, gRPC, webhooks, queue consumers, scheduled jobs, CLI commands, Electron IPC, mobile components) with auth/role/validation/ownership hints; finds the configuration that matters (middleware, framework config, Dockerfiles, compose, Kubernetes, IaC, CI workflows, env files and whether git tracks them, AI SDK usage); and gives an `applicability` hint for every control.

The inventory is a map, not a verdict. Regex detection misses routes registered dynamically and can mislabel auth. Skim the source tree yourself and add anything it missed — an entry point nobody looked at is the most common reason a control is wrongly marked `pass`.

### Phase 2 — Signals (deterministic)

```bash
node <skill-dir>/scripts/scan.mjs <target> --out <run-dir>/signals.json [--history]
```

Rule packs mapped to all 37 controls plus deterministic detectors (crypto misuse, deserialization and code-execution sinks, SSRF sinks, malicious/typosquat packages and install scripts, Electron/Android/IaC misconfiguration; `--history` scans git history for secrets). Every hit is a **signal to triage**, never a finding by itself; the control references explain the common false positives.

Then use the real tools the project already has, when installed — they beat regex: `npm audit --json` / `pnpm audit` / `yarn npm audit`, `pip-audit`, `composer audit`, `osv-scanner`, `govulncheck`, `cargo audit`, `bundle audit`, `dotnet list package --vulnerable`; secrets `gitleaks detect` / `trufflehog git file://.`; CI `zizmor`, `actionlint`; SAST `semgrep --config auto`; IaC `checkov`, `trivy config`, `hadolint`, `kube-linter`. Confirm workflow files parse. These read the repository; they do not execute target code. Do not install tools without asking; missing tools go into `run.limitations`.

### Phase 3 — Applicability and coverage ledger

Decide every control's applicability (inventory hint + your reading); not applicable → status `not-applicable` with the reason. Seed `<run-dir>/coverage-ledger.json` with units (control × surface) for the rest, following [PROCESS.md](references/PROCESS.md). Carry prior-run records as PROCESS.md describes.

### Phase 4 — Hunting waves and coverage critic

Assign units to hunter agents grouped by control reference, with the hunter prompt from PROCESS.md: they read code, return structured candidates and unit outcomes, and never write files. Start real sub-agents whenever the platform offers a way to (Task/Agent tool or equivalent); fall back to doing the steps yourself only when starting one is refused or unavailable, and say so in `run.limitations`. After each wave a critic looks for what nobody examined. For AI features (C28), trace every place model output goes — rendered HTML or markdown, emails, SQL, shell commands, file paths, URLs, tool arguments — not only the prompt inputs. Hunters return every signal they dismiss; after each wave a random sample per control (at least 3 or 5 %) goes to a fresh signal re-checker that does not see the dismissal reason — a real candidate in the sample sends that control's dismissed signals back for triage (PROCESS.md, dismissed-signal sampling). Repeat per profile until the critic is clean. Per-endpoint controls (C02, C03, C06, C10, C11, C21, C22) use an endpoint × control matrix so gaps are visible instead of guessed. Check framework defaults (stack files) before keeping a candidate — reporting a defense the framework already provides is the fastest way to lose the user's trust.

### Phase 5 — Independent verification

Every candidate goes to a fresh verifier agent that sees the claim but not the hunter's reasoning and tries to refute it from source — one verifier per candidate (`per-candidate`), or, in `batched` mode, one per critical/high candidate and at most 6 medium/low/info candidates of one control group per verifier, with a prompt that makes it judge each claim on its own. A batched verdict of critical or high is re-verified singly. When 20 or more batched candidates produce no rejection at all, a random sample of the batched confirmations (at least 3 or 15 %) is re-verified singly; if any verdict changes, every batched confirmation is (confirmation sampling). Confirmed → finding; outside fact missing → `needs-verification`.

**Rejection check (every profile, both modes).** A rejection is never final on one verifier's word. Every rejected candidate goes, alone, to a **second fresh verifier** that sees only the claim — not the hunter's reasoning, not the first verifier's reason, not that it was rejected. Both reject → the rejection is upheld (`rejected_candidates` with `rejection_check`). They split → a fresh **arbiter** sees both verifiers' evidence and decides from source; only an arbiter's rejection keeps it rejected, otherwise it is a finding. This keeps a real vulnerability from being refuted by mistake and left in the report as "rejected". The check is part of the verification reserve of the budget; if the budget runs out, the run is `incomplete` and the unchecked rejections are listed separately — never dropped silently. Prompts and rules: PROCESS.md.

In standard and deep, a fresh agent re-checks the drafted records against source before the report (PROCESS.md).

**Control status values**
- `pass` — the defense exists, is correct, and covers every place it must. Cite evidence (file:line).
- `partial` — the defense exists but has gaps.
- `fail` — the defense is missing or broken where it matters.
- `needs-verification` — the deciding fact is outside the repository (proxy, CDN, cloud console, store settings, branch protection). State the fact and how the owner checks it.
- `not-applicable` — with a reason. Never for C37.
- `not-assessed` — focused mode or an incomplete run only.

`partial` and `fail` always link to at least one finding. A `pass` never hides an open finding.

**Finding kinds**
- `vulnerability` — an attacker can actually do something they should not.
- `missing-control` — a required defense is absent, but exploitation needs another condition.
- `hardening` — defense in depth.

**Severity** — calibrated to demonstrated impact, not to how it sounds:
- `critical` — unauthenticated code execution, full database access, arbitrary account takeover, a live production secret in the repo, cross-tenant takeover.
- `high` — authentication bypass, cross-user / cross-tenant read or write, stored XSS against other users, privilege escalation, CI running untrusted code with secrets, SSRF to cloud credentials, an AI agent that an outside document can make act with another user's data.
- `medium` — a real boundary violation with limited blast radius or uncommon preconditions; missing brute-force protection on login; a race that repeats a limited benefit.
- `low` — limited disclosure, weak but not broken settings.
- `info` — hardening notes with no direct path to harm.

Confidence is separate: `confirmed` (source path fully traced and independently verified), `likely` (one runtime fact unverified), `needs-verification` (deciding fact outside the repo).

### Phase 6 — Report

Write `<run-dir>/findings.json` ([report-schema.json](scripts/report-schema.json), rules in [REPORTING.md](references/REPORTING.md)) and the final `coverage-ledger.json`, then validate:

```bash
node <skill-dir>/scripts/validate-report.mjs <run-dir>/findings.json --root <target> --ledger <run-dir>/coverage-ledger.json
```

Every script prints its version; record it in `run.tools`. Fix every validation error. `findings.json` and `coverage-ledger.json` are always written and validated — even when the environment refuses to let you write `REPORT.md` (then return the report as text, see REPORTING.md); a report without validated JSON is an incomplete run. Then write `<run-dir>/REPORT.md` from the JSON using the REPORTING.md template (Turkish if the user writes Turkish, otherwise English) and re-run the validator with `--report <run-dir>/REPORT.md` (or `--report -` with the report on stdin when files cannot be written). Every report ends its summary with a **release decision** — "ready to release" or "fix these first" with the blocking items — written so a non-technical owner can act on it. In assess mode, stop here and present the release decision, summary, scorecard and owner actions.

### Phase 7 — Fix (harden mode)

Read [FIXING.md](references/FIXING.md) before the first edit. In short:
- Priority: critical → high vulnerabilities, then missing controls, then hardening.
- Smallest change that enforces the invariant at the last trusted decision point (the server, not the UI). Prefer the framework's mechanism, then a dependency the project already has, then a well-known library (adding a standard one such as `helmet`, `express-rate-limit`, `zod` is fine; say so).
- Preserve legitimate behaviour. Changes that can break real users (CSP enforcement, CORS origins, auth on a previously public route, rate-limit thresholds, `SameSite=Strict`, AI tool confirmations) go in their safe form and are flagged as owner decisions.
- Fail closed: a missing secret stops the app at startup, never falls back to a default.
- Owner actions, never done by you: rotating or revoking secrets, rewriting git history, cloud/CDN/database-server/store/branch-protection settings, backups. Give exact steps.
- Do not commit unless asked. If asked: one commit per control, `fix(security): C11 enforce order ownership`.

### Phase 8 — Verify and re-score

1. Run the project's checks — tests, type-check, lint, build — **in the sandbox** (`sandbox.mjs run`), or on the host only with the user's consent ([SANDBOX.md](references/SANDBOX.md)). Report failures honestly; never weaken or skip tests to make them pass.
2. Add a regression test for each fixed vulnerability when the project has a test setup (it fails before the fix and passes after).
3. Independent fix verification per profile (PROCESS.md): a fresh agent checks that the root cause is gone and nothing new opened.
4. Optional dynamic confirmation against an app the user started locally, with permission ([DYNAMIC.md](references/DYNAMIC.md)).
5. Re-run `scan.mjs`; update `findings.json` (`fix.*`, control `status` with `status_before`), the ledger, re-validate, regenerate `REPORT.md` with the before → after scorecard and the delta since the last run.
6. Show the user: scorecard, what was fixed (files), what they must do (owner actions), what still needs verification, what was not covered and why.

## Principles

- **Evidence over checklists.** Every status and finding cites file:line or a command result. "Probably fine" is not `pass`.
- **Independent verification.** The agent that found a candidate does not get to confirm it, and one verifier does not get to bury it: every rejection is checked by a second fresh agent.
- **Coverage is explicit.** The ledger shows what was examined, by whom, and what was deferred, blocked or out of scope. Never call an application "secure"; say which controls passed with what evidence.
- **Framework-aware.** Know the defaults (stack files) and look where code steps around them.
- **Honest severity.** A missing header is not critical. A trivially reachable IDOR is not "medium because it needs login".
- **Run target code only in a sandbox** or with explicit consent. Never touch deployed systems.
- **Redact secrets everywhere.** Reports get shared.
- **Minimal, reviewable fixes.** The user should understand each diff in a minute.

## Files in this skill

- `references/controls/*.md` — the 37 controls: pass criteria, how to check, false-positive traps, severity, fixes.
- `references/stacks/*.md` — framework defaults, sinks and fix snippets per stack.
- `references/PROCESS.md` — profiles, verification mode, budget, prior runs, ledger, hunter/critic/verifier/batched-verifier/arbiter prompts, rejection check.
- `references/SANDBOX.md` — running target code safely; `references/DYNAMIC.md` — localhost-only dynamic checks.
- `references/REPORTING.md` — findings and ledger rules, REPORT.md template (C37 guidance lives in controls/business-logic.md). `references/FIXING.md` — fix protocol.
- `references/REGULATED-DATA.md`, `references/COMPLIANCE.md` — regulated data and compliance mapping.
- `scripts/inventory.mjs`, `scripts/scan.mjs` (+ `scripts/rules/`), `scripts/sandbox.mjs`, `scripts/probe.mjs`, `scripts/validate-report.mjs`, `scripts/report-schema.json`, `scripts/lib/`.
- `tests/` — the scripts' own tests: `node --test "tests/*.test.mjs"` (Node 21+; on Node 18–20 `node --test tests/`).
