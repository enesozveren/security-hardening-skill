# Reporting

Three artifacts per run in `<run-dir>`: `findings.json` (machine-readable, validated), `coverage-ledger.json` (what was examined, by whom, and what was not) and `REPORT.md` (human-readable, derived from both). Write the JSON first; the prose must never disagree with it.

## findings.json (schema 2.0)

Schema: [../scripts/report-schema.json](../scripts/report-schema.json). Validate with
`node scripts/validate-report.mjs <run-dir>/findings.json --root <target> --ledger <run-dir>/coverage-ledger.json`.

```json
{
  "schema_version": "2.0",
  "run": {
    "target": "C:/work/acme-api",
    "commit": "3f2a9c1",
    "dirty": false,
    "mode": "harden",
    "profile": "standard",
    "verification": "per-candidate",
    "budget": null,
    "scope_paths": [],
    "date": "2026-12-01",
    "stacks": ["node", "express", "postgres"],
    "tools": [
      { "name": "inventory.mjs", "status": "ran" },
      { "name": "scan.mjs", "status": "ran" },
      { "name": "npm audit", "status": "unavailable", "note": "no lockfile" }
    ],
    "agents": { "hunters": 6, "critics": 2, "verifiers": 9, "rejection_checkers": 1, "arbiters": 0, "signal_checkers": 3, "waves": 1 },
    "signal_sampling": { "dismissed": 112, "sampled": 14, "sample_candidates": 0, "reopened_controls": [] },
    "sandbox": { "kind": "docker", "image": "node:20-bookworm-slim", "network": "none", "limits": "2 CPU, 2 GiB, 512 pids, 15 min" },
    "prior_runs": [".security-hardening/run-20261115-1030/findings.json"],
    "run_status": "complete",
    "limitations": ["Deployment configuration not in repository (proxy, TLS termination)."]
  },
  "controls": [
    {
      "id": "C11",
      "name": "IDOR / ownership checks",
      "status": "pass",
      "status_before": "fail",
      "summary": "All 7 id-taking endpoints now scope queries by the session user.",
      "evidence": ["src/routes/orders.js:21", "src/routes/orders.js:48"],
      "finding_ids": ["SH-003"]
    }
  ],
  "findings": [
    {
      "id": "SH-003",
      "fingerprint": "C11:src/routes/orders.js:order-read-without-owner-scope",
      "control": "C11",
      "related_controls": ["C02"],
      "title": "Any logged-in user can read any order by ID",
      "kind": "vulnerability",
      "severity": "high",
      "confidence": "confirmed",
      "locations": [{ "path": "src/routes/orders.js", "line": 21 }],
      "attacker": "any authenticated user",
      "evidence": "GET /orders/:id runs SELECT * FROM orders WHERE id = $1 with req.params.id and returns the row without comparing user_id to req.user.id.",
      "impact": "An authenticated user can enumerate sequential order IDs and read every customer's address and order contents.",
      "recommendation": "Scope the query by owner: WHERE id = $1 AND user_id = $2; return 404 when no row matches.",
      "verification": { "status": "verified", "method": "independent-agent", "notes": "verifier traced route → handler → query; no middleware adds an owner filter" },
      "delta": "still-open",
      "fix": {
        "status": "fixed",
        "summary": "Query scoped by user_id; 404 on miss.",
        "files": ["src/routes/orders.js", "test/orders.test.js"],
        "verification": "docker sandbox: npm test → 41 passed (new test: user B gets 404 for user A's order)",
        "run_verified": true,
        "verified_by": "test"
      }
    }
  ],
  "rejected_candidates": [
    { "fingerprint": "C04:src/db/report.js:raw-sql-in-report", "control": "C04", "title": "Raw SQL in the monthly report query", "reason": "Prisma tagged $queryRaw template: values are bound parameters, not string concatenation.",
      "rejection_check": { "status": "upheld", "second": { "verdict": "rejected", "method": "independent-agent", "evidence": "report.js:18 tagged $queryRaw template; month is a bound parameter, no $queryRawUnsafe on this path." } } }
  ],
  "fixed_since_prior": [
    { "fingerprint": "C05:src/views/profile.ejs:unescaped-bio", "prior_id": "SH-007", "title": "Stored XSS in profile bio", "evidence": "profile.ejs:14 now uses <%= %> (escaped); sink no longer present." }
  ],
  "owner_actions": [
    { "id": "OA-1", "finding_ids": ["SH-001"], "action": "Rotate the Stripe live secret key", "steps": "Stripe Dashboard → Developers → API keys → Roll key; update STRIPE_SECRET_KEY in the hosting environment; check Stripe logs for unknown API calls since <commit date>.", "verify": "Old key returns 401." }
  ],
  "needs_verification": [
    { "control": "C08", "question": "Does the production proxy redirect HTTP to HTTPS and send HSTS?", "how_to_check": "curl -sI http://<domain> should return 301/308 to https; curl -sI https://<domain> | grep -i strict-transport" }
  ]
}
```

### Rules (the validator enforces most of them)

**Controls**
- `controls` contains **all 37** IDs C01–C37 exactly once, in order (catalog: `scripts/lib/catalog.mjs`). Controls that do not apply are `not-applicable` with a reason — coverage is explicit, nothing is silently skipped.
- `status` ∈ `pass | partial | fail | needs-verification | not-applicable | not-assessed`. `status_before` only in harden mode, same set. `not-assessed` only in focused mode or in an incomplete run.
- `partial` / `fail` → at least one finding ID in `finding_ids`, and at least one of those findings is not yet fixed. `pass` → every linked non-hardening finding is `fixed`.
- `not-applicable` / `needs-verification` → `summary` explains why.
- `pass` → at least one `evidence` reference.
- **C37 (application-specific risks)** is never `not-applicable`. Use it for real risks that fit no other control (a feature's own trust rules, a domain-specific abuse case). `pass` with what you looked at when there is nothing to report.

**Findings**
- Every finding's `control` exists and lists the finding in its `finding_ids`; secondary controls go in `related_controls` (and the finding may be listed under them too).
- IDs: `SH-001`, `SH-002`, …; owner actions `OA-1`, …
- `fingerprint` = `<control>:<repo-relative file or component, lowercase>:<root-cause-slug>`, for example `C11:src/routes/orders.js:order-read-without-owner-scope`. It identifies the **root cause**, not the line, so it stays stable across runs and refactors that do not fix the bug. One root cause = one finding with several `locations`; two different root causes in one file get two slugs. Fingerprints are unique across `findings` and `rejected_candidates`.
- `kind` ∈ `vulnerability | missing-control | hardening`; `severity` ∈ `critical | high | medium | low | info`; `confidence` ∈ `confirmed | likely | needs-verification`.
- `attacker` names who can trigger it (unauthenticated, any user, tenant member, admin, local process, malicious package). Severity follows from it.
- `verification` (see PROCESS.md): every reported finding passed verification — `status: "verified"` — except in a run marked `incomplete`. `method: "independent-agent"` is the norm; critical/high findings in `standard` and `deep` profiles **must** be verified by a fresh agent. If the environment cannot start sub-agents, use `parent` and say so in `run.limitations`. `confirmed` confidence always requires `verified`.
- `delta` is required when `run.prior_runs` is non-empty: `new` (fingerprint not in any prior run), `still-open`, `reopened` (prior run had it fixed), `changed` (same root cause, different scope or severity).
- `fix.status` ∈ `fixed | proposed | owner-action | not-attempted | wont-fix`. In assess mode use `not-attempted` (or `owner-action`). `fixed` requires `files`, `verification` and `run_verified` (true only when tests/build actually ran after the fix — in the sandbox or with the user's consent). Fixed critical/high findings in `standard`/`deep` need `verified_by: "test"` (a regression test that fails before and passes after) or `"independent-agent"` (a fresh agent re-checked the fixed code).
- `locations[].path` is repository-relative with forward slashes and exists (unless the finding is about a **missing** file, then point to the closest relevant file or leave `locations` empty and say so in `evidence`).
- Evidence is short (a sentence or two plus the key expression), never a secret value. Redact as `sk_l…`.
- Fixed findings keep their **original** locations (where the problem was, at the reviewed commit); the post-fix code goes into `fix.files` and `fix.verification`, and into the control's `evidence` for the new `pass`.
- In the severity summary, "Open" means every finding whose `fix.status` is not `fixed` or `wont-fix` — `proposed` and `owner-action` are still open risk until someone acts.

**Rejected candidates and prior runs**
- Every candidate the verifier rejected goes into `rejected_candidates` with its fingerprint and the first verifier's reason. This is part of the evidence trail (it shows what was checked and why it is safe) and lets the next run skip the same unchanged claim — but only an upheld one.
- **Rejection check** (PROCESS.md): every rejected candidate carries `rejection_check`:
  - `{ "status": "upheld", "second": { verdict, method, evidence } }` — a second fresh verifier, who saw only the claim, also said `rejected`.
  - `{ "status": "upheld", "second": { "verdict": "confirmed" | "needs-verification", … }, "arbiter": { "verdict": "rejected", … } }` — the verifiers split and the arbiter upheld the rejection. An arbiter appears only after a split.
  - `{ "status": "pending", "reason": "…" }` — the check did not finish. Only in an `incomplete` run, and REPORT.md lists it under "Rejections not second-checked".
  - A rejection with no `rejection_check` is an error in a complete run and a warning in an incomplete one. `method` is `independent-agent`; `parent` only where sub-agents cannot be started (stated in `run.limitations`) — in every profile, quick included.
- An **overturned** rejection (the arbiter did not uphold it) is not a rejected candidate: it is a finding with `verification.rejection_check: { first_reason, first_batch?, second, arbiter }`, so the report shows that one verifier rejected it.

**Verification mode**
- `run.verification` ∈ `per-candidate | batched` (required). Default `per-candidate`.
- `batched` requires `run.confirmation_sampling` (and `per-candidate` forbids it):
  `{ "triggered": true, "batched_candidates": 24, "batched_rejections": 0, "sample": ["C10:…", "C15:…", "C29:…", "C31:…"], "changed": [], "escalated": false, "method": "sha256(fingerprint + run date), lowest 4" }`.
  `triggered` must be true when `batched_candidates` ≥ 20 and `batched_rejections` = 0. The sample holds at least max(3, ⌈15 % × eligible⌉) fingerprints (eligible = batched candidates not rejected; all of them when fewer). `changed` ⊆ `sample`; a non-empty `changed` requires `escalated: true`. Every sampled finding, and with `escalated` every batched finding, carries `verification.single_recheck: { verdict, method, evidence }` (in a complete run; an incomplete run may leave some open and says so). `incomplete_reason` explains a sample or escalation that did not finish.
- `batched`: the batch id (`B-01`, …) of a candidate's first verifier goes into `verification.batch` (findings) or `batch` (rejected candidates). A batch holds at most 6 candidates. A critical or high finding never carries a batch id — it was verified singly (directly, or after a batched verdict raised it). Batch ids in a `per-candidate` run are an error.
- `fixed_since_prior`: findings from a prior run whose fingerprint no longer applies, with evidence that the root cause is gone (not merely that nobody looked).

**Run**
- `run_status: "incomplete"` + `incomplete_reason` whenever the process could not finish (budget exhausted, verification not possible, critic never clean in standard/deep). An incomplete report says so in its first lines.
- `sandbox.kind`: `docker` (target code ran in the sandbox), `unsandboxed-with-consent` (the user approved running it on the host), `none-target-code-not-run` (no sandbox and no consent: nothing of the target was executed), `not-needed` (no target code had to run — assess runs that only read source).
- `agents` counts invocations (`rejection_checkers`, `arbiters` and `signal_checkers` separately); with a `budget` the total of all of them must not exceed it.
- `signal_sampling` (required): totals of dismissed-signal sampling — `dismissed` (scan signals hunters dropped without making them candidates), `sampled`, `sample_candidates` (sampled signals the re-checker turned into candidates or marked unsure), `reopened_controls` (controls whose dismissed signals were triaged again). With `--ledger` the totals must equal the ledger's `signal_triage` rows. A run without scan signals records zeros.

### coverage-ledger.json

```json
{
  "schema_version": "1.0",
  "profile": "standard",
  "units": [
    { "id": "U-001", "control": "C11", "surface": "GET /orders/:id", "kind": "endpoint", "status": "covered", "owner": "hunter-identity", "wave": 1,
      "evidence": ["src/routes/orders.js:21"], "fingerprints": ["C11:src/routes/orders.js:order-read-without-owner-scope"], "added_by": "seed" },
    { "id": "U-014", "control": "C27", "surface": "GraphQL schema (src/graphql/*)", "kind": "component", "status": "covered", "owner": "hunter-api", "wave": 1,
      "evidence": ["src/graphql/server.ts:12 depth limit 8", "src/graphql/resolvers/user.ts:30 field auth"], "added_by": "critic" },
    { "id": "U-020", "control": "C19", "surface": "backup configuration", "kind": "config", "status": "out-of-scope",
      "reason": "Backups are configured in the managed database console; recorded as needs_verification." }
  ],
  "waves": [ { "n": 1, "hunters": 6, "critic": { "result": "clean", "added_units": ["U-014"] } } ]
}
```

`signal_triage` (one row per control with dismissed signals): `{ "control": "C05", "dismissed": 41, "sampled": 3, "sample_candidates": 0, "reopened": false, "method": "…" }`. In a complete run `sampled` ≥ min(dismissed, max(3, ⌈5 % × dismissed⌉)); `sample_candidates` > 0 requires `reopened: true`; a shortfall needs a `reason` and an incomplete run.

Rules: units are `control × surface`; statuses `planned → assigned → covered | candidate | deferred | blocked | out-of-scope`. A complete run leaves no `planned`, `assigned` or `candidate` unit. `deferred`, `blocked`, `out-of-scope` need a reason. `covered` needs evidence and an owner. Every control reported `pass`/`partial`/`fail` has at least one covered unit, and every finding's fingerprint is linked to a unit. In `standard` and `deep` the last critic pass is `clean`.

### Mixed in-repo / out-of-repo controls
A control can have an in-repo part you can fix and an out-of-repo part you cannot see (C08: outbound TLS verification in code vs. HTTP→HTTPS redirect at the proxy; C10: app limiter vs. WAF; C19: IaC vs. provider console; C32: Terraform in the repo vs. resources created by hand). Status rules:
- In-repo part still broken → `fail`/`partial` with the finding, plus a `needs_verification` entry for the outside part.
- In-repo part correct (or fixed) and the deciding outside fact unknown → `needs-verification`; linked findings are allowed and are normally fixed or hardening.
- Both known and correct → `pass`.

### Product decisions vs. findings
When a behaviour is clearly risky but could conceivably be intended (an `admin` can grant `owner`, every staff role sees every patient, an AI agent can send email without confirmation), report it as a finding (`missing-control`, `confidence: likely`) **and** ask the question in `needs_verification`. Do not downgrade it to only a question — the owner should see it in the findings list.

### Context-dependent severity
Some impacts depend on facts outside the repository (hosting platform, database role, which code imports a module). Rate by the deployment the repository actually shows (README, config, IaC, CI deploy target); when another plausible deployment changes the impact, write both in `impact` ("on Vercel: not affected; self-hosted `next start`: middleware bypass → unauthenticated dashboard access"), set `confidence: likely`, and add a `needs_verification` entry for the deciding fact. Examples:
- SQL injection when the database role is unknown: the attacker can read at least everything the application can read — rate by that (high; critical when unauthenticated or when the app connects as a superuser).
- Uploads on read-only/ephemeral filesystems (Vercel, many containers): the write may fail in production, but rate by the code's behaviour and note the platform caveat; a feature that cannot work is also worth telling the owner.
- Framework CVEs that only affect self-hosted deployments: high if self-hosting is plausible from the repo (Dockerfile, `next start` in Procfile), medium with a platform note otherwise.
- `NEXT_PUBLIC_` secrets: see `stacks/nextjs.md` (client-referenced vs. server-only today).
- Prompt injection (C28): rate by what the model's tools can do for the attacker, not by the injection itself — an injectable summarizer with no tools is low; an injectable agent that can send email or query other users' data is high.

### When files cannot be written
If the environment refuses file writes for reports (for example when this skill runs inside a sub-agent with write restrictions), do not work around the restriction with shell tricks. Return the `REPORT.md` content (and the JSON files if those could not be written either) in your final message, and say where it should be saved.

## REPORT.md template

Write in the user's language. Keep it scannable: the scorecard and the top findings must fit on the first screen.

```markdown
# Security Hardening Report — <project>

**Target:** <path> @ <commit>(+dirty) · **Date:** <date> · **Mode:** assess | harden | focused · **Profile:** quick | standard | deep · **Verification:** per-candidate | batched · **Stack:** <stacks>
(Incomplete run: first line says so, with the reason and what was not covered.)

## Summary
<2–4 sentences: overall posture, the most important risks, what was fixed (harden mode), what the owner must do now, change since the last run.>

| Severity | Open | Fixed |
|---|---|---|
| Critical | n | n |
| High | n | n |
| Medium | n | n |
| Low | n | n |
| Info | n | n |

Since the last run: n new · n still open · n reopened · n fixed since.

## Release decision
**Ready to release** | **Fix these first** (Turkish: "Yayına hazır" / "Önce bunlar düzelmeli")
- Blocking: every open `critical` or `high` finding, and every owner action that closes a live exposure (leaked key to rotate, public database or bucket to close). One line each: ID, what, who acts (you / the developer).
- Not blocking but before the next release: open `medium` findings.
- The decision covers what was assessed; name what could not be verified (needs-verification items) so the owner decides knowingly.
Write this section for a non-technical owner: plain words, no jargon without a one-line explanation.

## Scorecard
Applicable controls first (C01–C37 order), then a compact list of not-applicable ones with their reasons.
| # | Control | Before | After | Findings |
|---|---|---|---|---|
| C01 | Authentication | ❌ fail | ✅ pass | SH-002, SH-005 |
...
(assess mode: one Status column. Icons: ✅ pass · 🟡 partial · ❌ fail · 🔍 needs-verification · ➖ not-applicable · ⏭ not-assessed)

## Owner actions (do these now)
1. **[OA-1] Rotate the Stripe live key** — why, where, how to verify.

## Findings
### SH-001 · Critical · vulnerability · C12 — <title>
**Where:** `path:line` · **Who can do it:** <attacker> · **Confidence:** confirmed · **Verified by:** independent agent · **Fix:** fixed | proposed | owner-action · **Since last run:** new
<evidence, 1–3 sentences>
**Impact:** ...
**Fix / recommendation:** ... (harden: what changed, how it was verified, whether tests actually ran)

(order: severity, then control ID)

## Needs verification
| Control | Question | How to check |

## Fixes applied (harden mode)
| Finding | Files | Verification | Ran in |
Plus: new dependencies added, env variables introduced (also in .env.example), checks run before/after and their results, sandbox used.

## Rejected candidates
| Fingerprint | Why it is not a vulnerability | Second check |
(Short; shows what was checked and ruled out. Second check: "upheld (2 verifiers)" or "upheld by arbiter" with one line on the decisive point. A finding whose rejection was overturned says so in its own entry: "first rejected, overturned by arbiter".)

## Rejections not second-checked
Only in an incomplete run with `rejection_check` missing or `pending` (Turkish heading: "İkinci kontrolden geçmemiş retler"). One row per fingerprint with the first verifier's reason and why the check did not run. Say plainly that these are not settled: one verifier rejected them, nobody re-checked. The next run verifies them again. The validator fails the report if this section or one of the fingerprints is missing.

## Coverage and limitations
- Profile, verification mode, waves, agents used (hunters / critics / verifiers / rejection checkers / arbiters / signal checkers), budget. Rejection check: n upheld · n overturned · n not checked.
- Dismissed signals (Turkish: "Elenen sinyaller"): n dismissed · n sampled · n candidates from the sample, and which controls were reopened.
- Batched mode: confirmation sampling — triggered or not (n batched candidates, n rejected), sample size, changed verdicts, escalated or not.
- Ledger summary: units covered / deferred / blocked / out-of-scope, with the reasons for anything not covered.
- Entry points examined: n (list or appendix), tools run / unavailable, sandbox, areas not reviewed, assumptions.
- This assessment covers the controls listed; it is not a guarantee that no other vulnerabilities exist.

## Appendix: endpoint matrix
<condensed table>
```
