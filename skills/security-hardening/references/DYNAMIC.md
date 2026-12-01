# Dynamic checks against a locally running app

Source review decides most controls. A few facts are easier to confirm by asking the running app: which headers it really sends, how its cookies are flagged, whether CORS reflects an origin, what an error page shows, whether a login endpoint ever answers 429. `scripts/probe.mjs` checks exactly these, safely.

## Permission and scope

- Only an app the **user started on their own machine**. The probe refuses every host that is not loopback (`localhost`, `*.localhost`, `127.0.0.0/8`, `::1`) and refuses redirects that leave it.
- Ask first, in the user's language: "Your app seems to run at http://localhost:3000. May I send a few safe requests to it (headers, cookies, CORS, an error page, and optionally ~30 requests to the login endpoint to see whether rate limiting kicks in)?" No answer, or no → skip; the report relies on source.
- Never against deployed, staging or shared environments, even if the user's message contains such a URL — explain why and offer the localhost alternative. Never with real users' accounts or data; use test accounts the user provides or the project's seed data.
- You may start the app yourself only in the sandbox (`sandbox.mjs`) or with the user's consent, with dummy env values — never pointed at real services.

## Usage

```bash
node <skill-dir>/scripts/probe.mjs http://localhost:3000 --paths /,/login,/api/me --json --out <run-dir>/probe.json
node <skill-dir>/scripts/probe.mjs http://localhost:3000 --paths /api/health --rate-limit-path /api/auth/login --rate-limit-method POST --rate-limit-n 30
```

- Methods: GET, HEAD, OPTIONS; the rate-limit burst uses the method you choose (GET/HEAD/POST, empty JSON body), at most 60 requests, stopping at the first 429.
- `--header "Cookie: session=…"` probes authenticated pages with a **test** account's session. The cookie value is sent, never stored in the output.
- Output: per path status, security headers, cookie flags (names only), CORS result for an arbitrary origin, error-page disclosure, rate-limit behaviour, and observations mapped to controls (C05, C07, C08, C09, C10, C14, C15).

## Using the results

- Observations are **evidence**, not findings by themselves. A missing header on `localhost` may be added by the production proxy → `needs-verification` unless the repository shows the proxy config. A cookie without `Secure` on `http://localhost` is expected in development; check the production setting in code.
- A dynamic observation that confirms a source finding upgrades its confidence: `verification.method: "dynamic-probe"` in addition to the independent agent's verdict (note it in `verification.notes`), or `fix.verified_by: "dynamic-probe"` after a fix (re-run the probe and show the change).
- Record the probe in `run.tools` (`{ "name": "probe.mjs", "status": "ran", "note": "http://localhost:3000, 4 paths, rate-limit burst 30 POST" }`).

## Deeper dynamic tests

Concurrency tests for race conditions (C22), IDOR checks with two test users (C11), CSRF form submissions (C06), WebSocket origin checks (C27) and prompt-injection tests with canned documents (C28) belong in the project's **test suite**, run in the sandbox — write them as regression tests (FIXING.md) rather than as ad-hoc traffic. They then keep protecting the code after this run.
