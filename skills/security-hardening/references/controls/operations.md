# Operations controls

C14 Error / exception handling · C16 Logging and audit logs · C17 Dependency security · C20 CI/CD security · C29 Resource exhaustion and availability · C33 Supply chain and release integrity

Boundaries: C17 owns known-vulnerable dependency versions, C33 owns where packages come from and whether builds and releases are verifiable; C20 owns CI secrets, triggers and permissions; C10 owns rate limiting, C29 owns the cost of a single request and missing bounds.

## Contents
- [C14 Error and exception handling](#c14-error-and-exception-handling)
- [C16 Logging and audit logs](#c16-logging-and-audit-logs)
- [C17 Dependency security](#c17-dependency-security)
- [C20 CI/CD security](#c20-cicd-security)
- [C29 Resource exhaustion and availability](#c29-resource-exhaustion-and-availability)
- [C33 Supply chain and release integrity](#c33-supply-chain-and-release-integrity)

---

## C14 Error and exception handling

### Pass criteria
- A central error handler exists (Express error middleware, Fastify `setErrorHandler`, NestJS exception filter, Next.js `error.tsx`/`global-error.tsx` + consistent route-handler error responses, Django/DRF exception handler, Laravel `Handler`/`withExceptions`).
- In production, clients receive a generic message and a correlation/request ID — never stack traces, SQL errors, ORM error details, file paths, environment values, or upstream API error bodies.
- Debug modes are off in production and cannot be switched on by request: Django `DEBUG=False`, Flask `debug=False` (the Werkzeug debugger is remote code execution), Laravel `APP_DEBUG=false`, no `app.use(errorhandler())` (the `errorhandler` package) in production, Express `NODE_ENV=production` set (otherwise the default handler prints stacks).
- Errors are logged server-side with context (C16) but without secrets.
- Unhandled promise rejections / uncaught exceptions are handled (logged, process restarted by the supervisor) rather than silently ignored.
- Error handling fails closed: an exception in an authorization check denies access, it does not skip the check (`try { checkAccess() } catch { /* ignore */ }` is a finding under C02).
- Validation errors return field-level messages without echoing internal schema/state.

### How to check
Search for error middleware (`(err, req, res, next)`), `res.status(500).json({ error: err` / `err.message` / `err.stack`, `catch (e) { return ... e.message`, `DEBUG = True`, `debug=True`, `APP_DEBUG`, `traceback.format_exc()` in responses, `console.error` only in catch without response. Check `.env.example`/Dockerfile/compose for `NODE_ENV`, `DEBUG`, `APP_ENV`.

### False-positive traps
- Next.js production builds replace server error messages with a digest in `error.tsx`; **route handlers** returning `e.message` do leak.
- Express's default handler hides the stack when `NODE_ENV=production`; it is still a finding if production env is not guaranteed — report `low` with the condition.
- Returning `err.message` for **expected** domain errors created by the app (`throw new AppError('Insufficient balance')`) is fine; the issue is unexpected errors (DB, library, runtime).

### Severity guide
Werkzeug/Django/Laravel debug page reachable in production: **critical/high** (code execution / secrets). Stack traces / SQL errors to clients: **low–medium** (medium when they include query text, paths, or secrets). Missing central handler: `missing-control` **low**. Fail-open auth on exceptions: **high** (under C02).

### Fix patterns
A central handler that logs the full error with a request ID and returns `{ error: 'Internal server error', requestId }`; typed application errors for expected cases; environment-driven debug flags defaulting to off.

---

## C16 Logging and audit logs

### Pass criteria
- **Security events are logged** with who (user ID / actor), what, when, from where (IP, user agent) and outcome: login success/failure, logout, MFA changes, password change/reset, email change, role/permission changes, user creation/deletion, admin actions, data export, data deletion, payment/billing events, API key creation/revocation, access-denied events (403s on authz checks).
- **Audit logs** for critical business operations are durable and tamper-resistant (append-only table, separate store, or log pipeline the app cannot rewrite) — at minimum written to a dedicated table/stream, not just `console.log`.
- **No sensitive data in logs**: passwords, tokens, session IDs, API keys, full card numbers, secrets, full request bodies of auth endpoints, and (per KVKK/GDPR) unnecessary PII. Logger redaction configured (pino `redact`, winston format filter, structlog processors, Laravel `$dontFlash`/log context filtering).
- **Log injection** is prevented: user input in log lines is structured (JSON fields) or newline-escaped.
- Structured logger in use (pino, winston, bunyan, structlog, Monolog) with levels; production log level not `debug` with request bodies.
- Retention and access to logs are defined (often `needs-verification`).
- **Suspicious activity raises an alert, not just a log line**: bursts of failed logins (per account and per IP), rate-limit hits on auth endpoints, password resets for many accounts, admin/role changes, API key creation, mass exports, repeated 403s from one actor, and webhook signature failures reach a person — an error tracker or APM alert rule (Sentry, Datadog, CloudWatch/Azure Monitor alarms, Grafana), a log-pipeline alert, or at least a notification hook (email/Slack) the app calls. A log nobody reads does not stop an attack in progress.

### How to check
1. Find the logger and its configuration (`pino(`, `winston.createLogger`, `logging.getLogger`, `Log::`). Look for redaction config.
2. Search for logging of sensitive values: `log(...password`, `console.log(req.body)`, `console.log(session)`, `logger.info({ token`, `print(request.headers)`, logging of full `req`/`headers` (includes cookies and Authorization).
3. For each security event in the list above, find the handler (endpoint matrix) and check whether it records an event. Note which are missing.
4. Check for an `audit_logs`/`activity_log` table or service (`spatie/laravel-activitylog`, `django-auditlog`, `paper_trail`-like packages).
5. Look for alerting: error-tracker/APM SDKs (`@sentry/`, `dd-trace`, `newrelic`, `@opentelemetry/`), alarm definitions in IaC (`aws_cloudwatch_metric_alarm`, `aws_cloudwatch_log_metric_filter`, Azure `Microsoft.Insights/metricAlerts`, Grafana alert rules), or code that notifies on security events (failed-login counter that emails/Slacks, rate-limit `handler` that reports). Alert rules usually live outside the repo → `needs-verification` with the exact question ("Is there an alert when one account has more than N failed logins in M minutes?").

### Severity guide
Passwords/tokens written to logs: **high** if logs are shipped to third parties or broadly accessible, else **medium**. No audit trail for admin/role/data-deletion actions: **medium** `missing-control`. No login failure logging: **low–medium**. Security events logged but no alerting anywhere visible: **low** `missing-control` plus a `needs_verification` entry (raise to **medium** for apps holding payments, health or other regulated data). Log injection: **low**.

### Fix patterns
Add a small `audit(event, { actorId, targetId, ip, meta })` helper writing to a dedicated table or structured log stream, call it from the critical handlers; configure logger redaction paths (`req.headers.authorization`, `req.headers.cookie`, `*.password`, `*.token`); replace `console.log(req.body)` with field-level logging. Creating a new DB table requires a migration — make it, and mark running it in production as owner action.

---

## C17 Dependency security

### Pass criteria
- A lockfile is committed for every package manager in use (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lockb`/`bun.lock`, `poetry.lock`/`uv.lock`/pinned `requirements.txt`, `composer.lock`, `go.sum`, `Cargo.lock`) and CI installs from it (`npm ci`, `pnpm install --frozen-lockfile`).
- No production dependency has a known **high/critical** vulnerability that is reachable, and medium ones have a plan.
- No deprecated/abandoned packages with security relevance (`request`, `csurf`, `node-serialize`, `crypto-js` for password hashing, `jsonwebtoken` < 9, `xmldom` old, `event-stream` 3.3.6, etc.).
- No suspicious packages: typosquats of popular names, packages with install scripts from unknown publishers, git/URL dependencies pointing at personal forks or mutable branches.
- Automated updates are configured (Dependabot/Renovate) and a scan runs in CI (C20).
- Framework versions are within supported ranges (Next.js, Django, Laravel, Node.js runtime itself in `engines`/`.nvmrc`/Dockerfile base image).

### How to check
1. Run the ecosystem's audit (prefer `--omit=dev` / production scope first, then full):
   - `npm audit --omit=dev --json`, `pnpm audit --prod --json`, `yarn npm audit --environment production --json` (Yarn Berry) / `yarn audit --groups dependencies --json` (Yarn 1)
   - `pip-audit -r requirements.txt` or `pip-audit` in the venv; `uv pip audit` if available
   - `composer audit --format=json`
   - `osv-scanner scan --lockfile=<file>` for any ecosystem
   These call the registry's advisory API (package names and versions only). If there is no lockfile, npm can create one without installing: `npm install --package-lock-only --ignore-scripts` — this needs network access; ask first in assess mode, and do not keep the generated lockfile unless the user wants it.
2. Without network or tools, read the manifest and flag versions you know are vulnerable, with the CVE/GHSA ID and the fixed version — mark confidence `likely` and say the audit could not run.
3. Triage: is the vulnerable package in production deps? Is the vulnerable function used? (e.g., a ReDoS in a dev-only CLI is low.)
4. Check `package.json` scripts (`preinstall`/`postinstall`) and dependencies with `git+`/`http` URLs.

### Severity guide
Use the advisory severity as a starting point, then adjust for reachability: reachable critical (e.g., auth library signature bypass) **critical/high**; unreachable or dev-only **low/info**. Missing lockfile: **medium** `missing-control` (non-reproducible builds, silent malicious updates). No automated update mechanism: **low**.

### Fix patterns
`npm audit fix` (never `--force` without review — it allows major upgrades), targeted `npm install pkg@fixed`, `overrides`/`resolutions` for transitive issues, `pip install -U pkg==fixed`, `composer update vendor/pkg`. Run tests after each upgrade. Majors with breaking changes → `proposed`, with the migration note. Add `.github/dependabot.yml` or `renovate.json` if missing.

---

## C20 CI/CD security

### Pass criteria (GitHub Actions; translate for GitLab CI, CircleCI, Bitbucket, Azure Pipelines)
- **Least-privilege token**: top-level `permissions: contents: read` (or `{}`), elevated per job only where needed.
- **No untrusted code with secrets**: `pull_request_target` and `workflow_run` workflows do not check out and run PR code (`actions/checkout` with `ref: ${{ github.event.pull_request.head.sha }}` followed by build/test/install) while secrets or write tokens are available.
- **No script injection**: untrusted context values (`github.event.pull_request.title/body/head.ref`, `github.event.issue.title/body`, `github.event.comment.body`, `github.head_ref`, commit messages, review bodies) are never interpolated into `run:` scripts with `${{ }}`; pass them through `env:` and quote the shell variable.
- **Pinned actions**: third-party actions pinned to a full commit SHA (official `actions/*` pinned to a major version is acceptable but SHA is better); no `@master`/`@main`.
- **Secrets hygiene**: secrets are not echoed, not passed to untrusted steps, not written to artifacts or caches; cloud deploys use OIDC (`id-token: write` + role assumption) rather than long-lived access keys where possible; deployment jobs use protected `environment:`s.
- **Security scanning in the pipeline**: at least dependency audit or Dependabot alerts, secret scanning (gitleaks/trufflehog or GitHub secret scanning), and SAST for the main language (CodeQL, semgrep) — run on PRs.
- **Build integrity**: dependencies installed from lockfile (`npm ci`), no `curl | bash` from mutable URLs, self-hosted runners not used for public-repo PRs.
- Branch protection / required reviews / required checks — outside the repo: `needs-verification`.

### How to check
Read every file in `.github/workflows/` (and `.gitlab-ci.yml`, `.circleci/config.yml`, `bitbucket-pipelines.yml`, `azure-pipelines.yml`). Run `zizmor .github/workflows` and `actionlint` if installed. `scan.mjs` rules `C20-*` flag the common patterns. Check `.github/dependabot.yml` / `renovate.json`.

### Severity guide
`pull_request_target` + checkout of PR head + secrets: **critical** (anyone can open a PR and steal secrets / push to the repo). Script injection from issue/PR text in a job with secrets or write permissions: **high–critical**. Default write-all token with no injection path: **low–medium** `missing-control`. Unpinned third-party actions: **low–medium** (supply chain). No security scanning in CI: **low** `missing-control`.

### Fix patterns
Add `permissions:` blocks; move untrusted expressions to `env:`; split `pull_request_target` workflows (untrusted build in `pull_request` without secrets, privileged steps in a separate workflow that consumes artifacts safely); pin actions to SHAs (look the SHA up from the action's release tag with `git ls-remote https://github.com/<owner>/<action> refs/tags/<tag>` — do not invent SHAs; if you cannot look one up, leave the tag and mark pinning as `proposed`); add a `security.yml` workflow with dependency review/audit, gitleaks and CodeQL/semgrep. Enabling branch protection and GitHub secret scanning are owner actions.

---

## C29 Resource exhaustion and availability

Scope: whether one request, one user or one crafted input can consume disproportionate CPU, memory, disk, connections or time. Rate limiting as such (login, OTP, per-IP/user throttles) stays in C10; this control covers the *cost of a single request* and the absence of bounds. Report `vulnerability` when you can name an input that causes the amplification; otherwise `missing-control` or `hardening`. Do not recommend load-testing a live system (SKILL.md safety rules); reason from code, and use local-only probes when the user allows them.

### Pass criteria
- **Regular expressions** applied to attacker-controlled input have no catastrophic backtracking (nested quantifiers `(a+)+`, `(a|a)*`, `(.*)*`, `(\w+\s?)*$`, overlapping alternations with a trailing anchor) or run on a linear-time engine (RE2, Go `regexp`, Rust `regex`, .NET `RegexOptions.NonBacktracking`). **User-supplied patterns** are never compiled (`new RegExp(req.query.q)`, `re.compile(user)`, Mongo `$regex` from input, SQL `~`/`RLIKE` from input) without escaping or a safe engine and a timeout. Input length is capped before matching.
- **Request size limits** exist at the proxy and in the app: JSON/body parser limit (`express.json({ limit })`, Fastify `bodyLimit`, Next.js route-handler body checks, Django `DATA_UPLOAD_MAX_MEMORY_SIZE`, `FILE_UPLOAD_MAX_MEMORY_SIZE`, Laravel `post_max_size`/`upload_max_filesize`, Spring `spring.servlet.multipart.max-file-size`/`max-request-size`, Rails/Rack limits, Kestrel `MaxRequestBodySize`, Go `http.MaxBytesReader`, nginx `client_max_body_size`). Multipart parsers cap file size, file count, field count and part size (`multer limits`, `busboy limits`).
- **Decompression and expansion bombs** are bounded: gzip/deflate/brotli request or response bodies, zip/tar/7z uploads (total uncompressed size, entry count, nesting, ratio; zip path issues are C25), image processing (maximum pixel count/dimensions before decode: `sharp limitInputPixels`, Pillow `Image.MAX_IMAGE_PIXELS` not disabled, ImageMagick policy), PDF/Office parsing, XML entity expansion and YAML aliases (billion laughs: parser settings are C24), JSON depth.
- **Pagination and query size** are bounded server-side: a `limit`/`pageSize`/`first` parameter has a maximum and a default; no `findAll()`/`.all()`/`SELECT *` over unbounded tables in request paths; no `IN (…)` lists, `include`/`expand`/`populate` depth, or bulk-ID endpoints of unlimited size; `OFFSET` on huge tables is bounded or replaced by keyset pagination; sort/filter fields are allow-listed and indexed. GraphQL depth/complexity/alias/batch limits are C27.
- **Expensive endpoints** (exports, report generation, search with wildcards, PDF/HTML-to-image rendering with headless browsers, image/video transcoding, AI inference, bulk email, zip downloads, recursive operations) run through a queue/worker with per-user/tenant concurrency and quota limits, a maximum job size and an execution deadline, not inline in the request thread.
- **Timeouts everywhere**: server request/header timeouts (slowloris: Node `server.headersTimeout`/`requestTimeout`, nginx `client_header_timeout`, Gunicorn `timeout`, Kestrel `RequestHeadersTimeout`), upstream HTTP client timeouts (axios/fetch `AbortSignal.timeout`, `requests.get(timeout=…)`, Guzzle `timeout`, `RestTemplate`/`WebClient` timeouts, `HttpClient.Timeout`, Go `http.Client{Timeout}`), DB statement timeouts (`statement_timeout`, `max_execution_time`, `lock_timeout`), job/queue visibility timeouts, and bounded retries with backoff (no infinite retry loops).
- **Pools and concurrency**: DB/Redis/HTTP connection pools have explicit sizes and acquisition timeouts; synchronous work that blocks the event loop (Node `fs.*Sync`, `crypto.pbkdf2Sync`, large `JSON.parse`, `bcrypt` sync) is kept off the request path; unbounded `Promise.all` over user-sized arrays, unbounded goroutines/threads/tasks per request, unbounded worker/process spawns; WebSocket/SSE connections have per-user and global caps and idle timeouts (C27).
- **Algorithmic complexity**: user-keyed hash tables are protected against collision flooding (modern runtimes randomize hashing; check old PHP/Ruby/Java/Node versions for query-parameter flooding, and custom hash functions), sorting/diffing/graph operations over user input have size bounds, string concatenation in loops over user-sized input, and recursive parsers have depth limits.
- **Memory growth**: in-process caches, memo tables, rate-limit stores, session stores, "seen" sets, and metrics label sets keyed by user-controlled values (URL, header, user agent, free text) have a max size, eviction (LRU) or TTL; no unbounded arrays appended per request; uploads and exports stream rather than buffer (`multer.memoryStorage()`, `request.body.read()`, `file_get_contents`, `ToArray()` on large streams); logs and temp files have rotation/cleanup (disk exhaustion).
- **Metrics/cardinality**: Prometheus/StatsD labels do not contain raw user input or IDs.

### How to check
1. Regex: grep for patterns with nested quantifiers in validation code (`\([^)]*[+*][^)]*\)[+*{]`), regexes on emails/URLs/markdown/HTML written by hand, and dynamic construction: `new RegExp\(`, `re\.compile\(`, `Pattern\.compile\(`, `Regexp\.new\(`, `preg_match\(` with variable patterns, `\$regex`. Check input length caps and (for Node/Python/Java/Ruby/PHP) whether a linear engine or timeout is in play (Ruby 3.2+ `Regexp.timeout`, .NET `matchTimeout`, PHP `pcre.backtrack_limit`, Java has none).
2. Body/upload limits: find body parsers and upload middleware and read their options; if none is set, note the framework default (Express `json` defaults to 100kb, `multer` has no default file size limit, `bodyParser.raw` defaults 100kb, Django has `DATA_UPLOAD_MAX_MEMORY_SIZE` 2.5MB but no file-size cap, Laravel relies on PHP ini, Spring multipart defaults 1MB/10MB) and look in proxy/ingress config (`nginx.conf`, ingress annotations such as `proxy-body-size`, Cloudflare plan limits) for the outer limit.
3. Archive/image/XML handling: grep `unzip|extractall|ZipFile|tarfile|yauzl|adm-zip|node-stream-zip|ZipInputStream|zlib.gunzip|createGunzip|sharp\(|Image.open|Imagick|gd|ffmpeg|puppeteer|playwright|wkhtmltopdf|weasyprint|pdf-lib|xml2js|lxml|DocumentBuilderFactory|yaml.load` and check size/entry/ratio limits and timeouts on each.
4. Pagination: list endpoints and their `limit` handling; grep `req.query.limit`, `per_page`, `pageSize`, `take:`, `.limit(` taking raw input without `Math.min`/`min()`/`@Max`/`clamp`; `findAll()`, `.all()`, `SELECT \*` with no `LIMIT`, `for … in await …findMany()` loops (N+1: eager-load).
5. Expensive work: list endpoints that export, render, convert, search, call AI APIs or send bulk mail; check whether they are queued, capped, quota'd and authenticated (an unauthenticated expensive endpoint is the worst case).
6. Timeouts: for each outbound HTTP/DB/queue client, confirm an explicit timeout (defaults are often infinite: `requests` has none, Node `http` has none, Go `http.DefaultClient` has none, Guzzle default is unlimited); server timeouts; pool sizes and acquire timeouts.
7. Memory: grep module-level `const cache = new Map()`, `{}` / `dict` / `static Map` / `ConcurrentHashMap` filled from request data without `max`/`ttl`; `lru-cache` with no `max`; sets of seen IDs; `Buffer.concat` over streams; metrics labels from request values.
8. Concurrency: unbounded `Promise.all(items.map(...))` over request-sized arrays, `for … go func()` without a semaphore, thread-per-request with no cap, background jobs enqueued per request without dedupe.

### False-positive traps
- A "scary" regex applied only to **trusted** input (constants, developer config, build scripts) or to input already length-capped to a few dozen characters. Estimate real worst-case: polynomial backtracking on 100 chars is not an outage; exponential on 30 characters is.
- Framework defaults that already bound size (Express `json` 100kb, Spring multipart limits, Django memory limits) when the app has not raised them. Check for `limit: '50mb'`-style overrides, which are the finding.
- Large limits that are deliberate for a documented upload feature with authentication, a quota and streaming.
- Internal-only/admin batch jobs or scripts without timeouts: `low`/`info` unless an unauthenticated or low-privilege user can trigger them.
- Offset pagination on tables that are small by nature (enum tables, configuration).
- Caches keyed by a bounded set of values (enum, known tenant list) are not unbounded growth.
- Missing proxy limits cannot be seen in the repo: report `needs-verification` for the edge layer, `fail` only for the in-app piece you can read.
- Unauthenticated endpoints behind a CDN/WAF that is documented to bound them: mention as a mitigation, still note the in-app gap as `hardening`.

### Severity guide
- Unauthenticated request causing sustained CPU or memory exhaustion with a small payload (catastrophic regex on a public endpoint, decompression bomb into memory, user-supplied regex, unbounded export): **high**; **medium** when authentication is required and the damage is per-process and recoverable; **critical** only when it can take down a shared, business-critical service with a trivial request and you can demonstrate it (avoid `critical` otherwise).
- Missing body/upload limits on a public endpoint: **medium**; on authenticated endpoints: **low–medium**; unbounded disk write (uploads to local disk with no quota): **medium**.
- Unbounded pagination (`limit=10000000`) on a large table: **medium** (public) / **low** (authenticated, small data).
- Missing outbound timeouts: **low–medium** `hardening` (slow upstream stalls worker pool; **medium** when the call is on a hot unauthenticated path).
- Expensive endpoint inline in the request path without queue or quota: **medium** (public) / **low** (authenticated, bounded).
- In-memory cache keyed by raw user input with no bound: **medium** if reachable unauthenticated (slow memory leak), **low** otherwise.
- Image/archive processing without pixel/entry/ratio bounds: **medium–high** depending on exposure.
- Hash flooding in an outdated runtime: **medium** (note the runtime version; modern versions randomize).
- Missing server timeouts (slowloris) on directly exposed servers: **low–medium**, `needs-verification` when a proxy sits in front.

### Fix patterns
- Regex: remove nested quantifiers or rewrite possessively/atomically where supported; cap input length (`if (s.length > 256) reject`) before matching; escape user text (`s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')`, `re.escape`, `preg_quote`, `Pattern.quote`, `Regexp.escape`); use RE2 (`re2` npm package, `google-re2`), Go's `regexp`, .NET `NonBacktracking`, or run user patterns in a worker with a deadline.
- Limits (Node):
```js
app.use(express.json({ limit: '100kb' }));
const upload = multer({ storage: multer.diskStorage({ destination: tmp }),
  limits: { fileSize: 5 * 1024 * 1024, files: 1, fields: 20, parts: 25 } });
const limit = Math.min(Math.max(parseInt(req.query.limit ?? '20', 10) || 20, 1), 100);
```
- Python/Django: `DATA_UPLOAD_MAX_MEMORY_SIZE`, `DATA_UPLOAD_MAX_NUMBER_FIELDS`, validate `UploadedFile.size`; DRF `PageNumberPagination.max_page_size`. Laravel: `max:` validation rules on files and `paginate(min($per, 100))`. Spring: `spring.servlet.multipart.*`, `@Max(100)` on page size, `Pageable` max (`spring.data.web.pageable.max-page-size`). Rails: cap `per`, Rack::Attack for outer limits (C10). .NET: `[RequestSizeLimit]`, `FormOptions`, `MaxRequestBodySize`. Go: `r.Body = http.MaxBytesReader(w, r.Body, 1<<20)`, `server.ReadHeaderTimeout`.
- Decompression: stream with a counting reader and abort at a byte/ratio/entry budget; check image dimensions from the header before decoding; set `sharp({ limitInputPixels })`; keep Pillow `MAX_IMAGE_PIXELS` enabled; parse XML/YAML with safe settings (C24).
- Timeouts:
```js
const res = await fetch(url, { signal: AbortSignal.timeout(5000) });
server.headersTimeout = 15_000; server.requestTimeout = 30_000;
```
```python
requests.get(url, timeout=(3.05, 10))
```
Postgres `SET statement_timeout = '5s'` per role (`ALTER ROLE app SET statement_timeout = '5s'`), Hikari `connectionTimeout`, Go `http.Client{Timeout: 10*time.Second}`.
- Expensive endpoints: enqueue the job (BullMQ, Celery, Sidekiq, Laravel queue), return 202 with a status URL, enforce per-user concurrency and a daily quota, apply a hard job deadline and size cap, and store results with an expiry.
- Memory: replace unbounded `Map` caches with `lru-cache` (`max`, `ttl`), stream uploads/exports, bound `Promise.all` with `p-limit`, add a semaphore in Go (`golang.org/x/sync/semaphore`), bound metric labels.

---

## C33 Supply chain and release integrity

Scope: whether the code you build and ship is the code you intended: where dependencies come from, what runs at install time, whether builds are reproducible and pinned, and whether releases and updates are signed. **C17 keeps known-CVE versions** (is `lodash@4.17.15` vulnerable). **C20 keeps CI secrets, triggers and permissions** (`pull_request_target`, token scopes); C33 owns whether actions and images are pinned by immutable reference and whether artifacts carry provenance. Desktop/mobile update mechanisms are C35/C34; the generic signature-verification question for any update channel is judged here. Everything below is checked **offline from the repository**; never run `npm install` or build scripts of the target outside the sandbox (SANDBOX.md).

### Pass criteria
- **Package identity**: every dependency is a package the team meant to use. No typosquats (one-character edits or swaps of popular names), no look-alike scopes, no abandoned or recently transferred package with a suspicious new maintainer (`needs-verification`), and no dependency that the code never imports (a stray dependency is the usual shape of an injected one).
- **Dependency confusion**: internal/private package names are scoped (`@company/…`) and the scope is bound to the private registry (`.npmrc` `@company:registry=…`; pip `--index-url` with a single trusted index rather than `--extra-index-url`; Maven repository ordering and `<mirror>`; NuGet `packageSourceMapping`; Go `GOPRIVATE`/`GONOSUMDB`; Composer repositories with `canonical: false` only where intended). An unscoped internal name with a public fallback is a finding.
- **Install-time code**: dependencies' `preinstall`/`install`/`postinstall`/`prepare` scripts are known and minimal; CI and Docker builds install with scripts disabled where possible (`npm ci --ignore-scripts`, `ignore-scripts=true` in `.npmrc`, pnpm `onlyBuiltDependencies`, Yarn `enableScripts: false`) and run the few needed rebuilds explicitly. The project's own install scripts do not download and execute remote code (`curl … | sh`, `node -e` of fetched text, base64-decoded payloads, access to `~/.ssh`, `.npmrc`, env tokens, `process.env` exfiltration).
- **Lockfiles**: a lockfile is committed for every ecosystem in use (`package-lock.json`/`pnpm-lock.yaml`/`yarn.lock`, `poetry.lock`/`uv.lock`/pinned `requirements.txt` with hashes, `Gemfile.lock`, `composer.lock`, `go.sum`, `Cargo.lock` for binaries, `packages.lock.json`/`gradle.lockfile`); builds use the frozen mode (`npm ci`, `pnpm install --frozen-lockfile`, `yarn --immutable`, `pip install --require-hashes`, `bundle config deployment`, `composer install`, `dotnet restore --locked-mode`). Lockfile entries use the expected registry and have integrity hashes; no lockfile `resolved` URLs pointing at unexpected hosts.
- **Pinned sources**: no dependency from a mutable git branch or a bare URL (`github:user/repo`, `git+https://…#main`, `"dep": "http://…tgz"`, pip `git+https://…@main`, `replace` directives to forks without review); git dependencies pin a full commit SHA; tarball URLs carry an integrity hash. `"latest"`, `*` and open ranges for production dependencies are `hardening`.
- **Vendored code** (committed `vendor/`, `third_party/`, copied minified libraries, `node_modules` in git, binary blobs) has a recorded origin, version and checksum; binaries committed to the repo are explained.
- **CI action and image pinning**: third-party GitHub Actions are pinned to a full 40-character commit SHA (with a version comment), not a tag or branch (`@v3`, `@main`) — first-party `actions/*` tags are lower risk; reusable workflows and other CI systems' orbs/templates/includes likewise. Container base images in Dockerfiles, compose and Kubernetes manifests are pinned by digest (`image@sha256:…`) or at least an exact version, never `latest` or an unqualified name; builds do not `curl | sh` unverified installers, and downloaded binaries are verified against a checksum or signature.
- **Release integrity**: published artifacts are built by CI from a tagged commit (not from a laptop), with signing/provenance where the ecosystem supports it: npm `--provenance` (Trusted Publishing/OIDC rather than a long-lived `NPM_TOKEN`), PyPI Trusted Publishers + attestations, sigstore/cosign signatures for images and blobs (`cosign sign`, `cosign verify` in deploy), SLSA provenance (`slsa-github-generator`, `actions/attest-build-provenance`), checksums published next to binaries, signed tags/commits for release branches. Deployment verifies what it pulls (admission policies such as Kyverno/Connaisseur, `cosign verify`, Docker Content Trust) where signing exists.
- **Update channels**: auto-update mechanisms verify a signature with a pinned public key over HTTPS (not just a hash fetched from the same server), reject downgrades, and do not execute downloaded code from a URL controlled by configuration or an unauthenticated server (Electron `electron-updater` with `publisherName`/code-signing, Sparkle EdDSA keys, Squirrel; mobile code-push/OTA updates; plugin or theme marketplaces; self-hosted "check for updates" endpoints; `eval` of remote scripts).
- **SBOM**: an SBOM (CycloneDX/SPDX) is generated at build time and kept with releases, or at least a dependency inventory exists. Treat as `hardening`.
- **Registry and publish hygiene**: `.npmrc`/`pip.conf`/`settings.xml` do not contain tokens (C12), `publishConfig` and `files`/`.npmignore` do not publish secrets, tests or `.env`; 2FA/provenance on publish is an owner action.

### How to check (offline)
1. Read manifests and lockfiles: `package.json` (+ workspaces), `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `requirements*.txt`, `pyproject.toml`, `Pipfile.lock`, `poetry.lock`, `Gemfile(.lock)`, `composer.json/lock`, `go.mod/go.sum`, `Cargo.toml/lock`, `pom.xml`, `build.gradle(.kts)`, `*.csproj`, `packages.lock.json`, `Dockerfile*`, `.github/workflows/*`, `.gitlab-ci.yml`, `.npmrc`, `.yarnrc.yml`, `pip.conf`, `nuget.config`, `settings.xml`.
2. **Lockfile presence and consistency**: manifest without a lockfile (`git ls-files` shows none); lockfile not in `.gitignore`; Dockerfile/CI uses `npm install` instead of `npm ci`, `pip install` without hashes or a lock, `bundle install` without `--deployment`/`frozen`, `composer update` in build, `yarn install` without `--immutable`. Mixed lockfiles (`package-lock.json` and `yarn.lock`) are a hygiene finding. A `package.json` dependency absent from the lockfile means the lock is stale.
3. **Dependency sources**: grep `package.json` and lockfiles for `"(git\+|git:|github:|https?:|file:|link:)`, `"\*"`, `"latest"`, `resolved": "http://`, `resolved` hosts other than the expected registry; requirements for `git\+`, `--extra-index-url`, `--trusted-host`, `-i http://`; Gemfile `git:`/`github:`/`source` blocks; `go.mod` `replace`; Composer `repositories` with `url`; Cargo `git =` without `rev`. Verify `.npmrc` scope registry mappings for any `@scope` that looks private.
4. **Typosquat distance**: for each direct dependency name (and lockfile top-level names), compute edit distance (Levenshtein/Damerau, plus homoglyph and separator variants: `-`/`_`/`.`, swapped adjacent letters, doubled letters, `js`/`.js`/`node-` prefixes) against a list of the few thousand most popular package names per ecosystem; flag names at distance 1–2 from a popular name that are not themselves popular and not equal to it. Always confirm by looking at what the code imports and at the maintainer/age if node_modules or lock metadata offers it; a distance hit is a `needs-verification` lead, not proof.
5. **Install scripts**: in `package.json` read `scripts.preinstall/install/postinstall/prepare/prepublish`; if `node_modules` exists, read each dependency's `package.json` for the same keys and for `gypfile`/`binding.gyp`, and report packages with install hooks that fetch from the network or spawn shells (`curl`, `wget`, `powershell`, `bash -c`, `child_process`, `eval(`, `atob`/`Buffer.from(…, 'base64')`, reading `process.env`, `.ssh`, `.npmrc`, `.aws`). Python: `setup.py` with `cmdclass`/network calls, `setup.cfg` hooks; Ruby: `extconf.rb`; Composer `scripts` in dependencies; Gradle/Maven plugins executing downloads.
6. **Pinning in CI/containers**: in workflows, list every `uses:` and classify: `owner/repo@<40-hex>` (pinned), `@v1`/`@main` (mutable), `docker://` images, `./local` (fine). In Dockerfiles: `FROM image:tag` versus `@sha256:`, `latest`, `ADD http…`, `curl … | sh`, unverified `wget` then execute; `RUN npm install -g pkg` without a version; `pip install` unpinned in images. Compose/K8s `image:` lines likewise.
7. **Release path**: read publish workflows (`npm publish`, `twine upload`, `docker push`, `goreleaser`, `gh release`, `cargo publish`): is it from CI on tags; does it use OIDC/Trusted Publishing or a stored token; `--provenance`, `id-token: write`, `cosign`, `attest-build-provenance`, checksums, `SLSA` present? Missing = `missing-control`.
8. **Updaters**: grep `autoUpdater`, `electron-updater`, `Sparkle`, `checkForUpdates`, `update.json`, `latest.yml`, `codepush`, `eval(await fetch`, `new Function(`, plugin/theme loaders that download and execute code; read how the signature or hash is verified and where the key lives.
9. **Vendored code**: `git ls-files | grep -E '(^|/)(vendor|third_party|node_modules|bower_components)/'`, large minified `.js`/`.min.js`, `.so`/`.dll`/`.jar`/`.exe`/`.whl` blobs; look for a provenance note (`VENDORED.md`, version comment, checksum).
10. SBOM: grep CI for `cyclonedx`, `syft`, `spdx`, `sbom`; report absence as `hardening`.

### False-positive traps
- Git dependencies pinned to a **full commit SHA** (or a signed tag) in a controlled org are acceptable; the finding is a branch/`HEAD`/no ref.
- Monorepo workspace links (`workspace:*`, `file:../pkg`, `link:`) are local; do not flag them as URL dependencies.
- Libraries (as opposed to applications) legitimately do not commit lockfiles in some ecosystems (npm library, Cargo library, Python library); flag a missing lockfile for deployable applications, services, CLIs and Docker builds. Go always has `go.sum`.
- `postinstall` scripts that run `husky install`, `patch-package`, `node-gyp rebuild`, `prisma generate`, `playwright install` in the **project's own** `package.json` are normal; read them but do not flag the category. Dependencies with native build hooks (`esbuild`, `sharp`, `bcrypt`, `puppeteer`) are expected.
- Short distance between two legitimate packages (`chalk`/`chai`, `ws`/`wx`) — check that the dependency is actually used and popular; short names (<5 chars) produce noise at distance 2.
- `@v4` tags on first-party `actions/*`, `github/*` actions: `low`/`info` compared to third-party actions with write permissions or secrets (that combination is the real exposure; C20 covers the permission side).
- `latest` image tags in dev-only compose files or examples; digest pinning is expected in production deploy paths.
- Private registries with an auth token in `.npmrc` using `${NPM_TOKEN}` interpolation are fine (the token is not stored). A literal `_authToken=npm_…` is a C12 finding.
- Signing/provenance for private internal apps never published to a registry: the release-signing items can be `not-applicable`; image digest pinning and lockfiles still apply.

### Severity guide
- A dependency that is demonstrably malicious (known-bad name, obfuscated install script exfiltrating environment/credentials) or a confirmed dependency-confusion path (unscoped internal name resolvable from a public registry): **critical**; report the facts and instruct the owner to rotate secrets (owner-action) — do not run it.
- Likely typosquat or install script that downloads/executes code (unconfirmed): **high** `needs-verification`.
- Dependency from a mutable git branch/HEAD/URL without hash in a production path: **medium**; pinned to a SHA: **info**.
- Missing lockfile for a deployable app, or CI/Docker using `npm install` rather than `npm ci`: **medium** `missing-control` (builds are not reproducible, and a compromised new release is pulled automatically).
- Third-party GitHub Action referenced by a mutable tag/branch in a workflow with secrets, `id-token: write` or write permissions: **medium–high** (high when the action is by a small unknown author or the branch is moving); same pinning gap in a read-only workflow: **low**.
- Container base image by `latest`/mutable tag in production Dockerfiles: **low–medium** `hardening`; `curl | sh` installer without verification in a production image: **medium**.
- No release signing/provenance for a **published package or widely distributed binary**: **medium** `missing-control`; internal-only: **low/info**.
- Auto-update that executes downloaded code without signature verification (or with an attacker-controllable endpoint/key): **high**, **critical** for desktop/mobile apps with many users (also C35/C34).
- Unverified `curl | sh` or binary download in CI that deploys to production: **medium–high**.
- Vendored code without provenance: **low**; committed binary blobs of unknown origin: **medium**.
- Missing SBOM: **info/low**. Long-lived publish token instead of OIDC/provenance: **low–medium** (also C12).

### Fix patterns
- npm/pnpm/Yarn: commit the lockfile; CI `npm ci --ignore-scripts` (then explicit `npm rebuild <pkg>` for the few packages that need it); in `.npmrc`: `ignore-scripts=true`, `@company:registry=https://registry.example.com/`, `audit=true`, `save-exact=true`; pnpm `onlyBuiltDependencies`; replace `github:user/repo` with a registry version or `github:user/repo#<full-sha>`.
- Python: `pip-compile --generate-hashes` and `pip install --require-hashes -r requirements.txt`; use `--index-url` to a single index (an internal proxy that does not fall back to PyPI for internal names), never `--extra-index-url` for private packages; `uv lock`/`poetry lock` committed.
- Other: Bundler `bundle config set deployment true`, Composer `composer install --no-scripts` in CI, `dotnet restore --locked-mode` with `RestorePackagesWithLockFile`, NuGet `packageSourceMapping`, Go `GOFLAGS=-mod=readonly` + `GOPRIVATE`, Cargo `cargo build --locked`, Maven dependency checksum/`<requireUpperBoundDeps>` enforcer, Gradle dependency verification (`gradle/verification-metadata.xml`).
- GitHub Actions: pin by SHA with a comment.
```yaml
- uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
permissions:
  contents: read        # raise per job only where needed (C20)
```
  Look the SHA up from the action's release (do not guess; if you cannot resolve it offline, add a TODO and list it as an owner-action); Dependabot/Renovate can keep SHA pins current.
- Docker: `FROM node:22.11.0-bookworm-slim@sha256:<digest>`; verify downloads with `sha256sum -c`; use multi-stage builds and non-root users (C32). Digest values come from the registry: owner-action if you cannot resolve them offline.
- Release: publish with `npm publish --provenance` under `permissions: id-token: write` (Trusted Publishing, no long-lived token); sign images with `cosign sign --yes <image>@<digest>` and verify in deploy; add `actions/attest-build-provenance`; publish `SHA256SUMS` and sign it; generate a CycloneDX SBOM in CI (`cyclonedx-npm`, `syft`).
- Updaters: embed a public key in the client, verify a signature (not just a hash from the same host) over the update payload, require HTTPS, refuse downgrades, and avoid executing code fetched at runtime.
- Suspected malicious package: do not execute or install; remove it from the manifest in harden mode only when the user agrees, report the evidence, and list owner-actions (rotate any credentials that were present on machines/CI that installed it, review CI logs, audit lockfile history).
