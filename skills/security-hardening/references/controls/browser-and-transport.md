# Browser and transport controls

C06 CSRF · C07 CORS · C08 HTTPS / HSTS / TLS · C09 Secure cookies · C15 Security headers · C31 Client-side security

These controls are mostly configuration. They are easy to check and easy to over-report. Decide what the browser actually does with the app's configuration before calling something a vulnerability, and remember that part of this layer often lives outside the repo (CDN, reverse proxy, hosting platform) — use `needs-verification` for that part. C31 covers what the client-side JavaScript itself does (DOM sinks, postMessage, token storage, third-party scripts, service workers).

## Contents
- [C06 CSRF](#c06-csrf)
- [C07 CORS](#c07-cors)
- [C08 HTTPS, HSTS and TLS](#c08-https-hsts-and-tls)
- [C09 Secure cookies](#c09-secure-cookies)
- [C15 Security headers](#c15-security-headers)
- [C31 Client-side security](#c31-client-side-security)

---

## C06 CSRF

### When it applies
CSRF matters only for **state-changing requests authenticated by something the browser sends automatically** — cookies (session or JWT-in-cookie) or HTTP auth. APIs authenticated solely by an `Authorization: Bearer` header that JavaScript sets are not CSRF-prone. Mark the control `not-applicable` in that case and say why. If an app uses both (cookie for web, bearer for mobile), assess the cookie path.

### Pass criteria
For every cookie-authenticated POST/PUT/PATCH/DELETE (and any GET with side effects), at least one robust defense applies:
- a synchronizer or double-submit **CSRF token** checked server-side (Django `CsrfViewMiddleware`, Laravel `VerifyCsrfToken`, Rails, `csrf-csrf`, `@fastify/csrf-protection`, `lusca`), or
- an **Origin / Fetch Metadata** check (`Origin` must equal the app origin; or `Sec-Fetch-Site` is `same-origin`/`none`), or
- the framework's built-in protection (Next.js Server Actions compare `Origin` with `Host`/`X-Forwarded-Host`).

`SameSite=Lax` (the browser default for cookies without the attribute in Chromium, not in all browsers) blocks most cross-site POSTs but not: GET side effects, same-site attacks from sibling subdomains, or older/other browsers. Treat `SameSite=Lax/Strict` alone as `partial` (not `fail`) and say what remains exposed. `SameSite=None` without another defense is `fail`.

No state change on GET.

### How to check
1. Determine the auth transport from C01 work (cookie vs. header).
2. List cookie-authenticated state-changing endpoints from the endpoint matrix.
3. For each, find the defense. Note that `csurf` is deprecated (2022) but still functional if configured; recommend migration as `hardening`.
4. Check `GET` routes that modify data (`/logout`, `/delete?id=`, `/unsubscribe` are typical; logout via GET is low severity).
5. Check CORS (C07): a CORS policy that allows credentials from arbitrary origins defeats CSRF defenses based on SameSite.

### False-positive traps
- Next.js Server Actions have built-in Origin checking; do not report them for CSRF unless `serverActions.allowedOrigins` is overly broad. **Route handlers (`app/api/**/route.ts`) and Pages API routes have no built-in CSRF protection.**
- Django and Laravel enable CSRF by default; look for `@csrf_exempt`, `$except` arrays, or the middleware removed.
- JSON-only endpoints that reject non-JSON `Content-Type` are harder to forge (a form cannot send `application/json` without a CORS preflight), but this is not a defense to rely on — `text/plain` bodies parsed as JSON break it. Treat as `partial` if the server enforces `Content-Type: application/json` strictly.

### Severity guide
Missing CSRF protection on sensitive actions (email/password change, money movement, admin actions) with cookie auth and no SameSite: **high**. With SameSite=Lax default only: **medium** `missing-control`. On low-impact actions: **low**.

### Fix patterns
Prefer the framework mechanism. For Express/Fastify APIs used by a same-origin SPA, an Origin + `Sec-Fetch-Site` check middleware on unsafe methods is small and robust; add a double-submit token (`csrf-csrf`) for cross-subdomain setups. Set `SameSite=Lax` (or `Strict`) on auth cookies in any case.

---

## C07 CORS

### Pass criteria
- No CORS headers at all is a valid, secure state for same-origin apps.
- If CORS is enabled, `Access-Control-Allow-Origin` is an explicit allowlist (exact origins, ideally from configuration), not a reflection of the request's `Origin`, not `null`, and not a loosely matched pattern.
- `Access-Control-Allow-Credentials: true` is only sent with specific allowlisted origins (browsers reject `*` with credentials, so the real danger is **reflection** + credentials).
- Origin matching is exact: no `origin.includes('example.com')`, `endsWith('example.com')` (matches `evilexample.com`), unanchored regex `/example\.com/`, or `startsWith('https://example.com')` (matches `https://example.com.evil.io`).
- `Vary: Origin` is set when the response varies by origin (avoids cache poisoning).
- Allowed methods/headers are limited to what the client uses.

### How to check
Search `cors(`, `origin:`, `Access-Control-Allow-Origin`, `@fastify/cors`, `enableCors`, `CORS_ALLOWED_ORIGINS`, `CORS_ALLOW_ALL_ORIGINS`, Next.js `headers()` and route handlers setting the header, `vercel.json`, nginx config. In the `cors` npm package, `origin: true` **reflects** any origin; a function that calls back `true` for every origin does the same.

### False-positive traps
- `Access-Control-Allow-Origin: *` **without** credentials on genuinely public, non-sensitive data (public API, static assets, public CDN) is fine.
- Development-only CORS behind an explicit `NODE_ENV !== 'production'` branch is `hardening` at most — check that the condition really excludes production.

### Severity guide
Reflected/arbitrary origin + credentials on authenticated data: **high** when the session cookie is `SameSite=None` (or auth uses something the browser attaches cross-site), because any website can read the victim's data. With `SameSite=Lax`/`Strict` session cookies (NextAuth, Django, Laravel and modern browser defaults), cross-site `fetch` does not carry the cookie, so the practical exposure is limited to same-site origins (sibling subdomains, user-content subdomains) — rate **medium** and say why; it becomes high again the day someone sets `SameSite=None`. Reflection without credentials on data behind IP/network auth: **medium**. Wildcard on public data: not a finding. Loose matching with credentials: same rule as reflection (attacker registers a matching domain).

### Fix patterns
Read an allowlist from env (`CORS_ORIGINS=https://app.example.com,https://admin.example.com`), compare exactly, set credentials only when needed, add `Vary: Origin`.

---

## C08 HTTPS, HSTS and TLS

### Pass criteria
- Production traffic is HTTPS only: HTTP is redirected (301/308) to HTTPS at the app, proxy or platform.
- `Strict-Transport-Security: max-age=31536000; includeSubDomains` (≥ 1 year; add `preload` only when the owner commits to HTTPS on every subdomain).
- No mixed content: no `http://` URLs for scripts, styles, iframes, API calls or form actions in production code/config (except localhost).
- Outbound TLS is verified: no `rejectUnauthorized: false`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, `verify=False` (requests/httpx), `CURLOPT_SSL_VERIFYPEER => false`, `InsecureSkipVerify: true`, `sslmode=disable` for remote DBs. (Outbound TLS verification and crypto API usage in depth are owned by C26 in data-and-secrets.md; report bypasses there and keep C08 for the app's own HTTPS.)
- Database, cache and broker connections to non-local hosts use TLS (`sslmode=require`/`verify-full`, `rediss://`, `tls: true`) — also assessed under C18.
- When the app sits behind a proxy, it trusts the proxy's `X-Forwarded-Proto` correctly (Express `trust proxy`, Django `SECURE_PROXY_SSL_HEADER`, Laravel `TrustProxies`) so secure-cookie and redirect logic works.

### How to check
Search for the redirect/HSTS settings per stack (`helmet.hsts`, `SECURE_SSL_REDIRECT`, `SECURE_HSTS_SECONDS`, `\URL::forceScheme('https')`, Next.js `headers()`), the insecure-TLS patterns above (scan rules `C08-*`), `http://` literals, and the deployment config (Dockerfile, nginx/Caddy files, `vercel.json`, `netlify.toml`, `fly.toml`, Kubernetes ingress, Terraform load balancers).

### Platform notes
Vercel, Netlify, Cloudflare Pages, Fly.io, Render and Heroku terminate TLS and redirect to HTTPS by default; Vercel also sends HSTS on its domains. When the platform is clear from the repo, record redirect as `pass (platform)` with a `needs-verification` note for custom domains. When deployment is unknown, the control is `needs-verification` unless the app sets HSTS itself.

### Severity guide
Disabled certificate verification on outbound calls carrying secrets/PII: **high** (MITM). No HTTPS at all in production: **high**. Missing HSTS: **low** `hardening`/`missing-control`. Mixed content for scripts: **medium**; for images: **low**.

### Fix patterns
Set HSTS in the app or proxy; enable redirect where the app terminates TLS; remove TLS-verification bypasses (use the proper CA bundle, e.g., `ssl: { ca: fs.readFileSync(...) }` for managed Postgres); replace `http://` URLs.

---

## C09 Secure cookies

### Pass criteria
Session and auth cookies (session IDs, JWTs, refresh tokens, CSRF secrets):
- `HttpOnly` — JavaScript cannot read them;
- `Secure` — in production (allow non-secure only for localhost development, explicitly);
- `SameSite=Lax` or `Strict` (`None` only when cross-site use is required, then with CSRF defenses and `Secure`);
- `Path=/` or narrower, and **no broad `Domain`** attribute unless sharing across subdomains is required (a `Domain=.example.com` cookie is readable by every subdomain, including user-content ones);
- reasonable `Max-Age`/`Expires`, consistent with session policy (C01);
- the `__Host-` prefix is a good hardening option for cookies that need no subdomain sharing.

Tokens stored in `localStorage`/`sessionStorage` are readable by any XSS — note this under C09 as a `missing-control` (low–medium, higher if C05 fails).

### How to check
Search `res.cookie(`, `cookies().set(`, `Set-Cookie`, `cookie:` options in session middleware (`express-session`, `cookie-session`, `iron-session`, NextAuth `cookies` option), `SESSION_COOKIE_*` / `CSRF_COOKIE_*` (Django), `config/session.php` (Laravel), `localStorage.setItem('token'`.

### False-positive traps
- NextAuth/Auth.js sets HttpOnly, SameSite=Lax and Secure (on HTTPS) by default; check only overrides.
- Laravel's session cookie is HttpOnly by default; `secure` depends on `SESSION_SECURE_COOKIE`.
- Non-sensitive cookies (theme, locale, consent) do not need HttpOnly.

### Severity guide
Auth cookie without HttpOnly: **medium** (high if XSS is present). Without Secure on an HTTPS site: **medium** (low if HSTS is preloaded). `SameSite=None` without CSRF defenses: see C06. Broad `Domain` with user-controlled subdomains: **high**.

### Fix patterns
One cookie-options helper used everywhere: `{ httpOnly: true, secure: process.env.NODE_ENV === 'production', sameSite: 'lax', path: '/', maxAge }`.

---

## C15 Security headers

### Pass criteria
HTML responses carry:
- `Content-Security-Policy` — at minimum `default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'` (or the needed embedders); scripts without `'unsafe-inline'`/`'unsafe-eval'` where feasible (nonces or hashes). Report-Only is an acceptable first step and should be noted as `partial`.
- `X-Frame-Options: DENY` (or `SAMEORIGIN`) — superseded by `frame-ancestors`, keep for older browsers.
- `X-Content-Type-Options: nosniff`.
- `Referrer-Policy: strict-origin-when-cross-origin` (or stricter, `no-referrer` for apps with secrets in URLs).
- `Permissions-Policy` disabling unused powerful features (`camera=(), microphone=(), geolocation=()` etc.).
- HSTS (C08).
- No version disclosure: `X-Powered-By` removed, `Server` header minimal.
APIs that return only JSON need `nosniff` and a restrictive CSP (`default-src 'none'; frame-ancestors 'none'`) but the rest matters less.

### How to check
Look for `helmet`, `@fastify/helmet`, Next.js `headers()` in `next.config.*` and CSP in middleware, `django.middleware.security.SecurityMiddleware` + `SECURE_*` settings, `django-csp`, Laravel middleware or packages (`spatie/laravel-csp`, `bepsvpt/secure-headers`), nginx `add_header`, `vercel.json` / `netlify.toml` / `_headers`. Check that headers apply to all routes (Next.js `source: '/(.*)'`), and that the CSP actually loaded is not neutralized (`script-src * 'unsafe-inline'`).

### Severity guide
These are `hardening` or `missing-control`, typically **low** (missing CSP **medium** when XSS sinks exist; missing frame protection **medium** when there are one-click sensitive actions — clickjacking). Never critical/high by themselves.

### Fix patterns
Express: `helmet()` with a CSP tuned to the app; Next.js: `headers()` in `next.config` for static headers and a nonce-based CSP in middleware when inline scripts are needed; Django: `SecurityMiddleware` settings + `django-csp`; Laravel: a small middleware setting the headers. Ship CSP as `Content-Security-Policy-Report-Only` first if the app's script/style sources are not fully known, and record that enforcement is an owner decision.

---

## C31 Client-side security

Scope: code that runs in the user's browser (SPA, hybrid server-rendered pages with scripts, browser extensions, service workers). C05 keeps server-side rendered, stored and reflected XSS; C31 owns **DOM-based** problems where the browser's own JavaScript moves attacker-controlled data into a dangerous sink, plus what the client stores, trusts and ships. C15 owns the response headers (CSP, `frame-ancestors`), C07 owns CORS, C09 owns cookie flags; C31 judges how the client code interacts with them. Source of truth for exploitability is a *source → sink* path: name the attacker-controlled source (URL query/hash/path, `postMessage`, `window.name`, `document.referrer`, `localStorage` written elsewhere, API data rendered raw) and the sink.

### Pass criteria
- **No DOM XSS sinks fed by untrusted data**: `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write(ln)`, `Range.createContextualFragment`, `srcdoc`, `setAttribute('on…')`, `eval`, `new Function`, `setTimeout/setInterval` with a string, `script.src`/`script.text` assignment, jQuery `.html()`, `.append()/.prepend()/.after()/.before()` with markup strings, `$()` with an untrusted string, `$.globalEval`, framework escape hatches: React `dangerouslySetInnerHTML`, Vue `v-html` and render-function `innerHTML`, Angular `bypassSecurityTrustHtml/Url/Script/ResourceUrl` and `[innerHTML]` on unsanitized values, Svelte `{@html}`, Solid `innerHTML`, Lit `unsafeHTML`. Where HTML must be rendered it is sanitized with DOMPurify (or the Sanitizer API / Trusted Types policy) using a restrictive config, **at the sink**, and the result is not mutated afterwards.
- **URL-valued attributes are validated**: `<a href={userInput}>`, `<iframe src>`, `<form action>`, `window.open`, `location.href/assign/replace`, `<link>/<script>/<img>` `src` built from input must reject `javascript:`, `data:` and `vbscript:` schemes (allow-list `http:`, `https:`, `mailto:`, relative). React does not block `javascript:` in `href` (React 19 still warns only); Vue/Angular behave differently (Angular sanitizes unless bypassed).
- **Client-side redirects** (`location = params.get('next')`, `router.push(query.redirect)`, `window.open(url)`) accept only same-origin relative paths or an exact allow-list; check `new URL(x, location.origin).origin === location.origin` after normalization, not `startsWith('/')` (which allows `//evil.com` and `/\evil.com`). Server-side redirects are C03/C24 territory; this is the SPA flavor.
- **postMessage**: *receivers* verify `event.origin` against an exact allow-list (never `indexOf`/`endsWith`/regex-without-anchors on origin, never `*`-style acceptance) and validate the message shape before acting; they do not feed `event.data` into HTML/URL/eval sinks or privileged actions (token storage, navigation, form submit). *Senders* name the exact `targetOrigin`; `postMessage(secret, '*')` leaks to whichever page currently holds the window. OAuth popups/iframes/widget bridges and `MessageChannel` ports follow the same rules. `window.name` and `location.hash` message passing is treated like any other untrusted source.
- **Token and sensitive data storage**: the trade-off is stated honestly in the report. `localStorage`/`sessionStorage`/IndexedDB tokens are readable by any script running in the origin, so one XSS or one compromised third-party script exfiltrates a long-lived session; HttpOnly cookies cannot be read by script but are sent automatically (so CSRF defenses, C06, and SameSite, C09, matter) and XSS can still make authenticated requests from the victim's browser. Neither makes XSS harmless. Preferred patterns: session in an HttpOnly, Secure, SameSite cookie; short-lived access tokens in memory with refresh via an HttpOnly cookie (BFF pattern for SPAs); no refresh tokens or long-lived API keys in web storage; no PII or secrets in `localStorage`; logout clears client state and caches.
- **Third-party scripts** (analytics, tag managers, chat widgets, ads, A/B tools, CDN-hosted libraries) are minimized, loaded from reputable origins, pinned to versions, and **subresource integrity** is used for static third-party files (`integrity="sha384-…" crossorigin="anonymous"`; not applicable to dynamic vendor scripts that change). Tag managers are access-controlled (they are remote code execution in every user's browser). Pages that handle payments or credentials load the minimum (use the provider's hosted fields/iframes). Third-party code is not injected with `document.write` or loaded from user-supplied URLs.
- **CSP interplay (C15)**: client code must not require `'unsafe-inline'`/`'unsafe-eval'` (inline event handlers, `eval`, `new Function`, string timers, template engines that compile at runtime — Vue full build, Angular JIT, lodash `_.template`); nonce or hash scripts; consider `require-trusted-types-for 'script'` where practical. A CSP that is bypassable by an allowed JSONP/Angular-gadget origin is `hardening` noted under C15.
- **Service workers**: registered with the narrowest scope; `Service-Worker-Allowed` not widened without need; do not cache authenticated responses, API responses with personal data, or responses with `Set-Cookie`/`Cache-Control: private/no-store` in shared caches (`cache.put` of `/api/me`, offline-first caching of user data on shared devices); clear caches on logout; the SW script is served same-origin and not generated from user input (`importScripts` with a dynamic URL, `/sw.js?x=` reflection); push-subscription endpoints validated server-side.
- **Clickjacking-sensitive UI**: frame-ancestors is C15's header; C31 checks that sensitive one-click actions (delete account, approve payment, grant OAuth scope, change email) require deliberate interaction/confirmation and re-authentication, and that frame-busting JavaScript is not the only defense (it is bypassable via `sandbox`). OAuth consent and payment pages must not be frameable.
- **Browser extension manifests** (when `manifest.json` with `manifest_version` is present): least-privilege `permissions`/`host_permissions` (no `<all_urls>`/`*://*/*` without need, no `tabs`/`webRequest`/`cookies`/`history` unless used), `content_security_policy` without `unsafe-eval` or remote script origins (MV3 forbids remote code), `externally_connectable` and `web_accessible_resources` restricted to specific origins/resources, content scripts that do not trust page-controlled data or inject it with `innerHTML`, message handlers (`runtime.onMessage`, `onMessageExternal`) validating `sender.id`/`sender.origin`/`sender.tab`, no `eval`/remote code loading, secrets not embedded in the package.
- **Sensitive data in client bundles and source maps** (C12 owns secret management; C31 judges what the build ships): no private keys/service-role keys/internal URLs/admin endpoints with comments, no feature flags exposing unreleased admin logic as the only protection, no secrets behind `NEXT_PUBLIC_`/`VITE_`/`REACT_APP_`/`PUBLIC_`; production **source maps** (`*.map`, `devtool: 'source-map'`, `productionBrowserSourceMaps: true`, `build.sourcemap: true`, `GENERATE_SOURCEMAP`) are not publicly served unless the owner accepts exposing source (it reveals logic, comments, API shapes, hidden routes; upload to the error tracker and strip the `//# sourceMappingURL` instead); client-side-only authorization (hiding a button, route guards, `isAdmin` in localStorage) is never the access control (C02).
- **Other client state**: `window.name`/`document.referrer` not trusted; `target="_blank"` links to untrusted URLs carry `rel="noopener noreferrer"` (modern browsers imply `noopener`, so this is `info`); prototype pollution via client-side merge/parse of query strings (`deparam`, `qs` old versions, `lodash.merge` with user input) checked against C24's guidance where it reaches a sink; `Math.random` for client-side secrets (C26); unvalidated `JSON.parse` of cookie/storage values controlling privileged UI.

### How to check
1. Grep sinks (signals, then trace the source):
   - JS/TS: `innerHTML\s*[+]?=`, `outerHTML\s*=`, `insertAdjacentHTML\(`, `document\.write(ln)?\(`, `createContextualFragment`, `\.srcdoc\s*=`, `\beval\(`, `new Function\(`, `set(Timeout|Interval)\(\s*['"\`]`, `location(\.href)?\s*=`, `location\.(assign|replace)\(`, `window\.open\(`, `\.html\(`, `\$\(\s*(location|window|document|[a-z]*(param|query|hash|input|val))`, `dangerouslySetInnerHTML`, `v-html`, `\{@html`, `bypassSecurityTrust`, `unsafeHTML`, `href=\{`, `src=\{`, `:href=`, `\[href\]=`, `\[src\]=`.
   - Sources: `location\.(search|hash|href|pathname)`, `URLSearchParams`, `document\.(URL|referrer|cookie)`, `window\.name`, `event\.data`, `e\.data`, `localStorage\.getItem`, `useSearchParams`, `router.query`, `$route.query`, `ActivatedRoute`.
2. `postMessage`: grep `addEventListener\(['"]message['"]`, `onmessage\s*=`, `\.postMessage\(`. For every receiver check an `origin` comparison exists, is exact, and runs before the data is used; for every sender check `targetOrigin !== '*'` when data is sensitive.
3. Storage: grep `localStorage\.setItem`, `sessionStorage\.setItem`, `indexedDB`, `AsyncStorage` (RN is C34) with `token|jwt|access|refresh|session|auth|password|secret|key|user` in the key or value. Record what is stored, how long it lives, whether a refresh token is stored, and whether logout clears it. Cross-check with C01/C09 for the cookie alternative. Do not rate "token in localStorage" as `critical` by itself: it is `missing-control`/`hardening` unless an XSS or hostile-script path exists, in which case say so and link the findings.
4. Third parties: grep HTML templates and layout files for `<script src="http`, `<link ... href="http`, CDN hosts (`cdn.jsdelivr.net`, `unpkg.com`, `cdnjs.cloudflare.com`, `googletagmanager`, `polyfill.io` and other formerly hijacked hosts, ad/analytics domains); check for missing `integrity=` on versioned static files; check tag-manager usage; check dynamic script injection (`createElement('script')`, `script.src =`).
5. Service workers: find `serviceWorker.register`, `sw.js`, `workbox`, `next-pwa`, `vite-plugin-pwa`; read `fetch` handlers and `cache.put`/`runtimeCaching` rules for authenticated URLs; check scope and logout cleanup.
6. Clickjacking UX: list one-click destructive/financial actions; check confirmation/re-auth; check that C15 headers exist (cross-ref, do not double-report).
7. Extensions: read `manifest.json` (`permissions`, `host_permissions`, `content_security_policy`, `externally_connectable`, `web_accessible_resources`, `content_scripts.matches`), background/service-worker message handlers and content-script DOM writes.
8. Bundles and maps: inspect build config and output dirs (`dist/`, `build/`, `.next/static`, `public/`) for `*.map` and for strings matching secret patterns; check `next.config.*` `productionBrowserSourceMaps`, `vite.config.*` `build.sourcemap`, webpack `devtool`, CRA `GENERATE_SOURCEMAP`; check for hidden-endpoint/admin URL lists and hardcoded keys in client code (C12).
9. Client open redirect: grep `redirect|returnTo|next|callbackUrl|continue|url` parameters that flow into `location`, `router.push`, `window.open`, `<a href>`; verify normalization and allow-listing.

### False-positive traps
- `innerHTML`/`dangerouslySetInnerHTML`/`v-html` with **static** strings, sanitized output (DOMPurify with a restrictive config at the sink), or trusted server-rendered markup that is itself sanitized (C05) is not a finding; say which sanitizer. A sanitizer applied and then mutated, or sanitized with an `ALLOW_UNKNOWN_PROTOCOLS`/permissive config, is a finding.
- `textContent`, `innerText`, `setAttribute('value', …)`, React JSX text, Vue `{{ }}`, and Angular bindings are safe by default; do not flag them.
- `eval`/`new Function` on constants, or in build-time configuration, tests, or dev-only tooling.
- `location.href = '/login'` or navigation to fixed/same-origin constants.
- `postMessage` between known same-origin windows where the receiver checks `event.origin === location.origin` or `event.source === iframe.contentWindow` with a validated shape, and `targetOrigin '*'` for data that is explicitly non-sensitive (resize heights, ready signals).
- Tokens in `localStorage` for a pure third-party-embedded widget that has no cookie option, or short-lived tokens with strong CSP/Trusted Types: report as `hardening`, not a vulnerability.
- SRI missing on first-party assets served from your own origin (SRI protects against third-party compromise); SRI cannot be used for vendor scripts that legitimately change, so recommend isolation/review instead.
- Source maps that only exist in the repository or are uploaded privately to an error tracker. Check whether the deployed host serves `.map` files; if the repo cannot tell, `needs-verification`.
- Third-party scripts only on marketing pages that handle no authenticated state, vs. the same scripts on the logged-in application: the second is higher risk.
- `rel="noopener"` omissions in modern browsers; `javascript:` strings in code comments or test fixtures; extension permissions that the extension's documented purpose requires (an ad blocker needs `<all_urls>`).
- React `href={user.website}` where `user.website` is validated server-side as `https?://` and re-validated client-side: fine; where it is stored raw and rendered to other users, the finding is C05/C31 stored XSS — report once with the primary control being where the fix belongs.

### Severity guide
- DOM XSS with an attacker-controllable source reachable by a link (location/hash/query) in an authenticated app: **high**, **critical** when it runs on a privileged or payment origin and tokens/session actions are exposed; DOM XSS requiring prior authenticated self-injection (self-XSS): **low**.
- `javascript:` in `href`/redirect sinks from stored data viewed by other users: **high** (stored); from a URL parameter requiring a user click: **medium**.
- `postMessage` receiver without origin check that performs privileged actions or reaches a sink: **high**; reads only: **medium**; non-sensitive: **low**. Sender with `'*'` leaking tokens/PII to a window that can be navigated by an attacker: **high** when exploitable (popup/iframe flows), otherwise **medium**.
- Long-lived tokens/refresh tokens in web storage: **medium** `missing-control` (raises XSS impact); with a known XSS or untrusted third-party script on the same origin: **high**; short-lived in-memory tokens: pass.
- Unversioned/unvetted third-party script with full DOM access on authenticated or payment pages: **medium–high** `missing-control`; versioned static CDN files without SRI: **low**; tag manager without access control: **medium**.
- Service worker caching authenticated API responses visible to the next user on a shared device or after logout: **medium**; widened scope or reflected SW script: **high**.
- Client-side open redirect (SPA): **low–medium** (**medium–high** when it is in an OAuth/login flow and can leak codes/tokens).
- Sensitive one-click action framable and without confirmation (needs C15 gap): **medium**; otherwise **low**.
- Extension with over-broad host permissions plus message handlers lacking sender checks: **high**; manifest hygiene only: **low–medium**.
- Production source maps exposing sensitive logic or secrets: **low–medium** (hardening); secrets in the bundle: **critical/high** (C12).
- Missing Trusted Types / unsafe-eval dependency: **low** `hardening`.

### Fix patterns
- Replace string-to-HTML with text or DOM construction; sanitize where HTML is required:
```js
el.textContent = userText;                       // instead of el.innerHTML = userText
el.innerHTML = DOMPurify.sanitize(html, { USE_PROFILES: { html: true } });   // at the sink, last step
```
- React: avoid `dangerouslySetInnerHTML`; if needed, `DOMPurify.sanitize` memoized at the sink. Validate URLs:
```ts
export function safeHref(u: string, base = location.origin) {
  try { const x = new URL(u, base); return ['http:', 'https:', 'mailto:'].includes(x.protocol) ? x.href : '#'; }
  catch { return '#'; }
}
// same-origin redirect
const next = new URL(params.get('next') ?? '/', location.origin);
const target = next.origin === location.origin ? next.pathname + next.search : '/';
```
- Vue: use `{{ }}`; if `v-html` is required, sanitize first. Angular: remove `bypassSecurityTrust*`, let the built-in sanitizer work, or sanitize with DOMPurify and bypass only the already-sanitized result. jQuery: `.text()` instead of `.html()`, and never `$(untrusted)`.
- postMessage:
```js
const ALLOWED = new Set(['https://pay.example.com']);
window.addEventListener('message', (e) => {
  if (!ALLOWED.has(e.origin)) return;
  const msg = parseAndValidate(e.data);           // exact schema, no HTML/URL pass-through
  if (!msg) return;
  handle(msg);
});
target.postMessage(payload, 'https://app.example.com');   // never '*' for sensitive data
```
- Tokens: move the session into an HttpOnly, Secure, SameSite cookie with CSRF protection (C06/C09); or a BFF that keeps tokens server-side; keep access tokens in memory with silent refresh through an HttpOnly cookie; delete `localStorage` token code and clear state and caches on logout. Be explicit in the report that this reduces token theft but does not neutralize XSS.
- Third parties: remove unneeded scripts; pin versions and add SRI (`integrity` + `crossorigin="anonymous"`, hash generated with `openssl dgst -sha384 -binary file | openssl base64 -A`); self-host critical libraries; isolate payment/auth pages from tag managers; use sandboxed iframes (`sandbox`, `allow` attributes) for embedded widgets.
- CSP/Trusted Types: nonce-based CSP via middleware (C15), remove inline handlers and `eval` use, adopt Trusted Types policies where the framework supports them (Angular, lit, DOMPurify `RETURN_TRUSTED_TYPE`).
- Service workers: exclude authenticated routes from `runtimeCaching` or use `NetworkOnly`; send `Cache-Control: no-store` for private responses; `caches.delete` on logout; serve `sw.js` as a static file with a narrow scope.
- Source maps: disable `productionBrowserSourceMaps`/`build.sourcemap` (or `hidden-source-map` and upload privately to the error tracker), and remove `.map` files from the deployed output.
- Extensions: narrow `host_permissions` and `matches`, set `externally_connectable.matches` explicitly, validate `sender` in every message listener, drop `unsafe-eval`, and keep rendered data on `textContent`.
