# Identity and access controls

C01 Authentication · C02 Authorization · C10 Rate limiting · C11 IDOR / ownership · C21 Session management

These five controls decide *who* is calling, *how long that identity stays valid* and *what they may touch*. They produce most of the high-severity findings in real applications, so assess them per endpoint using the inventory's entry-point list, not by sampling.

## Contents
- [C01 Authentication](#c01-authentication) — including [password reset and recovery](#c01-recovery), [OAuth / OIDC](#c01-oauth), [SAML](#c01-saml) and [MFA bypass paths](#c01-mfa)
- [C02 Authorization](#c02-authorization)
- [C10 Rate limiting and abuse protection](#c10-rate-limiting-and-abuse-protection)
- [C11 IDOR and ownership checks](#c11-idor-and-ownership-checks)
- [C21 Session management](#c21-session-management)
- [Endpoint matrix](#endpoint-matrix)

---

## C01 Authentication

### Pass criteria
- Passwords are hashed with a slow, salted algorithm: **argon2id** (OWASP minimum m=19 MiB, t=2, p=1), **bcrypt** (cost ≥ 10; 12 is a good default), **scrypt** (OWASP: N=2^17, r=8, p=1, or the equivalent lower-memory settings N=2^16/p=2, N=2^15/p=3, N=2^14/p=5, N=2^13/p=10 — choose by the server's memory budget for concurrent logins; Node's `crypto.scrypt` needs `maxmem` raised above its 32 MiB default for N ≥ 2^15), or **PBKDF2-HMAC-SHA256** (≥ 600,000 iterations). Never MD5/SHA-1/SHA-256 alone, never reversible encryption, never plaintext. Node's built-in `crypto.scrypt` is a valid choice when adding `bcrypt`/`argon2` is not possible.
- Password comparison goes through the library's verify function (constant time). Secret tokens (API keys, reset tokens, webhook signatures) are compared with `crypto.timingSafeEqual` / `hmac.compare_digest` / `hash_equals`.
- Tokens that grant access (session IDs, reset tokens, magic links, email verification, API keys) come from a CSPRNG with ≥ 128 bits of entropy: `crypto.randomBytes(32)`, `crypto.randomUUID()` (v4), `secrets.token_urlsafe(32)`, `Str::random(64)`/`random_bytes`. Not `Math.random`, `Date.now`, sequential IDs, UUID v1, or hashes of predictable data.
- Reset / magic-link tokens are single use, expire (≤ 1 hour is typical), are bound to one user and one purpose, and are stored hashed if the database could leak.
- JWT: verified with `verify` (not `decode`), the algorithm is pinned (`algorithms: ['HS256']` or the asymmetric algorithm in use), `exp` is set and reasonably short for access tokens, the signing secret is ≥ 32 random bytes from configuration — never a literal or a fallback such as `process.env.JWT_SECRET || 'secret'`.
- Sessions: rotated (new ID) at login and privilege change; invalidated server-side at logout and password change; have an idle and an absolute timeout appropriate to the app.
- Login, registration and reset do not reveal whether an account exists through different messages, status codes or obviously different timing — or the product has consciously accepted enumeration (note it).
- Brute-force protection exists on login, OTP/2FA verification and reset (rate limit, progressive delay, or lockout). Detailed under C10; reference it here.
- If MFA exists, it cannot be skipped by calling the post-MFA endpoint directly or by reusing a pre-MFA session.

### How to check
1. Find the auth library first (inventory `frameworks`): NextAuth/Auth.js, Lucia, Clerk, Supabase Auth, Firebase Auth, Passport, Devise-like, Django auth, Laravel Breeze/Fortify/Sanctum, FastAPI-Users. A managed provider moves hashing and much of session handling out of the repo — then check its configuration and the app's integration (callbacks, session checks), and mark provider-side settings `needs-verification`.
2. Locate hashing: search for `bcrypt`, `argon2`, `scrypt`, `pbkdf2`, `createHash(`, `md5`, `sha1`, `hashlib`, `Hash::make`, `password_hash`. Read the register and change-password paths and confirm the same function is used everywhere a password is written.
3. Locate token generation: `randomBytes`, `randomUUID`, `Math.random`, `uuid`, `nanoid` (nanoid's default is CSPRNG and fine), `secrets.`, `random.`, `uniqid`, `rand(`.
4. JWT: `jwt.sign`, `jwt.verify`, `jwt.decode`, `jose`, `jsonwebtoken`, `PyJWT`, `firebase/php-jwt`. Check options and where the secret comes from.
5. Sessions/cookies: session middleware config, `maxAge`, logout handler (does it destroy the server session or only clear the cookie?), password change handler (does it revoke other sessions/refresh tokens?).
6. Read the login, register, forgot-password, reset-password, verify-email, OTP handlers end to end.

### False-positive traps
- `nanoid()` and `crypto.randomUUID()` are cryptographically random.
- `createHash('sha256')` used for ETags, cache keys, file checksums or to store an already-random token is fine. It is only a finding when it hashes **passwords** (or other low-entropy secrets).
- bcryptjs is slower than native bcrypt but equally correct.
- Managed auth (Clerk, Auth0, Supabase, Firebase) handles hashing; do not report "no password hashing found".
- A short-lived JWT without server-side revocation is a design choice; report missing logout invalidation as `missing-control` low/medium, not as a vulnerability, unless tokens are long-lived (days+).

### Severity guide
- Plaintext or unsalted fast-hash passwords: **high** (critical if combined with a confirmed DB exposure path).
- `jwt.decode` used for authorization, `alg: none` accepted, hardcoded / default JWT secret: **critical** (forged tokens for any user).
- Predictable reset tokens: **critical** (account takeover).
- Reset tokens that never expire or are reusable: **medium–high**.
- No brute-force protection on login: **medium** `missing-control`.
- User enumeration: **low** (medium if the product handles sensitive membership, e.g., health or dating).
- Session not rotated at login (fixation): **medium** if an attacker can plant a session ID, else low.

### Fix patterns
- Hashing: replace with argon2id or bcrypt; on next successful login, rehash legacy hashes transparently (verify old hash → store new hash). Never "decrypt and rehash".
- JWT: `jwt.verify(token, secret, { algorithms: ['HS256'] })`; `expiresIn: '15m'` access + rotating refresh tokens, or `'1d'` for simple apps; load secret via config that throws if missing or shorter than 32 chars.
- Reset tokens: `crypto.randomBytes(32).toString('hex')`, store `sha256(token)` with `expiresAt` and `usedAt`, compare by hash lookup, mark used in the same transaction.
- Enumeration: return the same message and status ("If an account exists, we sent an email") and do the same work in both branches.
- Stack snippets: see `stacks/*.md`.

<a id="c01-recovery"></a>
### Password reset and account recovery — the details that matter
Recovery is a second login system with weaker proof of identity, so it is where most account takeovers happen. Read every step: request, delivery, token redemption, password write, aftermath.

**Pass criteria**
- The token is ≥ 128 bits from a CSPRNG, is single use, expires (15–60 minutes), and a new request invalidates earlier outstanding tokens for that user. Stored as a hash (`sha256(token)`), looked up by hash, with `usedAt` set in the same transaction that writes the password.
- The link is built from a **configured** public base URL (`APP_URL`, `NEXTAUTH_URL`, `settings.SITE_URL`), never from the request's `Host`, `X-Forwarded-Host`, `Origin` or `Referer`. Otherwise an attacker requests a reset for the victim with `Host: evil.example`; the victim receives a genuine email whose link points at the attacker, who captures the token on click.
- The reset token is not leaked after delivery: the reset page does not load third-party scripts/images (the token sits in the URL and goes out in `Referer`), sends `Referrer-Policy: no-referrer`, and exchanges the URL token for a short-lived server-side state or removes it from the address bar once validated.
- The request endpoint answers identically whether or not the account exists (same body, status, and roughly the same work — queue the email instead of sending inline so timing does not differ).
- Completing a reset invalidates all existing sessions and refresh tokens for the user (see C21), does **not** log the user in automatically unless MFA is also satisfied, and notifies the account's email.
- Security questions, "last 4 of phone/SSN", and knowledge-based recovery are not the only proof. Recovery by SMS or email does not silently bypass an enrolled second factor; if it must, the product has consciously accepted that and a notification plus a delay is applied.
- Changing the email address or phone requires re-authentication (current password or MFA) and confirmation from the **old** address (or a delay with notification) — otherwise a hijacked session becomes permanent account ownership.
- OTP-by-email/SMS codes (6 digits) have an attempt counter bound to the code, not just to the IP; ≥ 5 wrong attempts burns the code.

**How to check**
- Grep: `resetToken`, `reset_token`, `passwordReset`, `forgot`, `PasswordResetTokenGenerator`, `Password::sendResetLink`, `generate_password_reset_token`, `req.headers.host`, `req.get('host')`, `X-Forwarded-Host`, `request.build_absolute_uri`, `url_for(..., _external=True)`, `get_current_site`, `$request->getHost()`, `Request.Host`.
- Trace how the reset URL string is assembled. `${req.protocol}://${req.get('host')}/reset?token=` is host-header poisoning. Django's `build_absolute_uri` and `get_current_site(request)` are safe only with a tight `ALLOWED_HOSTS` and the `Sites` framework configured; Laravel resolves the URL from `config('app.url')` unless `trustHosts` is missing and the app calls `$request->getSchemeAndHttpHost()` itself; Rails' `default_url_options[:host]` must be set statically, not taken from `request.host`.
- Check expiry enforcement: is `expiresAt > now` actually in the WHERE clause or only stored? Is `usedAt IS NULL` required? Django's `default_token_generator` ties the token to the password hash and last login, so it is single use implicitly; its timeout is `PASSWORD_RESET_TIMEOUT` (default 3 days — long, lower it).
- Look at what the success handler does: `req.login(user)` straight after reset, no session revocation, no notification.
- Check "change email" and "change phone" handlers for a re-authentication step.

**False-positive traps**
- A reset email whose host comes from `settings.BASE_URL` is safe even if the request also contains a Host header. Only flag when request-derived values reach the URL.
- Short numeric codes are acceptable only inside an attempt-limited, short-lived, single-use, hashed-at-rest flow. Flag the missing limiter, not the digit count by itself.
- Managed providers (Auth0, Cognito, Clerk, Supabase, Firebase) host recovery; check only the app's own redirect URLs and email templates.

**Severity**
- Reset link built from the Host header with a deliverable email: **high** (zero-click-adjacent takeover of any account that can be targeted; the victim must click). Critical if the application auto-sends the email without any victim action beyond opening it and no mitigation such as strict host allow-listing exists.
- Predictable, non-expiring or reusable token: **critical** / **medium–high** (see C01 above).
- Reset does not revoke other sessions: **medium** (**high** for a product where a stolen session is the realistic threat, e.g. an admin console).
- No re-authentication to change email: **medium–high**.
- Enumeration through reset: **low**.

**Fix**
```js
// Express: link from configuration, hashed single-use token, same answer for all inputs
const token = crypto.randomBytes(32).toString('base64url');
await db.passwordReset.create({ data: { userId: user.id, tokenHash: sha256(token), expiresAt: new Date(Date.now() + 30*60e3) } });
await mail.send(user.email, `${config.PUBLIC_URL}/reset#token=${token}`);   // fragment: not sent in Referer or logs
res.status(202).json({ message: 'If an account exists, we sent an email.' });
```
Redeem inside one transaction: `UPDATE password_resets SET used_at = now() WHERE token_hash = $1 AND used_at IS NULL AND expires_at > now() RETURNING user_id`; zero rows means invalid. Then write the password, revoke sessions, notify.

<a id="c01-oauth"></a>
### OAuth 2.0 / OpenID Connect login — the details that matter
Applies to "Sign in with Google/GitHub/Microsoft", enterprise OIDC, and any app acting as an OAuth client. (An app acting as an authorization *server* needs the redirect and code rules below applied to its own endpoints.)

**Pass criteria**
- `state` is unpredictable, bound to the user's browser (stored in a cookie/session before redirecting) and verified on the callback; missing or unverified state is login CSRF (an attacker logs the victim into the attacker's account, or links the attacker's identity to the victim's account).
- Authorization-code flow with **PKCE** (`code_challenge` S256) for public clients (SPA, mobile) and, as defence in depth, confidential clients. Implicit flow (`response_type=token`) is not used.
- `redirect_uri` is registered and compared by **exact string match** at the provider; the app never builds it from user input and never accepts a `next`/`returnTo` parameter that is later used as an arbitrary redirect after login (open redirect, which can also leak codes if chained). Wildcard or prefix/regex redirect URIs in an authorization server are a finding.
- OIDC: the `id_token` is verified — signature against the provider's JWKS (pinned `alg`), `iss` equals the expected issuer, `aud` contains this client ID, `exp`/`iat` are valid, and `nonce` equals the value stored before the redirect. Using `jwt.decode`, or trusting claims returned by an unauthenticated userinfo fetch over a non-TLS URL, fails this.
- Accounts are linked or matched on `(issuer, sub)`, **not** on email alone. Matching by email is only acceptable when the provider asserts `email_verified: true` and the provider is one the product trusts for that domain. "Sign in with X" auto-merging into an existing local account by an unverified email is pre-authentication account takeover (an attacker registers the victim's address at a permissive provider, or the reverse: pre-registers the victim's email locally and the victim's later social login lands in the attacker's account).
- Tokens received from providers (access/refresh) are stored server-side, encrypted if long-lived, and not exposed to the browser unless needed. Scopes requested are the minimum.
- Dynamic client registration, if offered, restricts redirect URIs and does not let a client claim another client's identity.

**How to check**
- Grep: `state`, `code_verifier`, `code_challenge`, `nonce`, `redirect_uri`, `response_type`, `passport-oauth2`, `openid-client`, `authlib`, `django-allauth`, `socialite`, `next-auth`/`@auth/core`, `omniauth`, `Microsoft.AspNetCore.Authentication.OpenIdConnect`, `spring-security-oauth2-client`, `golang.org/x/oauth2` (`oauth2.Config.AuthCodeURL("state")` with a constant string is a finding).
- NextAuth/Auth.js: `allowDangerousEmailAccountLinking: true` on a provider whose email is not verified, `checks: ['none']` or overridden `state`/`pkce` checks, a `signIn` callback that returns `true` unconditionally without checking `email_verified`/`profile.email_verified`.
- Passport: `passReqToCallback` strategies that call `User.findOne({ email: profile.emails[0].value })` and then `done(null, user)`.
- Authorization server code: `redirect_uri.startsWith(`, `includes(`, regex without anchors, `localhost` wildcards; authorization codes that are reusable or not bound to `client_id` and `redirect_uri`.
- Native / SPA clients: custom-scheme redirects without PKCE.

**False-positive traps**
- Libraries such as `openid-client`, `authlib`, `allauth`, `Socialite`, `omniauth-rails_csrf_protection` and Spring's client implement state/nonce/PKCE and `id_token` validation by default. Confirm configuration did not disable it; do not demand a hand-written check.
- Matching on email is fine when the same provider is the only identity source and `email_verified` is checked, or when the account is linked explicitly after the user proves control of the local account (logged in, then "connect Google").
- GitHub and some providers expose multiple emails; flag only if the code takes an email without choosing a verified one.

**Severity**
- Account linking/auto-login by unverified email: **high** (account takeover without victim interaction when the attacker can set an arbitrary email at the provider; **critical** when the app also grants admin/tenant membership by email domain).
- Missing `state` on callback: **medium** (**high** when the callback can link an identity to an already-logged-in account — "connect" flows).
- `id_token` not verified (`decode`): **critical** if tokens come from the front channel or from an attacker-reachable endpoint; **high** otherwise.
- Prefix-match `redirect_uri` in an authorization server: **high** (code or token theft).
- Missing PKCE on a public client: **medium** (`hardening` if the code flow is otherwise sound).
- Missing `nonce`: **low–medium** (replay of a captured id_token; matters mostly for implicit/hybrid flows).

**Fix**
- Generate `state`, `nonce`, `code_verifier` with `crypto.randomBytes(32).toString('base64url')`, store in an httpOnly cookie or the pre-login session, delete after use; use the library's built-in checks.
- Key external identities by a unique `(provider, provider_subject)` table; link to an existing user only after a logged-in "connect" flow or after verifying `email_verified` and a confirmation email.
- Exact `redirect_uri` registration; validate any post-login `returnTo` against a same-origin path allow-list (`/^\/(?!\/)[\w\-\/]*$/`, no scheme, no backslashes).

<a id="c01-saml"></a>
### SAML single sign-on — the details that matter
SAML failures are signature-validation failures, and the library defaults matter. Only assess if inventory shows `saml`, `passport-saml`/`@node-saml/node-saml`, `samlify`, `python3-saml`, `pysaml2`, `OneLogin`, `ruby-saml`, `Saml2`/`ITfoxtec`, `spring-security-saml2`, `crewjam/saml`.

**Pass criteria**
- The response **or** the assertion is signed, and the signature is verified against the IdP certificate/fingerprint configured at deploy time (not one embedded in the response). Unsigned assertions are rejected (`wantAssertionsSigned`/`wantAuthnResponseSigned` true; `want_assertions_signed` in python3-saml's strict mode).
- The signed element is the same element the application reads. The classic XML signature wrapping attack moves a validly signed assertion elsewhere and plants an attacker-authored one where the code looks (`xpath('//Assertion/NameID')` returns the unsigned one). Safe libraries read only from the verified, reference-resolved node; hand-rolled XPath over the whole document is a finding.
- `Audience` equals this service provider's entity ID, `Recipient`/`Destination` equals this ACS URL, `Issuer` equals the configured IdP, `NotBefore`/`NotOnOrAfter` are honoured with small skew, `InResponseTo` matches an outstanding request (for SP-initiated flows), and assertion IDs are remembered to reject replay.
- The XML parser has DTDs and external entities disabled (see C24), no XSLT or XInclude on untrusted input.
- Strict mode is on in libraries that have it (python3-saml `strict: True`, node-saml `wantAuthnResponseSigned: true`, `validateInResponseTo`), and old library versions are not pinned (several wrapping and comment-injection CVEs, e.g. `NameID` comment truncation — `user@evil.com<!---->.good.com` — hit multiple libraries; check versions against advisories).
- Role/group attributes from the assertion are mapped through an allow-list, not trusted as raw role names.

**How to check:** read the ACS endpoint and the SAML library configuration. Look for `strict: false`, `wantAssertionsSigned: false`, `validateInResponseTo: 'never'`, a missing `audience`/`issuer` option, `cert` read from the incoming XML, `skipSignatureValidation`, `// TODO verify signature`, and custom `DOMParser`/`libxmljs`/`lxml`/`XmlDocument` usage on the response. Check that the SP's metadata endpoint is not what is treated as trust anchor.

**Severity:** signature not verified or unsigned assertions accepted: **critical** (log in as anyone, including admins). Signature wrapping possible through custom XPath: **critical**. Missing audience/recipient checks: **medium–high** (an assertion minted for another SP of the same IdP is replayable here). Missing replay protection: **low–medium**. Strict mode off with other checks present: **medium**.

<a id="c01-mfa"></a>
### MFA bypass paths
MFA that exists is not MFA that holds. Enumerate every way to obtain a fully authenticated session and confirm each passes the second factor.

**Pass criteria**
- The login flow has an explicit state: `password_ok` is a *partial* session (or a short-lived signed token) that authorises nothing except the MFA submit endpoint. Post-MFA endpoints check `session.mfa_verified` (or equivalent claim `amr`/`acr`) server-side; a normal login cookie issued after the password step cannot call the API.
- Other ways in also require MFA: password reset, social/SSO login (unless the IdP asserts MFA via `amr`), magic links, "remember this device" cookies, API tokens minted from a session, mobile app endpoints, legacy `/api/v1/login`, and admin impersonation.
- Verification attempts are rate limited per user (C10), TOTP codes are single use within their window (replay of the same code is rejected), and the secret is stored encrypted, not in logs or API responses after enrolment.
- Recovery codes are CSPRNG, hashed, single use, shown once, and regenerating them or disabling MFA requires re-authentication with the current factor.
- Enrolment/disable/changing the phone number requires an already authenticated and recently verified session (step-up, see C21).
- Trusted-device cookies are random, server-validated, bound to the user, expire, and are revoked on password change.
- Push/number-matching fatigue is out of scope for code review, but unlimited push re-sends on an unauthenticated endpoint are a C10 finding.

**How to check:** draw the login state machine from the code. Search `mfa`, `totp`, `otp`, `2fa`, `twoFactor`, `speakeasy`, `otplib`, `pyotp`, `django-otp`, `Fortify` two-factor, `devise-two-factor`, `webauthn`. For each endpoint that returns user data, ask what a session obtained only through the password step (or via reset/SSO) can call. Test by reasoning: skip the MFA call and request the dashboard API.

**False-positive traps:** frameworks that gate the whole session on the second factor (django-otp `OTPMiddleware` with `is_verified`, Fortify's `two-factor-challenge` before `Auth::login`) are sound. A client-only redirect to the MFA page is not a gate — read what the API enforces. An OTP step skipped for a trusted device is a design choice; flag only the cookie's weakness.

**Severity:** MFA enforced only in the UI or post-MFA APIs callable with the pre-MFA session: **high** (the control gives false assurance; critical if the account is admin-level and the password alone is realistically attackable via credential stuffing). Alternate login path (reset, SSO, legacy endpoint) skipping MFA: **high**. TOTP replay/no attempt limit on a 6-digit code: **medium–high**. Recovery codes stored plaintext: **medium**.

---

## C02 Authorization

### Pass criteria
- Every non-public endpoint enforces authentication **on the server** for that endpoint — through middleware that provably covers it, a guard/decorator, or an explicit check in the handler.
- Role/permission checks for privileged operations (admin panels, user management, billing, exports, feature flags, impersonation) are enforced server-side, close to the action, with deny-by-default.
- Users cannot change their own role, tenant, plan or verification status through generic update endpoints (no mass assignment of privileged fields).
- Function-level authorization is consistent: the same action reached through REST, GraphQL, server action, WebSocket, background job trigger or bulk/batch endpoint applies the same check.
- Client-side checks (hidden buttons, route guards in React/Vue) are never the only check.

### How to check
1. From the inventory, list every entry point with its `auth` hint. Treat "no auth hint" as unknown, not as public.
2. Read the global middleware / guard registration and work out **exactly** which paths it covers: Next.js `matcher`, Express `app.use('/api', auth)` order, NestJS global guards and `@Public()` exceptions, Django `LoginRequiredMixin`/decorators, Laravel route groups with `middleware('auth')`. Compare that coverage with the real route list. Gaps are common: `/dashboard/:path*` does not cover `/api/*`; a router mounted before `app.use(auth)` is unprotected.
3. For each endpoint decide: public by design (health, login, register, public content, webhooks with signature verification), authenticated, or privileged. Mark the expected requirement, then the actual one.
4. Read every authorization helper itself, not just where it is used. A role check that only rejects when a user is present (`if (req.user && !roles.includes(req.user.role))`), that `catch`es and continues, or that trusts a client-supplied header (`X-Tenant-Id`, `X-User-Role`, `X-Forwarded-User`) for identity or tenant fails open. The inventory's ROUTE ORDER warning lists routers mounted before a global guard — combine the two: a fail-open role check on a router mounted before `requireAuth` is an unauthenticated admin endpoint.
5. Search for role checks: `role`, `isAdmin`, `permissions`, `can(`, `authorize`, `@Roles`, `has_perm`, `Gate::`, `policy`. Check that privileged routes call them, and that the role is read from the server-side session or DB, never from the request body, a non-signed cookie, or an unverified JWT claim.
6. Mass assignment: look for handlers that pass the request body straight into an update: `Object.assign(user, req.body)`, `{...body}` / `data: body` in Prisma/Drizzle/Mongoose updates, `Model.update(req.body)`, Django `ModelForm` / DRF serializers with `fields = '__all__'`, Laravel `$guarded = []` or `fill($request->all())`, FastAPI handlers that take `dict` and `setattr` each key. A validation schema does not prevent this when it lets unknown keys through (zod `.passthrough()`, pydantic `extra="allow"`, class-validator without `whitelist`).
7. Role hierarchy: endpoints that assign roles (invite, update user, API key scopes) must stop a user from granting a role higher than their own (an `admin` inviting an `owner`, a receptionist inviting an `admin`).
8. Webhooks: confirm signature verification (Stripe `constructEvent`, GitHub HMAC) before any effect.

### False-positive traps
- Auth enforced at a parent layout in Next.js App Router does **not** protect route handlers or server actions — but a server action that itself calls `auth()` is protected. Read the action, not the page.
- NestJS: a global `APP_GUARD` protects everything not marked `@Public()`.
- Public-by-design endpoints are not findings. Ask yourself whether an anonymous user is meant to reach it.
- A webhook without session auth is correct if it verifies a signature.

### Severity guide
- Admin/privileged action reachable by any authenticated user: **high** (critical if it is user/role management → full takeover).
- Sensitive endpoint reachable unauthenticated: **high–critical** depending on data.
- Mass assignment of `role`/`isAdmin`: **high**.
- Inconsistent check on an alternative path (bulk, export): same as the primary path's impact.

### Fix patterns
- Centralize: a `requireUser()` / `requireRole('admin')` helper used at the top of each handler, or a guard that is global with explicit public exceptions (deny by default).
- Next.js: check `auth()` inside every route handler and server action; widen the middleware matcher but do not rely on middleware alone.
- Mass assignment: validate with a schema that lists allowed fields (zod object without `.passthrough()`, DRF serializer explicit `fields`, Laravel `$fillable`), then pass only the parsed object.

---

## C10 Rate limiting and abuse protection

### Pass criteria
Rate limits (or an equivalent abuse control: CAPTCHA after N failures, progressive delay, lockout, quota) exist on:
- login, OTP / 2FA verification, password reset request and reset submit, registration, email/SMS sending (verification, invites, contact forms);
- file upload; expensive endpoints (LLM/AI calls, search, report/PDF generation, export, image processing, third-party paid APIs);
- public API keys / anonymous endpoints that return data.

The limiter's key is meaningful (IP **and** account identifier for login, so one attacker cannot try many passwords against one account from many IPs, and one IP cannot spray many accounts). Behind a proxy, the client IP is derived correctly (`trust proxy` set to the actual hop count, not `true` on a directly exposed server). In multi-instance or serverless deployments the store is shared (Redis/Upstash/DB), not in-memory per process.

### How to check
1. Search: `rate-limit`, `rateLimit`, `express-rate-limit`, `@fastify/rate-limit`, `@nestjs/throttler`, `ThrottlerGuard`, `@upstash/ratelimit`, `limiter`, `slowapi`, `django-ratelimit`, DRF `throttle_classes`, Laravel `throttle:` middleware / `RateLimiter::for`.
2. For each sensitive endpoint from the inventory, mark whether a limiter applies and with what key and window.
3. Check request size limits too (body parser `limit`, upload `fileSize`, server action `bodySizeLimit`) — unbounded bodies are an availability issue under this control.
4. If no limiter exists in code, look for infrastructure hints (Cloudflare, `vercel.json` firewall, nginx `limit_req`, API gateway config). If deployment is outside the repo, the control is `fail` for the code layer **and** add a `needs-verification` note: "confirm whether the WAF/CDN applies rate limits to /api/auth/*".

### False-positive traps
- Managed auth providers (Clerk, Auth0, Supabase, Firebase, Cognito) rate-limit their own login endpoints. The app's own endpoints still need limits.
- Laravel's default `api` middleware group includes `throttle:api`; Laravel Breeze/Fortify throttle login.

### Severity guide
- No limit on login / OTP / reset: **medium** `missing-control` (high for 4–6 digit OTP codes, which are brute-forceable in hours).
- No limit on paid/expensive endpoints (LLM, SMS): **medium** (cost abuse).
- In-memory limiter on serverless: **low–medium**.

### Fix patterns
- Express: `express-rate-limit` with a stricter limiter on auth routes (e.g., 5–10 attempts / 15 min keyed by IP + normalized email); set `app.set('trust proxy', <hops>)` only when behind a known proxy.
- Next.js: `@upstash/ratelimit` (or a DB-backed counter) in the route handler/server action; middleware alone runs on the edge and needs a shared store.
- Make thresholds configurable via env and flag them as an owner decision.

---

## C11 IDOR and ownership checks

### Pass criteria
Every endpoint that takes a resource identifier (`id`, `userId`, `orderId`, `tenantId`, `slug`, file key, filename) from the path, query, body, headers or server-action arguments verifies that the caller may access **that specific** resource:
- the query itself is scoped: `where: { id, userId: session.user.id }` / `.filter(owner=request.user)` / `$user->orders()->findOrFail($id)`; or
- the record is loaded and ownership/tenant/role is compared before any data is returned or changed; or
- a policy layer (CASL, Laravel policies, Django object permissions, Postgres RLS with the user's JWT) enforces it.

This applies to reads, updates, deletes, nested resources (`/projects/:pid/tasks/:tid` must check that the task belongs to the project **and** the project to the user), bulk endpoints (check every ID), exports, file downloads, and signed-URL generation. Identifiers taken from the body for "who am I" (`userId` in a create payload) are ignored in favor of the session.

### How to check
1. From the inventory, take every entry point with `idParams` or that reads `params.id`, `req.query.*Id`, `body.*Id`, server-action arguments, or route segments like `[id]`.
2. Trace each identifier to the data-access call. Ask: is the session user part of the query or compared afterwards? Note that `findUnique({ where: { id } })` followed by returning the record is an IDOR unless something checks ownership.
3. Multi-tenant apps: confirm the tenant comes from the session/membership, not from a header or subdomain the client controls, and that every query includes it.
4. Supabase/Firebase: client-side queries rely entirely on RLS / security rules. Read the policies (`supabase/migrations/*.sql`, `firestore.rules`) — a table without RLS enabled is readable with the anon key.
5. Unguessable IDs (UUIDs, cuid) reduce discovery but are not authorization; IDs leak through URLs, logs, shared links and other API responses. Report the missing check; you may note unguessability as a mitigating factor for likelihood.

### False-positive traps
- Resources that are public by design (published posts, product pages) do not need ownership checks for reads.
- Admin endpoints guarded by a proper role check may legitimately access any record.
- A query scoped by session user (`where: { id, userId }`) followed by `update` on the same `where` is correct even without a separate comparison.

### Severity guide
- Read another user's private data: **high** (critical if it covers PII/financial data for all users through enumeration of sequential IDs).
- Modify/delete another user's data: **high**.
- Cross-tenant access in B2B SaaS: **high–critical**.

### Fix patterns
- Scope the query by owner/tenant and return 404 (not 403) when nothing matches, so existence is not disclosed.
- Introduce one helper per resource (`getOrderForUser(orderId, userId)`) and use it in every handler, server action and export path.
- Add a regression test: user B requesting user A's resource gets 404.

---

## C21 Session management

C01 asks whether a user can *prove* who they are; C21 asks what happens to that proof afterwards: how it is issued, how long it lives, where it is stored, and how it dies. Applies to cookie sessions (server-side store or signed cookie), JWT access/refresh tokens, API session tokens and "remember me" cookies. Cookie *flags* (HttpOnly/Secure/SameSite) are C09; CSRF is C06 — cross-reference, do not duplicate.

### Pass criteria
- **Fixation:** a new session ID is issued at login, at privilege change (MFA completion, role change, switching tenant, sudo/step-up), and after account recovery. The old ID is destroyed, not just unreferenced. Session IDs are never accepted from the URL, a query parameter or a request body, and the server never adopts an ID it did not generate.
- **IDs:** ≥ 128 bits from a CSPRNG, opaque (no embedded user data unless signed/encrypted), unpredictable, not derived from user ID or timestamp. Framework session middleware is used rather than hand-rolled IDs.
- **Logout invalidates server-side.** The server record is deleted (or the token is added to a denylist until its natural expiry). Clearing the cookie in the browser is not logout: a copied cookie keeps working.
- **Stateless tokens (JWT) have a revocation story.** Access tokens are short (5–15 min). Refresh tokens are opaque or JWTs with server-side state, **rotated on every use** (a used refresh token is replaced and the old one marked consumed), and **reuse detection** is implemented: presenting an already-consumed refresh token revokes the whole token family and forces re-login. Logout, password change, role/tenant change and "log out everywhere" revoke by `jti`/family ID or by a per-user `tokenVersion`/`sessionsValidAfter` timestamp checked on each request.
- **Timeouts:** idle timeout (e.g. 15–60 min for sensitive apps, longer for low-risk) *and* an absolute lifetime (e.g. 8–24 h; 30 days for a remember-me tier). Both enforced by the server using stored timestamps, not just by cookie `Max-Age`, which the client controls.
- **Credential change kills other sessions.** Changing or resetting the password, changing email, enabling/disabling MFA, or an admin disabling the account invalidates every other session and refresh token of that user (the current one is rotated, not kept).
- **Concurrent sessions:** the user can list active sessions (device, IP, last seen) and revoke them; or the product has a documented policy (single session for banking/admin, N devices). Admin and privileged roles are not allowed unlimited silent long-lived sessions.
- **Remember-me:** a separate long-lived token — random selector + validator, validator stored hashed, bound to the user, single use and rotated on each use (theft detection), revoked at logout and password change, and **does not** grant sensitive operations without re-authentication. Never a cookie containing `userId` or a reversible/unsigned credential.
- **Session data storage:** the session holds identifiers and flags, not authoritative authorization data a client can edit. Client-side stored sessions (signed cookie sessions such as Flask's, Django `signed_cookies`, `cookie-session`, Rails cookie store) contain nothing secret (they are signed, not encrypted, unless the framework encrypts) and cannot be revoked server-side — acceptable only with short lifetime and no sensitive state, and with a strong secret key (C12).
- **Token storage on the client:** bearer tokens live in `HttpOnly` cookies or in memory, not `localStorage`/`sessionStorage` where any XSS reads them (see C31 for client-side detail; report here when the app's *session design* depends on it).
- **Binding:** optional hardening — session tied to a coarse fingerprint (user-agent family, not full IP, which breaks mobile networks) or to a device-bound key (DPoP, mTLS, WebAuthn-bound sessions) for high-value apps. Absence is `hardening`, not a vulnerability.
- **Step-up state:** "recently authenticated" is tracked server-side with a timestamp (`authenticatedAt`, `mfaVerifiedAt`) and sensitive actions (change email/password, add payout account, view API keys, delete account, impersonate) require it to be fresh (e.g. ≤ 5–15 min), not merely "logged in".
- **Session state after privilege drop:** role/permission changes, tenant removal, subscription cancellation and account suspension take effect on existing sessions promptly — either permissions are read from the DB per request or sessions are revoked at the change.
- **Impersonation/support access** is marked in the session, time-boxed, audited (C16), and cannot be chained into persistent access.

### How to check
1. Identify the mechanism from inventory: `express-session`, `cookie-session`, `iron-session`, `next-auth`/`@auth/core` (`session.strategy: 'jwt' | 'database'`), `lucia`, `fastify/session`, `@nestjs` + passport, Django `SESSION_ENGINE`, Flask `session`/`flask-login`, Laravel `config/session.php`, Spring Security `SessionManagementConfigurer`, Rails `session_store`, ASP.NET `AddCookie`/`ExpireTimeSpan`/`SlidingExpiration`, Go `gorilla/sessions`/`scs`.
2. **Login handler:** does it call the regeneration primitive? Express: `req.session.regenerate(...)` (express-session does *not* regenerate automatically; Passport 0.6+ regenerates inside `req.login` by default, older versions do not — check the version). Django: `login()` cycles the key (`cycle_key`) — safe; a hand-rolled `request.session['user_id'] = …` without `cycle_key()` is not. Laravel: `$request->session()->regenerate()` after `Auth::attempt` (Breeze does this). Spring: `sessionFixation().migrateSession()` is default; `.none()` is a finding. Rails/Devise rotate by default; custom `session[:user_id] =` needs `reset_session` first. ASP.NET Core cookie auth issues a new cookie on `SignInAsync`, but custom session middleware may not. Flask-Login: `session.clear()` then login, or use `session_protection = 'strong'`.
3. **Logout handler:** find `logout`, `signout`, `destroy`, `revoke`, `invalidate`, `Auth::logout`, `reset_session`, `session.clear`, `req.logout`. Server record deleted? For JWT, is there any denylist/version check or only `res.clearCookie`/`localStorage.removeItem`?
4. **JWT/refresh:** read the refresh endpoint. Is the refresh token rotated? Stored? Does a second use of the same refresh token fail and revoke the family? What is `expiresIn` on access tokens, and on refresh tokens (30+ days non-rotating is the red flag)? Is there a `tokenVersion`/`jti` lookup in the verify path?
5. **Timeouts:** `maxAge`, `cookie.expires`, `rolling: true`, `SESSION_COOKIE_AGE` (Django default 2 weeks, non-sliding unless `SESSION_SAVE_EVERY_REQUEST`), `SESSION_LIFETIME` (Laravel default 120 min idle), `server.servlet.session.timeout` (Spring, default 30 min), `maxAge` in NextAuth (default 30 days) and `updateAge`. Look for absolute-lifetime logic (`createdAt + N`); rolling alone means an active/stolen session never dies.
6. **Password/credential change handlers:** do they delete other sessions? Django: `update_session_auth_hash(request, user)` keeps the current session and invalidates others (sessions are tied to a hash of the password). Laravel: `Auth::logoutOtherDevices($password)` requires the `AuthenticateSession` middleware. Rails/Devise: `sign_in(bypass: true)` patterns and `expire_all_remember_me_on_sign_out`. Express/custom: look for `DELETE FROM sessions WHERE user_id =` or `tokenVersion++`.
7. **Concurrency:** is there a sessions table with `user_id` + device info and a revoke endpoint?
8. **Remember-me:** grep `remember`, `rememberToken`, `persistent_login`, `remember_me`; read how the cookie is built and verified.
9. **Client storage:** `localStorage.setItem('token'`, `sessionStorage`, `document.cookie =` for auth tokens, `Authorization: Bearer ${localStorage…}`; cookies without HttpOnly set from JS.
10. **Step-up:** look at sensitive handlers (change email/password, API-key reveal, payout changes) for a re-prompt for password/MFA or a freshness timestamp.
11. Check signed-cookie session secrets (`secret: 'keyboard cat'`, `SECRET_KEY = 'dev'`, `app.secret_key = "changeme"`): a guessable secret lets an attacker mint any session (that is C12/C01 severity, **critical**; report once and cross-reference).

### False-positive traps
- Frameworks that already rotate: Django `login()`, Devise, Spring default `migrateSession`, Laravel Breeze/Fortify, Auth.js with database sessions (new session row at sign-in), Passport ≥ 0.6, Lucia (`createSession` after `invalidateSession`). Verify, do not assume absence from grep.
- Short-lived stateless JWT (≤ 15 min) with no revocation list is a **design choice** (see C01); the finding is a long-lived JWT without revocation, or missing revocation on password change when the access token lives for hours.
- Express `express-session` with `resave: false`/`saveUninitialized: false` is a configuration choice, not a flaw. `saveUninitialized: true` on an unauthenticated route only matters if it enables fixation or exhausts the store (C29).
- Mobile and kiosk apps may legitimately have a very long absolute lifetime with device binding; weigh the product.
- Managed providers (Clerk, Auth0, Supabase, Firebase) manage rotation/expiry; check the app's own session consumption (is the ID token verified server-side, is session cookie `maxAge` sane) and mark provider settings `needs-verification`.
- A session that survives logout in *another tab/device* is correct unless "log out everywhere" was requested.

### Severity guide
- Session ID not regenerated at login **and** the attacker can set the victim's session ID (ID accepted from URL/body, subdomain cookie injection, or a sibling subdomain the attacker controls): **high**. Not regenerated and no demonstrated planting vector: **low–medium** `hardening`/`vulnerability` per the vector.
- Logout does not invalidate server-side and sessions/tokens are long-lived (days+): **medium** (`missing-control`; **high** where the app handles money, admin consoles or health data and token theft is realistic, e.g. tokens in `localStorage` alongside an XSS finding).
- Password change/reset leaves other sessions or refresh tokens valid: **medium**; **high** in an admin or financial product.
- Refresh token never rotates, valid for weeks, no revocation: **medium–high**.
- Refresh-token reuse not detected (rotation exists): **low** `hardening`.
- No idle and no absolute timeout (sessions effectively forever): **medium**.
- Remember-me cookie holds a guessable value or the raw user ID: **critical**; unhashed validator in the DB, non-rotating: **medium**.
- Session tokens in `localStorage`: **low–medium** `hardening` by itself; combine with a confirmed XSS (C05) and report impact there.
- Client-side signed-cookie session with sensitive data, or guessable secret: **high–critical** (the latter).
- No ability to view/revoke sessions: **low** `missing-control`.
- Sensitive action without step-up on a long-lived session: **low–medium**.

### Unsafe vs. safe — the details that matter
```js
// UNSAFE: Express + custom login. Fixation: session ID survives login.
app.post('/login', async (req, res) => {
  const user = await verify(req.body);
  req.session.userId = user.id;               // same session ID as before login
  res.json({ ok: true });
});
// SAFE
app.post('/login', async (req, res, next) => {
  const user = await verify(req.body);
  req.session.regenerate(err => {
    if (err) return next(err);
    req.session.userId = user.id;
    req.session.createdAt = Date.now();
    req.session.save(err => err ? next(err) : res.json({ ok: true }));
  });
});
// Logout: destroy the server record, then clear the cookie.
app.post('/logout', (req, res) => req.session.destroy(() => { res.clearCookie('sid'); res.sendStatus(204); }));
```
```js
// Refresh-token rotation with reuse detection (database table: id, family_id, user_id, token_hash, used_at, revoked_at, expires_at)
async function refresh(presented) {
  const row = await db.refresh.findUnique({ where: { tokenHash: sha256(presented) } });
  if (!row || row.revokedAt || row.expiresAt < new Date()) throw new HttpError(401);
  if (row.usedAt) {                          // a consumed token is being replayed: assume theft
    await db.refresh.updateMany({ where: { familyId: row.familyId }, data: { revokedAt: new Date() } });
    throw new HttpError(401);
  }
  // mark used atomically so two concurrent refreshes cannot both win (see C22)
  const { count } = await db.refresh.updateMany({ where: { id: row.id, usedAt: null }, data: { usedAt: new Date() } });
  if (count !== 1) throw new HttpError(401);
  const next = crypto.randomBytes(32).toString('base64url');
  await db.refresh.create({ data: { familyId: row.familyId, userId: row.userId, tokenHash: sha256(next), expiresAt: addDays(30) } });
  return { access: signAccess(row.userId, { expiresIn: '10m' }), refresh: next };
}
```
```python
# Django: after changing the password keep the current session, drop the rest
user.set_password(new); user.save()
update_session_auth_hash(request, user)
# Laravel: also add 'auth.session' (AuthenticateSession) to web group, then
Auth::logoutOtherDevices($request->password);
```
JWT revocation options, cheapest first: (1) short access TTL + refresh rotation; (2) per-user `sessionsValidAfter`/`tokenVersion` column compared with the token's `iat`/`ver` on each request (one cached read, revokes everything for a user); (3) `jti` denylist in Redis with TTL equal to token remaining life (revokes one token). Do not "revoke" by adding a client-side flag.

```js
// Idle + absolute timeout enforced server-side, not just by cookie lifetime
const IDLE = 30*60e3, ABS = 12*3600e3;
app.use((req, res, next) => {
  const s = req.session; if (!s.userId) return next();
  const now = Date.now();
  if (now - s.createdAt > ABS || now - s.lastSeen > IDLE) return s.destroy(() => res.sendStatus(401));
  s.lastSeen = now; next();
});
```

### Fix patterns
- Add the regeneration call at every authentication-state change (login, MFA success, role switch, reset); destroy and recreate rather than mutate.
- Store sessions server-side (Redis/DB) with `user_id`, `created_at`, `last_seen`, `ip`, `user_agent`, `revoked_at`; give users a "sessions" page and a "sign out everywhere" button; call the same revoke routine from password change/reset, MFA change, account disable.
- For JWT-only designs: access ≤ 15 min, opaque rotating refresh with family reuse detection, revocation by `sessionsValidAfter`. For a small app with no need for statelessness, switch to server-side sessions — simpler and revocable.
- Remember-me: `selector:validator`, store `sha256(validator)`, rotate on use, delete on logout/password change, require re-auth for sensitive actions.
- Move tokens from `localStorage` to an `HttpOnly; Secure; SameSite=Lax` cookie (and add CSRF protection, C06) or keep them in memory with a silent refresh via the cookie.
- Step-up helper: `requireFreshAuth(maxAgeMinutes)` guard that checks `session.authenticatedAt`/`mfaVerifiedAt` and redirects to a re-auth prompt.
- Dynamic proof, local only: with the app running on localhost (SANDBOX.md), log in, copy the cookie, log out, replay the request with the copied cookie; a 200 confirms the missing server-side invalidation. Never do this against a deployed system.

---

## Endpoint matrix

Build this table in your notes for C02, C03, C06, C10 and C11 (put a condensed version in the report appendix). One row per entry point:

| Method | Path / action | File:line | Public? | AuthN | Role check | ID params | Ownership | Validation | CSRF-relevant | Rate limit |
|---|---|---|---|---|---|---|---|---|---|---|

"CSRF-relevant" = state-changing **and** authenticated by cookie. Empty cells are unknown — resolve them before setting the control status.
