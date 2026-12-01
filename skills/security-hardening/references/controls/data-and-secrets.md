# Data and secrets controls

C12 Secret management · C18 Database security · C19 Backup and recovery · C26 Cryptography usage · C30 Tenant isolation and data lifecycle

C26 covers how application code uses cryptographic primitives; C30 covers whether data stays inside its tenant boundary and is removed when it should be. Much of C18 and C19 lives in infrastructure. Check everything the repository shows (IaC, compose files, connection strings, migrations, scripts, docs) and turn the rest into precise `needs-verification` items — an owner should be able to resolve each one in five minutes from your instructions.

## Contents
- [C12 Secret management](#c12-secret-management)
- [C18 Database security](#c18-database-security)
- [C19 Backup and recovery](#c19-backup-and-recovery)
- [C26 Cryptography usage](#c26-cryptography-usage)
- [C30 Tenant isolation and data lifecycle](#c30-tenant-isolation-and-data-lifecycle)

---

## C12 Secret management

### Pass criteria
- No credentials in source, config, tests, Docker files, CI files, notebooks or docs: API keys, passwords, private keys, signing secrets, connection strings with passwords, OAuth client secrets, webhook secrets.
- No secret ever committed in git history (a removed secret is still leaked).
- `.env*` files with real values are not tracked; `.gitignore` covers `.env`, `.env.local`, `.env.*.local` (and `.dockerignore` covers them for image builds). A `.env.example` with placeholders is good practice.
- Code reads secrets from the environment or a secret manager and **fails closed** when they are missing — no fallback literals (`process.env.JWT_SECRET || 'changeme'`, `os.getenv('SECRET_KEY', 'dev')`, Laravel `env('APP_KEY', 'base64:...')`).
- Client bundles contain no secrets: `NEXT_PUBLIC_*`, `VITE_*`, `REACT_APP_*`, `EXPO_PUBLIC_*`, `PUBLIC_*` variables are visible to everyone — only publishable keys (Stripe `pk_`, Supabase anon key **with RLS**, Firebase web config) belong there.
- Secrets are not passed as Docker build `ARG`s / `ENV` in the image, not printed in logs or CI output.
- Secrets are scoped per environment (different values for dev/staging/prod) — note as `needs-verification` when not visible.

### How to check
1. `git ls-files | grep -iE '(^|/)\.env|\.pem$|\.key$|id_rsa|credentials|secrets?\.(json|ya?ml)'` — tracked secret-like files. The inventory reports tracked env files.
2. Run `gitleaks detect --no-banner --redact -v` or `trufflehog git file://. --no-update` if installed (they cover history). Otherwise: `scan.mjs` covers the working tree; for history, run
   `git log --all -p --no-color -G '(AKIA[0-9A-Z]{16}|sk_live_|ghp_[A-Za-z0-9]{36}|xox[bp]-|-----BEGIN [A-Z ]*PRIVATE KEY|AIza[0-9A-Za-z_-]{35})' --format='%H %an %ad %s' | head -200`
   and look only at commit metadata and the matching file names — do not paste values.
3. Check `.gitignore` / `.dockerignore`, Dockerfiles (`ARG`/`ENV` with secret names), CI files (`echo $SECRET`, secrets in `env:` of untrusted jobs), and `NEXT_PUBLIC_`-style names containing `SECRET`, `PRIVATE`, `SERVICE_ROLE`, `TOKEN`, `PASSWORD`.
4. Classify each hit: real-looking credential, test/placeholder value (`sk_test_`, `example`, `xxx`, `changeme` in an example file), or public identifier.

### Severity guide
Live production secret in tracked files or history: **critical** (assume compromised). Test-mode keys: **low–medium** (still rotate). Fallback default for a signing secret: **critical** when the default would be used in production (it often is), else high. `.env` not in `.gitignore` but not tracked: **low** `missing-control`. Service-role / admin key in a client bundle: **critical**.

### Fix patterns (you do) and owner actions (they do)
- You: move the value to an env variable, add a placeholder to `.env.example`, add patterns to `.gitignore`/`.dockerignore`, `git rm --cached` the tracked env file (this does not remove history), make config fail closed (throw at startup if missing/too short), rename misplaced `NEXT_PUBLIC_` secrets and move their use server-side.
- Owner (always `owner-action`, never do it yourself): **rotate/revoke** every exposed secret at the provider, review provider logs for misuse, decide whether to rewrite history (`git filter-repo`) and force-push — removing history does not un-leak a pushed secret, rotation does.
- Recommend adding secret scanning to CI (C20) and a pre-commit hook (gitleaks).

---

## C18 Database security

### Pass criteria
- **Transport**: connections to non-local databases use TLS with certificate verification (`sslmode=verify-full` or `require` with the provider CA; `ssl: { rejectUnauthorized: true, ca }`; MySQL `ssl-mode=VERIFY_IDENTITY`; `rediss://`; Mongo `tls=true`).
- **Least privilege**: the application connects with a dedicated user limited to its schema and the needed DML — not `postgres`/`root`/`sa`/the admin user. Migrations run with a separate, more privileged user when feasible. Read-only paths (analytics, reporting) use a read-only user.
- **Network exposure**: database ports are not published to the public internet (compose `ports: "5432:5432"` binds to all interfaces; prefer no published port or `127.0.0.1:5432:5432`); managed DBs are not "publicly accessible" with open security groups (Terraform `publicly_accessible = true`, `0.0.0.0/0` ingress on 5432/3306/27017/6379).
- **Credentials**: no default/weak DB passwords in compose files or IaC (`POSTGRES_PASSWORD=postgres`, `MYSQL_ROOT_PASSWORD=root`), credentials come from secrets (C12).
- **Encryption at rest**: storage encryption enabled for managed DBs (`storage_encrypted = true`), and **application-level encryption** for especially sensitive fields — 2FA/TOTP secrets, OAuth refresh tokens, third-party API keys stored for users, national IDs, health data, bank details — using an authenticated cipher (AES-256-GCM / libsodium) with a key from a secret manager. Passwords are hashed (C01), not encrypted.
- **Row-level security** for BaaS (Supabase, Firebase/Firestore, Appwrite, Hasura): every table/collection reachable with the public key has RLS/rules enabled and correct.
- **Migrations**: no destructive migrations without backup notes, no data-fixing migrations that log or export PII, no seed files with real data or production credentials; seeds with default admin accounts (`admin/admin`) are not run in production.
- **Query safety** is C04; **data minimization** in API responses (not returning `passwordHash`, tokens, internal fields) is assessed here: check `select`/serializers on user-related endpoints.

### How to check
Read connection setup (`DATABASE_URL` construction, `new Pool({ ssl })`, Prisma `datasource` + URL params, `settings.DATABASES`, `config/database.php`), `docker-compose*.yml`, Terraform/CloudFormation/Pulumi/Helm, `prisma/schema.prisma` and migrations for sensitive fields, `supabase/migrations/*.sql` for `enable row level security` and policies, `firestore.rules`/`database.rules.json`. Search API responses that return full user records.

### Severity guide
BaaS table without RLS reachable with public key: **critical**. Publicly reachable DB with default password: **critical**. Responses leaking password hashes/tokens: **high**. App connecting as superuser: **medium** `missing-control` (raises the impact of any SQLi). No TLS to a remote DB: **medium** (high across untrusted networks). Plaintext 2FA secrets / refresh tokens: **medium**. Compose port published in a dev-only file: **low/info** — say it is dev-only.

### Fix patterns
TLS options in the client config; a migration or doc for a least-privilege role (`CREATE ROLE app_user LOGIN; GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO app_user;`) — creating the role in production is an `owner-action`; remove published DB ports or bind to localhost; strip sensitive fields from responses with explicit `select`/serializer fields; field encryption helper for secrets at rest (key from env, fail closed).

---

## C19 Backup and recovery

### Pass criteria
Evidence (in IaC, scripts, platform config or docs) that:
- automated backups exist for every stateful store (primary DB, object storage holding user data, critical queues/state) — e.g., RDS `backup_retention_period ≥ 7`, Cloud SQL `backup_configuration.enabled`, Azure `backup_retention_days`, PITR on Supabase/Neon/PlanetScale/MongoDB Atlas, S3 versioning / replication, scheduled `pg_dump`/`mysqldump` jobs;
- deletion protection is on for production databases (`deletion_protection = true`, `skip_final_snapshot = false`);
- backups are encrypted and access-restricted, ideally stored in a separate account/region (blast-radius separation from production credentials);
- a retention policy is defined (and aligned with data-protection obligations — KVKK/GDPR deletion requests vs. backups);
- a restore procedure is documented and has been tested (runbook, `docs/restore.md`, a script with a recent test date).

Backup paths are also attack surface: backup files must not land in the web root or a public bucket, dumps must not be committed, and backup scripts must not print credentials.

### How to check
Search IaC for the attributes above; search for `pg_dump`, `mysqldump`, `mongodump`, `backup`, `snapshot`, `restore`, `velero`, `restic`, `borg`, cron files and CI scheduled workflows; check `.gitignore` for `*.sql`, `*.dump`, `backup*`; `git ls-files | grep -iE '\.(sql|dump|bak|backup)$'`.

### Status guidance
If the repository has no infrastructure definition at all, set `needs-verification` and list the exact questions: which store, is automated backup/PITR on, retention, encryption, last restore test. Do not set `fail` just because backups are configured outside the repo. Set `fail` when IaC exists and explicitly disables or omits backups for a production store (`backup_retention_period = 0`, `skip_final_snapshot = true` with no other mechanism), or when backup files are publicly exposed or committed.

### Severity guide
Committed/public database dumps: **critical/high** (it is a data breach). Production DB IaC without backups or with deletion protection off: **medium** `missing-control`. No documented restore test: **low**.

### Fix patterns
You may edit IaC in harden mode when the change is additive and safe (enable retention, deletion protection, versioning) — flag it as requiring the owner's `plan`/`apply`; never apply infrastructure yourself. Add a `docs/backup-and-restore.md` runbook template only if the user asks for documentation. Remove committed dumps from the tree (history and exposure → owner action, like secrets).

---

## C26 Cryptography usage

Scope: how application code calls crypto APIs. Password hashing and verification stay in C01 (do not duplicate); HTTPS/HSTS of the app's own endpoints stays in C08; **outbound TLS verification and every crypto API call are C26**. Inbound webhook signature verification is C27, but the primitives it uses (HMAC, constant-time compare) are judged here. Most findings are `hardening`; call something a `vulnerability` only when you can say what an attacker gets. Name what is being protected (a session cookie, a stored token, a PII column, a download link) before assigning severity.

### Pass criteria
- **Algorithms**: confidentiality uses an AEAD: AES-256-GCM, ChaCha20-Poly1305, XChaCha20-Poly1305, or a high-level library (libsodium `secretbox`/AEAD, Tink, Fernet, `age`). No ECB, no unauthenticated CBC/CTR/CFB/OFB for data an attacker can tamper with (padding oracle, bit flipping), no DES/3DES/RC4/RC2/Blowfish for new data.
- **IV / nonce**: fresh per encryption, stored beside the ciphertext. Never a constant, never derived from the key, never reused under GCM/CTR/ChaCha (GCM nonce reuse leaks the authentication key and the XOR of plaintexts). Random 96-bit nonces are fine up to roughly 2^32 messages per key; beyond that use XChaCha20 or a counter/SIV scheme.
- **Keys**: random keys come from a CSPRNG or a KMS. Keys derived from a password use a password KDF (Argon2id, scrypt, or PBKDF2-HMAC-SHA256 with a current iteration count) and a per-record salt; keys derived from other keys use HKDF. A key is never a padded/truncated password, a single-round `sha256(password)`, or a source literal (C12 owns the secret-handling side). Different purposes (encrypt, MAC, sign) use different keys.
- **Randomness**: anything an attacker must not predict (session IDs, reset/verify/invite tokens, API keys, CSRF tokens, OTPs, nonces, private-upload file names, coupon codes) comes from a CSPRNG: `crypto.randomBytes`/`randomUUID`/`getRandomValues`, Python `secrets`, PHP `random_bytes`/`random_int`, Java `SecureRandom`, Ruby `SecureRandom`, .NET `RandomNumberGenerator`, Go `crypto/rand`.
- **Hashes**: MD5 and SHA-1 are not used where collision or preimage resistance matters (signatures, integrity of downloaded artifacts, content-addressed trust, token derivation, dedup of attacker-controlled input). Message authentication uses HMAC (or keyed BLAKE2/KMAC), never `hash(secret || message)`, which allows length extension on MD5/SHA-1/SHA-256.
- **Comparison**: secrets, MACs, signatures, tokens and API keys are compared in constant time (`crypto.timingSafeEqual`, `hmac.compare_digest`, `hash_equals`, `MessageDigest.isEqual`, `CryptographicOperations.FixedTimeEquals`, `subtle.ConstantTimeCompare`/`hmac.Equal`, `Rack::Utils.secure_compare`), with equal-length inputs (`timingSafeEqual` throws on a length mismatch, so check length first or hash both sides).
- **Public-key**: RSA encryption uses OAEP, not PKCS#1 v1.5 (Bleichenbacher); RSA at least 2048 bits; EC on P-256 / Ed25519 / X25519; signature verification pins the algorithm. JWT/JWS algorithm confusion is judged here as a crypto property and reported against C01 when it is an authentication bypass: verification must pass an explicit allow-list of algorithms (`alg: none`, or an RSA public key accepted as an HMAC secret).
- **Outbound TLS verification is never disabled**: no `rejectUnauthorized: false`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, `verify=False` / `ssl._create_unverified_context`, `CURLOPT_SSL_VERIFYPEER => false`, `InsecureSkipVerify: true`, `ServerCertificateValidationCallback = (…) => true`, `DangerousAcceptAnyServerCertificateValidator`, all-trusting `X509TrustManager`, `HostnameVerifier` returning true, `OpenSSL::SSL::VERIFY_NONE`. Hostname checking stays on. Internal CAs are added to the trust store, not used as an excuse to disable checks.
- **No home-grown crypto**: no custom ciphers, XOR "encryption", hand-rolled token signing, or Base64/hex presented as protection.

### How to check
1. Grep per language (signals, not proof; read the call site):
   - Node: `createCipher\(`/`createDecipher\(` (deprecated, no IV), `aes-\d+-(ecb|cbc|ctr)`, `createHash\(['"](md5|sha1)`, `Math\.random\(` near token/otp/id names, `rejectUnauthorized\s*:\s*false`, `NODE_TLS_REJECT_UNAUTHORIZED`, `===` against `digest`/`signature`, `publicEncrypt` with `RSA_PKCS1_PADDING`, `jwt.verify(` without `algorithms`, `jwt.decode(` used for auth.
   - Python: `AES.new\(.*MODE_(ECB|CBC)`, `hashlib\.(md5|sha1)\(`, `random\.(random|randint|choice|getrandbits)` near token/otp/password/session, `verify\s*=\s*False`, `_create_unverified_context`, `==` on digests, `PKCS1_v1_5`, `Cipher.DES`, `verify_signature.*False`.
   - PHP/Laravel: `md5\(`/`sha1\(` for tokens, `rand\(`/`mt_rand\(`/`uniqid\(`, `openssl_encrypt\(` with a static `$iv` or ECB/CBC, `mcrypt_`, `CURLOPT_SSL_VERIFYPEER`, `==` on hashes (also loose-comparison `0e…` juggling), `openssl_public_encrypt` with default padding. Laravel `Crypt::` is sound and depends on `APP_KEY` (C12).
   - Java/Spring: `Cipher.getInstance\("(AES|DES|DESede)(/ECB/.*|/CBC/.*)?"\)` (bare `"AES"` means ECB), `MessageDigest.getInstance\("(MD5|SHA-?1)"\)`, `new Random\(`, `new IvParameterSpec\(new byte\[`, a `TrustManager` with an empty `checkServerTrusted`, `ALLOW_ALL_HOSTNAME_VERIFIER`, `.equals(` on a MAC/token, `RSA/ECB/PKCS1Padding`.
   - Ruby/Rails: `OpenSSL::Cipher.new\(['"]aes-\d+-(ecb|cbc)`, `Digest::(MD5|SHA1)`, `rand\(`/`Random.rand`, `VERIFY_NONE`, `==` on tokens, constant `cipher.iv =`.
   - .NET: `CipherMode.ECB`, fixed `IV`, `MD5.Create`/`SHA1.Create`, `new Random\(`, `RijndaelManaged`, `DES`/`TripleDES`/`RC2`, `ServerCertificateValidationCallback`, `RSAEncryptionPadding.Pkcs1`, `==`/`SequenceEqual` on MACs.
   - Go: `crypto/md5`, `crypto/sha1`, `crypto/des`, `crypto/rc4`, `math/rand` in files handling tokens, `InsecureSkipVerify:\s*true`, `NewCBCEncrypter` without a MAC, `bytes.Equal`/`==` on a MAC, `rsa.EncryptPKCS1v15`, a GCM nonce that is zero or a counter reset on restart.
2. For each encryption call answer four questions: which mode, where the IV/nonce comes from, whether integrity is checked (AEAD, or MAC verified before decrypting), and where the key comes from (KMS/env is fine; password, literal, or hash of a literal is a finding). Look for decrypt paths that return different errors for padding versus MAC failure.
3. For each "random" value, trace what it protects. `Math.random()` for UI effects, display shuffles, retry jitter or test data is not a finding; the same call in `generateToken`, `resetCode`, `otp`, `apiKey`, `sessionId`, `inviteCode`, or a private file name is.
4. For TLS flags, decide whether the code path is production or test/dev-only (environment conditionals, test fixtures, local scripts). Also check `.env*`, Dockerfiles and compose for `NODE_TLS_REJECT_UNAUTHORIZED=0`, `PYTHONHTTPSVERIFY=0`, `GIT_SSL_NO_VERIFY`, and deployment scripts for `curl -k` / `--insecure` / `wget --no-check-certificate`.
5. For HMAC/signature verification confirm: the MAC is computed over exactly the bytes received (raw body, not re-serialized JSON), compare is constant-time, a timestamp or nonce prevents replay where relevant, and the key is not reused for another purpose.

### False-positive traps
- MD5/SHA-1 for **non-security** uses: cache keys, ETags, fingerprints of trusted files, sharding, Git object IDs, spec-mandated fields (S3 `Content-MD5`, HMAC-SHA1 inside TOTP, OAuth1). Report only when an adversary can exploit the result being trusted; say so when downgrading.
- `Math.random`/`random.random`/`rand()` for non-secret purposes.
- `AES/GCM/NoPadding` with `GCMParameterSpec(128, iv)` where `iv` comes from `SecureRandom` per call is correct; a **static** `iv` field is the finding, not the mode.
- CBC plus HMAC verified before decryption (encrypt-then-MAC), as in older Laravel `Crypt` and Rails `MessageEncryptor`, is acceptable; migrating is `hardening`.
- Non-constant-time comparison of non-secret values (public IDs, version strings), or of a hash of a high-entropy secret used as a DB lookup key, leaks nothing useful.
- `verify=False`/`rejectUnauthorized:false` in tests, local compose services, or behind a documented dev-only flag that is off by default: `info`/`low`. In production paths or shipped CLI defaults it is a real MITM exposure.
- Misuse-resistant constructions (AES-SIV, AES-GCM-SIV, libsodium) with deterministic nonces by design.
- A random-but-not-secret value (public share slug backed by other access control) is not a C26 finding.
- `jwt.decode` without verification used only to display a claim in client code while the server verifies; flag it only when it feeds an authorization decision.

### Severity guide
- Disabled outbound TLS verification in production code carrying credentials, tokens, payment or personal data (payment gateways, OAuth token endpoints, service-to-service over untrusted networks): **high**; to a low-value public endpoint: **medium**; test-only: **info**.
- Predictable password-reset, session or API tokens (`Math.random`, `rand`, `random.random`, time seeds): **high** (account takeover), **critical** when it protects admin or reset flows and state is observable. Predictable OTP: **high**, **medium** if tightly rate-limited (C10).
- Hardcoded/static encryption key or IV protecting real user data: **high** (the key literal is also a C12 finding, **critical** if a production key).
- ECB or unauthenticated CBC protecting data an attacker can alter and resubmit (cookies, tokens, URL parameters): **high** when you can describe the tampering; at-rest-only ECB in a database: **medium**.
- Demonstrated GCM nonce reuse (static IV or counter reset): **high**.
- MD5/SHA-1 verifying signed or downloaded artifacts, or `hash(secret + message)` authenticating requests: **high** when forgery follows; **medium** when only theoretical.
- Non-constant-time MAC/token compare on an internet-facing endpoint: **low–medium** `hardening`.
- RSA PKCS#1 v1.5 encryption with a reachable decryption oracle: **high**; local envelope use only: **low**.
- Legacy cipher (DES/RC4) for new data: **medium**; for a regulated field: **high**.

### Fix patterns
Node: AES-256-GCM with a random nonce, constant-time MAC compare, CSPRNG tokens.
```js
import { randomBytes, createCipheriv, createDecipheriv, createHmac, timingSafeEqual } from 'node:crypto';

export function encrypt(key /* 32 bytes from KMS/env */, text) {
  const iv = randomBytes(12);
  const c = createCipheriv('aes-256-gcm', key, iv);
  const ct = Buffer.concat([c.update(text, 'utf8'), c.final()]);
  return Buffer.concat([iv, c.getAuthTag(), ct]).toString('base64url');
}
export function decrypt(key, token) {
  const b = Buffer.from(token, 'base64url');
  const d = createDecipheriv('aes-256-gcm', key, b.subarray(0, 12));
  d.setAuthTag(b.subarray(12, 28));
  return Buffer.concat([d.update(b.subarray(28)), d.final()]).toString('utf8');
}
export const newToken = () => randomBytes(32).toString('base64url');      // not Math.random()
const mac = createHmac('sha256', macKey).update(rawBody).digest();
const ok = mac.length === sig.length && timingSafeEqual(mac, sig);
```
- Python: `secrets.token_urlsafe(32)`; `hmac.compare_digest`; `AESGCM(key).encrypt(os.urandom(12), data, aad)` or `Fernet`; `requests.get(url, verify='/path/internal-ca.pem')` instead of `verify=False`.
- PHP: `bin2hex(random_bytes(32))`, `random_int()`, `hash_equals()`, `sodium_crypto_secretbox` or Laravel `Crypt::encryptString`.
- Java: one shared `SecureRandom`; `AES/GCM/NoPadding` with a fresh 12-byte IV per message; `MessageDigest.isEqual`; load an internal CA into a `TrustManagerFactory` rather than an all-trusting `TrustManager`.
- Ruby: `SecureRandom.urlsafe_base64(32)`, `ActiveSupport::MessageEncryptor`, `Rack::Utils.secure_compare`.
- .NET: `RandomNumberGenerator.GetBytes(32)`, `AesGcm`, `CryptographicOperations.FixedTimeEquals`; replace permissive certificate callbacks with CA/thumbprint pinning for internal CAs.
- Go: `crypto/rand.Read`, `cipher.NewGCM` with `io.ReadFull(rand.Reader, nonce)`, `hmac.Equal`, `tls.Config{RootCAs: pool}`.
When changing a stored-ciphertext format, add a version prefix so old and new data can be read during migration. Writing the migration code is in scope; running it against production data and rotating exposed keys are `owner-action` items (C12).

---

## C30 Tenant isolation and data lifecycle

C30 owns **systemic** isolation: every place tenant (organization/workspace/account) data can be read or written, and the whole life of personal data. Single-object ID tampering (`GET /invoices/42`) stays in C11 and role checks in C02. Report here when the *design* lets tenants mix (a query helper that forgets the scope, an unscoped cache key, a shared search index) or when data is not removed when it should be. A single-tenant app (personal accounts, each row owned by one user) reduces the tenant half to per-user scoping: mark it `not-applicable` and still assess the lifecycle half. See `../REGULATED-DATA.md` for stricter expectations (health, national IDs, KVKK/GDPR subject rights).

### Pass criteria
**Tenant scoping (multi-tenant apps)**
- One enforced mechanism derives the tenant from the **authenticated session/token**, never from a request parameter, header (`X-Tenant-ID`), body field or bare subdomain, unless membership is verified against the user.
- Every data-access path applies the scope by default: global ORM scopes / default managers (Laravel global scopes, `stancl/tenancy`, `spatie/multitenancy`; Django custom managers, `django-tenants`; Rails `acts_as_tenant`; Hibernate `@TenantId`/`@Filter`; EF Core global query filters; Prisma client extensions; Mongoose plugins; Sequelize `defaultScope`; GORM scopes). Hand-written `where tenantId = ?` repeated per query is `partial`: one forgotten call is a breach.
- Database-level enforcement where available. Postgres RLS needs `ENABLE` **and** `FORCE ROW LEVEL SECURITY` (the table owner bypasses it otherwise), policies with both `USING` and `WITH CHECK`, a per-request setting applied with `SET LOCAL` inside the transaction (a plain `SET` on a pooled connection leaks the previous tenant), and an application role that is neither superuser nor `BYPASSRLS`. Schema- or database-per-tenant works if the connection is chosen from the authenticated tenant.
- Raw SQL, reports, `$queryRaw`, `selectRaw`, `.extra()`, native queries, views and materialized views carry the tenant predicate (or run under RLS). Joins and `IN (ids)` lookups keep the scope on every table.
- Unique constraints are tenant-aware where intended (`UNIQUE (tenant_id, email)`); foreign keys cannot point to another tenant's rows (composite FK or check), otherwise a user can attach a foreign record by ID.
- **Caches** include tenant (and user where content differs) in every key: application caches, HTTP/CDN caches (`Cache-Control: private`, `Vary`), memoization, Next.js `unstable_cache`/fetch cache, Django `cache_page`, Laravel `Cache::remember`, Rails fragment caches, Spring `@Cacheable` (default key is the method arguments only).
- **Search indexes** (Elasticsearch/OpenSearch, Meilisearch, Algolia, Typesense, Solr, Postgres FTS): tenant filter applied server-side on every query (index per tenant, mandatory filter, or server-generated tenant-scoped keys such as Algolia secured API keys / Meilisearch tenant tokens); the client cannot supply or drop the filter.
- **Object storage**: keys/prefixes contain the tenant (`tenants/{id}/…`); access goes through server-authorized, short-lived presigned URLs or a proxy; no public-read buckets for private data; presigned URL creation checks ownership.
- **Queues, jobs, events, cron**: tenant ID travels in the message and the worker re-establishes context before touching data (Sidekiq/ActiveJob, Celery, BullMQ, Laravel queues, Spring `@Async`, Kafka consumers). No ambient "current tenant" in a thread-local / `AsyncLocalStorage` / `Current` attribute that is never reset between requests or jobs. Webhooks, imports and schedulers enter tenant context explicitly.
- **Exports, reports, analytics, logs**: CSV/PDF/BI exports, dashboards, aggregates, warehouse syncs and error trackers keep the scope, or are explicitly cross-tenant and restricted to internal staff.
- **Admin impersonation / support access** is audited (who, whom, when, why; C16), time-limited, visibly flagged, scoped to the target tenant, blocked from sensitive actions (password/email change, bulk export) without extra checks. Cross-tenant "super admin" queries live in a separate, authorized and logged code path.
- Per-tenant resource limits belong to C29.

**Data lifecycle**
- **Account/tenant deletion** removes or irreversibly anonymizes personal data everywhere it landed: primary DB and child tables (`ON DELETE CASCADE` or explicit job), object storage (uploads, avatars, exports), search indexes, caches, analytics/event stores, dead-letter queues, logs and error trackers where feasible, and third-party processors (email provider, CRM, payment customer record, support desk, Sentry, product analytics). Backups are handled by documented retention that expires them (C19); "gone from backups within N days" is acceptable when stated.
- **Soft delete** (`deleted_at`, `is_deleted`, `paranoid`, `SoftDeletes`, `acts_as_paranoid`) does not leak: default scopes exclude deleted rows everywhere (raw SQL, joins, search sync, exports, list and by-ID endpoints, unique constraints), and a later purge hard-deletes personal data.
- **Retention**: each data class has a period and an automated purge (sessions, reset tokens, audit logs, files of deleted records, inactive accounts, soft-deleted rows, temporary exports, raw webhook payloads, request logs with IPs, chat transcripts). Export files and download links expire and are deleted.
- **Minimization**: only needed fields are collected and returned (explicit `select`/serializers, also C18); no PII in URLs, logs, analytics events, error messages or third-party SDK payloads beyond need; sensitive fields are not copied into denormalized tables, indexes or caches without reason.
- **Subject access / portability / erasure** (GDPR/KVKK): the export is built for the authenticated subject only, cannot be requested for another user by ID, is delivered over an authenticated channel (not a permanent emailed link), contains only that person's data (not other users' messages or third-party personal data), and requires recent re-authentication for sensitive categories. Erasure requests are authenticated, logged and executed completely. Response deadlines are legal matters for the owner's DPO.
- **Test, seed and fixture data** contain no real customer data, production dumps, real national IDs or emails (seeds, fixtures, notebooks, screenshots, snapshots, staging databases, CI artifacts); staging copies of production are masked.

### How to check
1. Establish the tenancy model from schema and docs: grep `tenant_id|tenantId|organization_id|org_id|workspace_id|account_id|team_id|company_id` across models, migrations and queries. Compare tables that carry the column to tables holding customer data that do not (a missing column on a child table is a classic hole).
2. Find how the tenant is derived: grep `X-Tenant`, `req.params.tenantId`, `req.body.orgId`, `request.GET.get('org')`, `subdomain`, `currentTenant`, `current_org`. If the client supplies it, find the membership check.
3. Find the scoping mechanism, then list its **escape hatches** and check each restates the predicate: `withoutGlobalScopes`, `unscoped`, `IgnoreQueryFilters`, `all_tenants`, `without_tenant`, `$queryRaw`, `db.execute`, `nativeQuery = true`, `sequelize.query`, `knex.raw`, `DB::raw`, `DB::select(`, `find_by_sql`, `createQueryBuilder`.
4. Postgres RLS: read migrations/SQL for `ENABLE ROW LEVEL SECURITY`, `FORCE ROW LEVEL SECURITY`, `CREATE POLICY`; check `USING` and `WITH CHECK`, role grants, and how `app.tenant_id` is set (`SET LOCAL`/`set_config(..., true)` in a transaction versus session-level `SET`; PgBouncer transaction pooling requires the former).
5. Caches: grep `cache.get(`, `cache.set(`, `Cache::remember`, `@Cacheable`, `redis.set(`, `unstable_cache`, `memoize`, `cache_page`, `Rails.cache.fetch` and read the key for tenant/user identity; check `Cache-Control`/CDN rules for authenticated routes (C15).
6. Search and storage: `index.search(`, `client.search({ index`, `filters:`, `getSignedUrl`, `createPresignedPost`, `generate_presigned_url`, `Key:` expressions (tenant in prefix?), public ACLs.
7. Async: list job/consumer definitions and what they load by ID; do they re-check tenant? Look for `AsyncLocalStorage`, `threading.local`, `ThreadLocal`, `RequestStore`, `Current.` assigned in middleware and never cleared.
8. Lifecycle: find the delete-account/tenant path (`deleteUser`, `destroy_account`, `deactivate`, `anonymize`, `erase`, `purge`, privacy routes) and compare the stores it touches with every store the app writes to (tables, buckets, search, Stripe/CRM/mail SDK calls, analytics identifiers). Gaps are findings. Find soft-delete flags and run the scope check on them. Find retention mechanisms: Mongo `expireAfterSeconds`, Redis TTLs, S3 lifecycle rules, `pg_cron`, Laravel `model:prune`, Rails `dependent: :destroy`, Django `on_delete`, cron/scheduled workflows.
9. Subject-access export: confirm the identity comes from the session, what the content includes, delivery channel and expiry.
10. Test data: `git ls-files | grep -iE 'seed|fixture|dump|sample|mock|snapshot'`, then spot-check for realistic emails, phone numbers, 11-digit TC numbers, IBANs. Report counts and file names, never paste PII.

### False-positive traps
- A model without a tenant column that is truly global (countries, plans, feature flags, system templates); confirm nothing tenant-specific is stored there.
- A tenant filter in the service layer is fine when it is the only caller path; the finding is a second path (job, export, GraphQL resolver, admin controller) that skips it.
- `unscoped`/`withoutGlobalScopes` used to load the tenant itself or to log in by email before the tenant is known: legitimate only when a membership check follows.
- RLS "not enabled" where only a trusted backend service role reaches the table and another mechanism isolates tenants: `hardening` (defense in depth), not a breach.
- Soft-deleted rows kept for legal/accounting retention with a documented period are fine; indefinite retention of personal data with no justification is `hardening`.
- Deliberately cross-tenant data (marketplace listings, public profiles, shared templates): check only that private fields are excluded.
- Cache keys without tenant for data identical for everyone (public catalog).
- Third-party deletion cannot be proven from code: report `needs-verification` with the provider list, not `fail`.

### Severity guide
- A reachable query, export or search path returning another tenant's records to a normal tenant credential, or a client-supplied tenant parameter without a membership check: **critical**; **high** when only low-sensitivity fields or an unusual precondition.
- Cache key lacking tenant/user for authenticated content: **critical/high** by data sensitivity (shared Redis/CDN worse than per-process).
- Search filter supplied by the client or removable: **high**.
- Jobs/consumers without tenant context where the tenant ID can be injected: **high** (`needs-verification` if the producer is internal).
- RLS enabled but not forced, policies without `WITH CHECK`, or `SET` over a pool: **high** when RLS is the only control, **low–medium** as defense in depth.
- Manual per-query filters across a large codebase with no global mechanism: **medium** `missing-control`; an actual missed query is **high/critical** on its own.
- Impersonation without audit: **medium**; without scoping or sensitive-action limits: **medium–high**.
- Account deletion leaving personal data in storage/search/third parties: **medium** (regulated data **high**); third-party part is `needs-verification`.
- Soft-deleted data still served by API or search: **medium–high** by sensitivity.
- Subject-access export reachable for other users or containing others' data: **high**; export link that never expires: **medium**.
- PII in logs/analytics/URLs: **low–medium** (also C16).
- Real PII in committed fixtures or seeds: **medium–high** (a dump is also C12/C19).
- No retention purge for sessions, reset tokens, temp exports: **low** `hardening`.

### Fix patterns
Enforce scope in one place, then make bypass visible in review and tests.
- Prisma client extension:
```ts
export const forTenant = (tenantId: string) =>
  prisma.$extends({ query: { $allModels: { async $allOperations({ operation, args, query }) {
    if (['findMany','findFirst','count','updateMany','deleteMany'].includes(operation)) args.where = { ...args.where, tenantId };
    if (['create','createMany'].includes(operation)) args.data = { ...args.data, tenantId };
    return query(args);
  } } } });
```
  Use `findFirst({ where: { id, tenantId } })` rather than `findUnique({ id })`.
- Laravel: `TenantScope implements Scope` plus a `BelongsToTenant` trait (adds the `where` in `booted()` and sets `tenant_id` on `creating`); queued jobs carry the tenant ID and rebuild context. Django: a base `TenantManager` filtering on a request-scoped contextvar that raises when unset. Rails: `acts_as_tenant :account` on every tenant model, `Current` reset by the executor around jobs. Spring/Hibernate: `@TenantId` or an enabled `@Filter` per session; `@Cacheable(key = "#tenantId + ':' + #id")`. EF Core: `HasQueryFilter(e => e.TenantId == _tenant.Id)` and review every `IgnoreQueryFilters()`.
- Postgres RLS (writing the migration is additive; applying it to production is the owner's step):
```sql
ALTER TABLE invoices ENABLE ROW LEVEL SECURITY;
ALTER TABLE invoices FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON invoices
  USING (tenant_id = current_setting('app.tenant_id')::uuid)
  WITH CHECK (tenant_id = current_setting('app.tenant_id')::uuid);
-- per request, inside the transaction: SELECT set_config('app.tenant_id', $1, true);
```
- Caches: one key helper (`tenantKey(tenantId, 'report', hash)`); `Cache-Control: private` / `Vary: Cookie` on authenticated responses.
- Deletion: one idempotent `eraseUser(userId)` orchestrator listing every store, plus a scheduled purge of soft-deleted rows after the retention window; provider API calls (Stripe customer deletion, email suppression, analytics delete-user) documented as owner-configured where credentials are outside the code. Soft delete: default scope, partial unique index (`UNIQUE (email) WHERE deleted_at IS NULL`), remove documents from the search index on delete.
- Exports: derive the subject from `req.user.id`, store in a private bucket with a lifecycle expiry, deliver a short-lived link, re-authenticate first.
- Seeds: seeded fake data (Faker with a fixed seed). Removing PII from git history is an `owner-action`.
- Add a cross-tenant test: create tenants A and B, call every list/detail/export/search/job path as A, assert nothing from B appears. It is the best regression guard for systemic isolation.
