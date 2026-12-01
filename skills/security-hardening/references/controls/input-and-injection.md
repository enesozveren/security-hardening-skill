# Input and injection controls

C03 Input validation · C04 SQL / NoSQL injection · C05 XSS · C13 File upload validation · C23 SSRF & outbound requests · C24 Command, code & template injection, deserialization, XXE · C25 Path traversal & filesystem safety

Everything the client sends — body, query, path params, headers, cookies, server-action arguments, uploaded files, webhook payloads, and anything fetched from a URL the client chose — is attacker-controlled. These controls check that it is constrained at the boundary and never interpreted as code (SQL, HTML/JS, shell, templates, serialized objects, XML entities), as a destination (SSRF), or as a file path.

Split of responsibility: C03 is the generic boundary (schemas, mass assignment, prototype pollution, open redirect). When unvalidated input reaches a specific sink, report the finding under the sink's control: C04 SQL/NoSQL, C05 HTML/JS output, C23 outbound requests, C24 interpreters/parsers, C25 filesystem.

## Contents
- [C03 Input validation](#c03-input-validation)
- [C04 SQL and NoSQL injection](#c04-sql-and-nosql-injection)
- [C05 XSS](#c05-xss)
- [C13 File upload validation](#c13-file-upload-validation)
- [C23 SSRF and outbound requests](#c23-ssrf-and-outbound-requests)
- [C24 Command, code and template injection, deserialization, XXE](#c24-command-code-and-template-injection-unsafe-deserialization-xxe)
- [C25 Path traversal and filesystem safety](#c25-path-traversal-and-filesystem-safety)

---

## C03 Input validation

### Pass criteria
- Every endpoint that accepts input validates it **on the server** with a schema at the boundary: zod, valibot, yup, joi, class-validator + `ValidationPipe`, Fastify JSON schema, pydantic (FastAPI), Django forms / DRF serializers, Laravel `$request->validate()` / FormRequest.
- Schemas constrain type, format, length/size, numeric ranges and enums — not just "is a string".
- Unknown fields are stripped or rejected (zod's default `object()` strips; `.passthrough()` keeps them; class-validator needs `whitelist: true`; DRF serializers with explicit `fields`), so the parsed object can be passed to the data layer without mass assignment.
- The handler uses the **parsed** output, not the raw request after validation.
- Query parameters that drive queries (`limit`, `sort`, `orderBy`, `fields`) are allowlisted or bounded.
- Server Actions validate their arguments — they are public POST endpoints whose arguments are arbitrary.
- Client-side validation may exist for UX but is never the only validation.

### How to check
1. List entry points with input from the inventory (`validation` hint). For each, find where input is read (`req.body`, `req.query`, `req.params`, `await req.json()`, `formData.get`, action args, `request.POST`, `$request->input`) and whether a schema parses it first.
2. Look for dangerous use of unvalidated input: as an object spread into a DB call, as a key (`obj[req.query.field]`), as a sort/column name, in `merge`/`defaultsDeep`/`Object.assign` on shared objects (prototype pollution), in regexes (ReDoS, see C29), as a URL fetched by the server (**C23**), as a path (**C25**), in a shell/template/deserializer (**C24**), in redirects (open redirect). Report the sink under its own control; C03 keeps the missing-schema root cause.
3. Check body-size limits (C10 also covers this).

### False-positive traps
- Fastify routes with `schema: { body: ... }` are validated by the framework.
- NestJS DTOs validate only if `ValidationPipe` is registered (globally or per route) — check `main.ts`.
- FastAPI endpoints with pydantic model parameters are validated; raw `Request` reads are not.
- Laravel FormRequest classes validate before the controller runs.

### Severity guide
Missing validation is a `missing-control` (usually **low–medium**). It becomes a `vulnerability` with the severity of the consequence when unvalidated input reaches a sink: mass assignment of privileged fields (high), NoSQL operator injection (high), SSRF to internal services (high), open redirect (low–medium), prototype pollution with a gadget (medium–high).

### Fix patterns
- Add a schema per endpoint next to the handler; parse at the top; return 400 with field errors (no stack traces); use the parsed result only.
- For broad gaps, add a small helper (`parseBody(schema, req)`) and apply it endpoint by endpoint rather than a risky global change.
- Prototype pollution (`merge`, `defaultsDeep`, `lodash.set`, `Object.assign` on a user-keyed path, `JSON.parse` output fed to a recursive merge): reject or skip `__proto__`, `constructor`, `prototype` keys; build lookup objects with `Object.create(null)` or `Map`; parse with a schema that strips unknowns. It is a `vulnerability` only with a **gadget** (a later read of an unset property such as `isAdmin`, `shell`, `env`, `NODE_OPTIONS`, template `escapeFunction`/`outputFunctionName`, child_process options) — name the gadget in the finding; without one it is `hardening`/low. If the gadget reaches code execution, file the finding under C24 with C03 as related.
- Open redirects: allow only relative paths starting with a single `/` (and not `//` or `/\`), or an allowlist of hosts.

---

## C04 SQL and NoSQL injection

### Pass criteria
All database access uses parameterized queries or a query builder/ORM API that binds values. Identifiers (column, table, sort direction) that must be dynamic are taken from an allowlist. No user input is concatenated or interpolated into SQL, MongoDB `$where`, aggregation stages, or raw query strings.

### Unsafe vs. safe — the details that matter
| Library | Safe | Unsafe |
|---|---|---|
| node-postgres / mysql2 | `query('... WHERE id = $1', [id])`, `execute('... = ?', [id])` | `` query(`... = ${id}`) ``, `'...' + id` |
| Prisma | `` $queryRaw`... ${id}` `` (tagged template → bound), `Prisma.sql` | `$queryRawUnsafe(str)` / `$executeRawUnsafe` with interpolated strings, `Prisma.raw(userInput)` |
| Drizzle | `` sql`... ${id}` ``, query builder | `sql.raw(userInput)` |
| Knex | builder, `knex.raw('... ?', [id])` | `` knex.raw(`... ${id}`) ``, `whereRaw` with interpolation |
| Sequelize | `query(sql, { replacements })`, model finders | `query(` `...${id}` `)`, `literal(userInput)` |
| TypeORM | `.where('id = :id', { id })`, `query(sql, [id])` | `` .where(`id = ${id}`) ``, `orderBy(userInput)` |
| Mongoose / MongoDB | typed values, `sanitizeFilter: true`, schema validation | passing `req.body`/`req.query` objects as filters (allows `{ "$ne": null }`), `$where`, `$function`, `mapReduce` with strings |
| Python DB-API / SQLAlchemy | `cursor.execute(sql, params)`, `text(':id')` with bind params, ORM | f-strings / `%` formatting into `execute`, `text(f"...")` |
| Django | ORM, `raw(sql, params)`, `extra(params=...)` | `raw(f"...")`, `extra(where=[f"..."])`, `RawSQL` with formatting |
| Laravel | Eloquent, `DB::select('... ?', [$id])` | `DB::raw("... $id")`, `whereRaw("... $id")`, `orderByRaw($request->sort)` |

### How to check
1. Run `scan.mjs` — rules `C04-*` flag interpolated raw queries.
2. For each hit, confirm the interpolated value can come from a request (trace backwards) and that no allowlist/cast (`Number(x)` with NaN check, enum check) sits in between.
3. Search for dynamic `ORDER BY` / column names — the most common place parameterization is impossible and allowlists are forgotten.
4. For MongoDB, check whether request objects reach filters without type validation (`User.findOne({ email: req.body.email, password: req.body.password })` with `password: {"$ne": ""}`).

### False-positive traps
- Prisma `` $queryRaw`SELECT ... ${id}` `` is parameterized. Only the `Unsafe` variants and `Prisma.raw` are injectable.
- Interpolating a constant or a server-side allowlisted value is safe; say why in the triage.
- Template literals in migrations with constant values are not injection.

### Severity guide
Reachable SQL injection: **critical** (unauthenticated) or **high** (authenticated, limited DB user). NoSQL operator injection in login: **critical** (auth bypass).

### Fix patterns
Switch to bound parameters; allowlist identifiers (`const sortable = { created: 'created_at', total: 'total' } as const`); validate types at the boundary (C03) so objects cannot reach Mongo filters; enable Mongoose `sanitizeFilter` or `mongo-sanitize` as defense in depth.

---

## C05 XSS

### Pass criteria
User-controlled data is rendered only through context-aware escaping. Raw-HTML sinks receive sanitized content (DOMPurify/isomorphic-dompurify, `sanitize-html`, bleach/nh3) or trusted constants. URLs placed in `href`/`src`/`action`/redirects are restricted to `http(s)` (or relative). Data serialized into inline `<script>` is escaped for that context. CSP (C15) is defense in depth, not the fix.

### Sinks to search
- React/Next: `dangerouslySetInnerHTML`, `href={userUrl}` / `src={userUrl}` (javascript: URLs), `ref.current.innerHTML`, `<script>{`...`}</script>` with JSON.
- Vue/Svelte/Angular: `v-html`, `{@html}`, `[innerHTML]` with `bypassSecurityTrust*`.
- DOM: `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval`, `new Function`, `setTimeout(string)`, jQuery `.html()`, `$(userInput)`.
- Server templates: EJS `<%-`, Handlebars `{{{ }}}`, Pug `!=`, Nunjucks/Jinja `| safe`, `Markup()`, `mark_safe`, `autoescape false`, Blade `{!! !!}`, Twig `|raw`.
- String-built HTML: `` res.send(`<div>${x}</div>`) ``, `HttpResponse(f"...{x}")`.
- Markdown renderers with HTML enabled (`marked` without sanitizer, `markdown-it({ html: true })`, `react-markdown` with `rehype-raw`).
- SVG and HTML **uploads** served inline from the app origin (see C13).
- JSON responses with `Content-Type: text/html`.

### How to check
1. Run `scan.mjs` (rules `C05-*`) and list every sink.
2. For each, trace the value: does it come from users (directly or stored: profile bio, comments, product descriptions written by sellers, filenames, query params)? Is it sanitized on the way in or out?
3. Check the sanitizer configuration — `DOMPurify.sanitize(x, { ADD_TAGS: ['script'] })` or allowing `style`/`on*` attributes defeats it.

### False-positive traps
- React JSX text (`{user.name}`) and attribute values (except URL attributes) are escaped.
- `dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(x) }}` with default config is fine.
- Static content from the codebase or CMS content written only by trusted admins: report at most as `hardening` with the trust assumption stated.

### Severity guide
Stored XSS reaching other users: **high** (critical if it reaches admins and the session is token-in-localStorage or there is no CSRF protection — admin takeover). Reflected XSS: **medium–high**. Self-XSS only: not a finding (info at most).

### Fix patterns
Escape by default; sanitize where HTML is needed; validate URL schemes (`new URL(x).protocol` in `['http:', 'https:']`); serialize script data with `JSON.stringify(data).replace(/</g, '\\u003c')` or a library (`serialize-javascript`); add CSP as defense in depth.

---

## C13 File upload validation

### Pass criteria
- Size limits per file and per request; file count limits.
- Type is checked by **content** (magic bytes via `file-type`, `python-magic`/`filetype`, Laravel `mimes` rule which inspects content) against an allowlist, plus an extension allowlist. The client-provided `Content-Type` / `file.mimetype` alone is not a check.
- Stored filenames are generated server-side (UUID + allowlisted extension). The original name is never used as a path; no `../` traversal possible (path rules and archive extraction: C25).
- Files are stored outside the web root / public directory, or in object storage with private ACL and short-lived signed URLs.
- Files are served with `Content-Disposition: attachment` (or from a separate sandbox domain) and `X-Content-Type-Options: nosniff`. SVG, HTML, XML and PDF uploads are either rejected, sanitized, or never served inline from the app origin.
- Images are re-encoded when practical (strips metadata and polyglots); archives are not extracted without zip-slip and zip-bomb checks.
- Upload endpoints require authentication (unless public by design) and are rate-limited (C10).
- Optional for high-risk apps: malware scanning (ClamAV, provider scanning).

### How to check
Search `multer`, `busboy`, `formidable`, `@fastify/multipart`, `req.formData()`, `formData.get(` with `File`, `UploadFile`, `request.FILES`, `$request->file(`, `putObject`, `upload(`, `createPresignedPost`, `getSignedUrl`. For presigned uploads, check the policy (content-length-range, content-type conditions, key prefix fixed by the server).

### Severity guide
Upload of executable content into a served/executed directory (PHP in public, server-side templates): **critical** (RCE). Path traversal on write: **critical/high**. HTML/SVG served inline from app origin: **high** (stored XSS). Missing size limits: **medium** (DoS / cost). Type checked only by client MIME: **medium**.

### Fix patterns
Set `limits: { fileSize, files }`; verify magic bytes against an allowlist; `crypto.randomUUID() + ext`; store in a private bucket or a directory outside `public/`; serve through a handler that sets `Content-Disposition: attachment` and `nosniff` after an authorization check.

---

## C23 SSRF and outbound requests

### Pass criteria
- Wherever the server fetches a URL or connects to a host that a user, tenant, webhook payload or third-party document influences, the destination is checked **after DNS resolution** against a policy: scheme `http`/`https` only, port allowlist (80/443 unless justified), and every resolved IP is public (not loopback, private, link-local, CGNAT, multicast, unique-local, unspecified, or an IPv4-mapped IPv6 form of those).
- The connection is made to the **validated IP** (or the check runs inside the HTTP client's connect hook / custom `lookup`), so a second DNS answer cannot swap in an internal address (rebinding, TOCTOU).
- Redirects are disabled or each hop is re-validated; response size, timeout and content-type are bounded.
- Where the destinations are known (partner APIs, CDN, OAuth issuers), an **allowlist** of hosts is used instead of a denylist.
- Cloud metadata is unreachable or hardened: IMDSv2 required with hop limit 1 on AWS, no over-broad workload credentials, GCP/Azure metadata guarded by their mandatory headers (which the app must never let user input set).
- Server-side renderers (headless Chrome, wkhtmltopdf, HTML-to-PDF/image, SVG/Office converters, email-to-HTML) do not load user-chosen URLs or resources from inside the trust boundary, or run in an egress-restricted sandbox.
- Responses of server-side fetches are not reflected verbatim to the caller unless the destination is allowlisted (that turns blind SSRF into full read).

### Sinks to search
- Node: `fetch(`, `axios(` / `axios.get(`, `got(`, `undici.request`, `node-fetch`, `http.get` / `https.request`, `request(`, `superagent`, `needle`, `ky`, and `new URL(userInput)` feeding any of them.
- Python: `requests.get/post(`, `httpx.`, `urllib.request.urlopen`, `urllib3`, `aiohttp` sessions, `pycurl`, `PIL.Image.open(urlopen(...))`.
- PHP: `file_get_contents($url)`, `curl_init($url)`, `fopen('http…')`, Guzzle `->request(`, `Http::get(`, `get_headers`, `SoapClient($wsdl)`, `simplexml_load_file($url)`, `getimagesize($url)`.
- Java/Kotlin: `new URL(x).openConnection()`, `HttpClient.send`, `RestTemplate`, `WebClient`, OkHttp `Request.Builder().url(x)`, `ImageIO.read(URL)`, Apache `HttpClients`.
- .NET: `HttpClient.GetAsync(url)`, `WebClient.DownloadString`, `HttpWebRequest.Create`, `XmlReader.Create(url)`. Ruby: `Net::HTTP.get(URI(x))`, `open-uri` (`URI.open`), Faraday, HTTParty, RestClient. Go: `http.Get(`, `http.NewRequest(`, `client.Do(`, `net.Dial(`.
- Feature shapes: link/URL previews and unfurlers, "import from URL", avatar/image proxies and `next/image` `remotePatterns` set to `**`, webhook **delivery** (tenant-configured callback URLs), RSS/feed readers, OAuth/OIDC discovery (`issuer`, `jwks_uri`, `.well-known` fetched from a user-supplied domain), SAML metadata URLs, PDF/screenshot services (`page.goto(url)`, `wkhtmltopdf`, `html-pdf`, WeasyPrint `url_fetcher`), IdP/integration "test connection" buttons, Git/package mirror URLs, and outgoing URLs built from the `Host` / `X-Forwarded-Host` header.

### How to check
1. Run `scan.mjs` (rules `C23-*`) and list every outbound call whose URL/host is not a literal.
2. Trace the destination backwards: literal, config/env (trusted), tenant-stored (semi-trusted — in multi-tenant SaaS the tenant is an attacker), or request-derived. Only the last two are candidates.
3. Read the guard, if any, against the bypass table below instead of assuming it works.
4. Check the client's redirect setting (`redirect: 'manual'`, `maxRedirects: 0`, `allow_redirects=False`, `CURLOPT_FOLLOWLOCATION`, `followRedirects`).
5. Check whether the response body, headers or error text come back to the caller (read vs. blind SSRF) — this sets severity.
6. For deployment files in the repo: IMDS options (`http_tokens = "required"`, `http_put_response_hop_limit = 1`), NetworkPolicies/egress rules, and internal services bound to `0.0.0.0` without auth (Redis, Elasticsearch, Docker TCP socket, Actuator, dashboards).

### Bypasses a guard must survive
| Trick | Example | Typical broken guard |
|---|---|---|
| Alternate IPv4 notation | `http://2130706433/`, `http://0x7f000001/`, `http://0177.0.0.1/`, `http://127.1/`, `http://0/` | `startsWith('127.')`, regex on dotted quad |
| IPv6 forms | `http://[::1]/`, `http://[::ffff:127.0.0.1]/`, `http://[::ffff:a9fe:a9fe]/` (metadata), `fd00::/8`, `fe80::/10` | IPv4-only checks |
| Hostname resolving internally | `localtest.me`, `*.nip.io`, attacker DNS A record → 10.x | hostname-only allow/deny lists |
| DNS rebinding / resolve-then-connect | first lookup public, the one the client uses private; TTL 0 | validate with `dns.lookup`, then hand the **hostname** to the client |
| Redirect | public URL answers `302 → http://169.254.169.254/…` | check applied to the first URL only |
| Parser differential | `http://allowed.com@evil.com/`, `http://evil.com#@allowed.com/`, `http://evil.com\.allowed.com` | regex or `includes('allowed.com')`; validator and client parse differently |
| Scheme switch | `gopher://`, `file:///etc/passwd`, `dict://`, `ftp://`, `jar:` (Java), `data:` | no scheme check; curl-based loaders accept far more than http |
| Trailing dot / case / unicode | `http://localhost./`, `HTTP://LocalHost` | exact string compare |
| Port confusion | `http://10.0.0.1:6379/` (Redis), `:2375` (Docker) | host check without a port allowlist |

### Cloud metadata and internal services
- AWS: `http://169.254.169.254/latest/meta-data/iam/security-credentials/<role>` is one GET on IMDSv1. IMDSv2 needs a `PUT` for a session token plus a header, and with hop limit 1 container/proxy forwards fail — so most GET-only SSRF primitives get nothing. Enforcing it is a cheap, high-value owner action. ECS tasks also expose `169.254.170.2` credentials.
- GCP: `metadata.google.internal/computeMetadata/v1/` requires `Metadata-Flavor: Google`; Azure IMDS requires `Metadata: true`. A primitive that can set headers (or legacy endpoints) removes that protection.
- Always on the attacker's list: loopback admin ports, Docker API `:2375`, Consul/etcd, Elasticsearch `:9200`, Redis `:6379`, Spring Actuator, kubelet `:10250`, and internal microservices that trust "being inside the network" (C02 service-to-service auth).

### False-positive traps
- Fixed base URL with only a path or query value from the user is not SSRF (host cannot change). Path injection into an internal API is still a C02/C11 matter — mark it related.
- Destination from server config/env or a hard-coded SDK endpoint.
- Browser-side `fetch` is C31/CORS, not SSRF.
- Webhook URLs configured only by trusted operators, with that assumption stated: `hardening`.
- A vetted library (`ssrf-req-filter`, `ssrf-filter`, `safeurl`) **is the thing that actually makes the request** — verify it is used for the call and not merely imported.
- An egress proxy/NAT that already blocks internal ranges lowers severity; when only the repo is visible, record it under `needs_verification`.

### Severity guide
Attacker reads cloud credentials or internal admin data back: **critical** (unauthenticated) / **high** (authenticated). Blind SSRF that can reach internal HTTP services (port scan, trigger unauthenticated internal actions): **medium–high**. Restricted to public https hosts with only a missing redirect check: **low–medium**. Operator-only setting without a guard: `hardening` / low. Denylist guard with a demonstrated bypass: **high** if the internal destination class is reachable, else **medium**.

### Fix patterns
Principle: validate the **address that will actually be connected to**, not the string the user typed.

Node (vet, then connect to the vetted IP):
```js
import { lookup } from 'node:dns/promises';
import ipaddr from 'ipaddr.js';
import { Agent } from 'undici';

const BLOCKED = new Set(['loopback','private','linkLocal','uniqueLocal','unspecified','multicast','carrierGradeNat','reserved','broadcast']);
export async function safeFetch(raw) {
  const u = new URL(raw);
  if (!['http:', 'https:'].includes(u.protocol)) throw new Error('scheme');
  if (u.port && !['80', '443'].includes(u.port)) throw new Error('port');
  const addrs = await lookup(u.hostname, { all: true, verbatim: true });
  for (const { address } of addrs) {
    let ip = ipaddr.parse(address);
    if (ip.kind() === 'ipv6' && ip.isIPv4MappedAddress()) ip = ip.toIPv4Address();
    if (BLOCKED.has(ip.range())) throw new Error('blocked address');
  }
  const { address, family } = addrs[0];
  const dispatcher = new Agent({ connect: { lookup: (_h, _o, cb) => cb(null, address, family) } });
  return fetch(u, { dispatcher, redirect: 'manual', signal: AbortSignal.timeout(5000) });
}
```
Prefer `ssrf-req-filter`, `request-filtering-agent` or `ssrf-agent` over hand-rolled code. If redirects are needed, re-run the whole check per hop (cap at 3).

- Python: `requests` has no connect hook — vet with a resolver and connect through a library built for it (`advocate`) or a custom `urllib3` connection class; always `allow_redirects=False` / `follow_redirects=False`, timeouts, and a response size cap (`stream=True`, read limited bytes).
- Java/Spring: resolve with `InetAddress.getAllByName`, reject `isLoopbackAddress/isSiteLocalAddress/isLinkLocalAddress/isAnyLocalAddress/isMulticastAddress` plus `fc00::/7` and `100.64.0.0/10`; use a custom `DnsResolver` (Apache) so the vetted address is the connected one; `followRedirects(NEVER)`.
- PHP: `filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)` on every resolved address, then pin with `CURLOPT_RESOLVE`, `CURLOPT_FOLLOWLOCATION => false`, `CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS`. Laravel: `Http::withoutRedirecting()->timeout(5)`.
- Ruby: `SsrfFilter.get(url)` (`ssrf_filter` gem). Go: a `net.Dialer.Control` function that rejects internal addresses at connect time (it sees the final IP, which is the correct hook) plus `CheckRedirect` returning `http.ErrUseLastResponse`. .NET: `SocketsHttpHandler.ConnectCallback` that resolves and checks, `AllowAutoRedirect = false`.
- Headless renderers: intercept every sub-request (`page.setRequestInterception(true)`) and apply the same policy; run the browser/wkhtmltopdf in a container with no route to internal networks; `--disable-local-file-access`; never render user HTML with `file://` access (C25).
- Owner actions (add to `owner_actions`): enforce IMDSv2 + hop limit 1; deny RFC1918 / `169.254.0.0/16` egress from the app tier (security group, NetworkPolicy) or force outbound traffic through an egress proxy (Smokescreen-style) that enforces the policy; stop exposing unauthenticated Docker/Redis/Elasticsearch ports internally.

---

## C24 Command, code and template injection, unsafe deserialization, XXE

### Pass criteria
- No user-influenced string reaches a shell, an `eval`-like function, a template compiler, a native-object deserializer, an XML parser with external entities enabled, or an LDAP/XPath/expression-language query as **code or syntax**.
- Subprocesses use argument arrays without a shell; the executable is fixed or allowlisted; user values that become arguments cannot be parsed as options (`--` separator, leading `-` rejected, strict value shape).
- Templates are loaded from files in the codebase; user content is only ever passed as **data**. Where tenants author templates (emails, invoices, CMS), a sandboxed logic-less engine runs with no helper that reaches the runtime.
- Untrusted input is deserialized only from data formats (JSON + schema); native object serializers are limited to trusted, integrity-protected data (signature verified before parsing).
- XML parsers have DTDs and external entities disabled and size limits set.
- Values written into HTTP headers, `Location`, cookies, SMTP headers and log lines have CR/LF rejected or stripped.

### Sinks to search
**Shell / process**
- Node: `child_process.exec/execSync`, `spawn/execFile` with `{ shell: true }`, template-literal commands, `shelljs.exec`, `simple-git` / npm / git wrappers fed raw args.
- Python: `os.system`, `os.popen`, `subprocess.*(…, shell=True)`, `asyncio.create_subprocess_shell`, `pty.spawn`.
- PHP: `system`, `exec`, `shell_exec`, `passthru`, `popen`, `proc_open`, backticks, `mail()` additional-parameters, `escapeshellcmd` (does **not** protect arguments).
- Ruby: backticks, `%x()`, `system("single string")`, `exec`, `Open3.capture3("string")`, `IO.popen(string)`, `open("|cmd")`.
- Java/Kotlin: `Runtime.getRuntime().exec(String)`, `ProcessBuilder("sh","-c", …)`, Groovy `"…".execute()`. .NET: `Process.Start` with `UseShellExecute = true` or `cmd /c`. Go: `exec.Command("sh","-c", …)` / `bash -c`.

**Code evaluation**
- JS: `eval`, `new Function`, `vm.runInNewContext` / `runInThisContext` (`vm` is not a security sandbox; `vm2` is abandoned and escapable), `setTimeout("string")`, `setInterval("string")`, `require(userPath)`, dynamic `import(userInput)`.
- Python: `eval`, `exec`, `compile`, `__import__(user)`, `importlib.import_module(user)`, `getattr(mod, user)()`. PHP: `eval`, `assert($string)`, `create_function`, `preg_replace` with `/e`, `call_user_func($_GET[..])`, `include/require $user` (also C25). Ruby: `eval`, `instance_eval(str)`, `send(user_method)`, `constantize`. Java: `ScriptEngine.eval`, `GroovyShell.evaluate`, `Class.forName(user)`. .NET: `CSharpScript.EvaluateAsync`, `Assembly.Load*`, `Activator.CreateInstance(Type.GetType(user))`.

**Template injection (SSTI)** — the user string is the template **source**
- Python: `render_template_string(user)`, `Template(user).render()`, `jinja2 Environment().from_string(user)`, Django/Mako/Tornado `Template(user)`. Jinja2 payloads walk `__class__.__mro__` to `os`.
- JS: `ejs.render(userString)`, `pug.compile(user)`, `Handlebars.compile(user)`, `nunjucks.renderString(user)`, `_.template(user)`.
- PHP: Twig `createTemplate(user)` / ArrayLoader built from input, Smarty `fetch('string:'.$user)`, `Blade::render($user)`. Java: Freemarker/Velocity/Pebble from strings, Thymeleaf with user-controlled **view names or fragments** (`return "x/" + name`, `__${…}__` preprocessing). Ruby: `ERB.new(user).result`. Go: `text/template` from user text. .NET: RazorEngine / Scriban from strings.

**Deserialization**
- Python: `pickle.load(s)`, `cPickle`, `shelve`, `marshal.loads`, `yaml.load` without `SafeLoader` (and `unsafe_load`), `jsonpickle.decode`, `dill`, `joblib.load`, `torch.load` without `weights_only=True`, `numpy.load(allow_pickle=True)`, `pandas.read_pickle`.
- Java: `ObjectInputStream.readObject`, `XMLDecoder`, `XStream.fromXML` without an allowlist, Jackson `enableDefaultTyping()` / `activateDefaultTyping` / `@JsonTypeInfo(use = Id.CLASS)`, SnakeYAML `new Yaml().load` (needs `SafeConstructor`), Hessian/Kryo without registration, JNDI `lookup(user)`.
- .NET: `BinaryFormatter`, `NetDataContractSerializer`, `SoapFormatter`, `LosFormatter`, Json.NET with `TypeNameHandling` other than `None`, `JavaScriptSerializer` with a type resolver.
- PHP: `unserialize($user)`, and `phar://` paths reaching file functions. Ruby: `Marshal.load`, `YAML.load` (Psych < 4), `Oj.load` object mode; Rails cookies/sessions signed with a leaked `secret_key_base`. Node: `node-serialize`, `serialize-to-js`, `funcster`, `cryo`, js-yaml `load` with unsafe schemas.

**XML (XXE, entity expansion)**
- Python: `lxml.etree.XMLParser(resolve_entities=True / load_dtd=True / no_network=False)`; stdlib `xml.etree` / `minidom` / `sax` are not XXE-prone by default but allow entity-expansion bombs — use `defusedxml`.
- Java: `DocumentBuilderFactory`, `SAXParserFactory`, `XMLInputFactory`, `TransformerFactory`, `SchemaFactory`, `XPathFactory`, JAXB `Unmarshaller` without disabling DOCTYPE.
- .NET: `XmlDocument` with an `XmlResolver` assigned, `XmlTextReader` with `DtdProcessing.Parse` (modern runtimes are safer by default; look for settings that re-enable). PHP: `LIBXML_NOENT`, `LIBXML_DTDLOAD`, `libxml_disable_entity_loader(false)`. Ruby: Nokogiri `noent` / `dtdload`, REXML entity expansion. Node: `libxmljs` with `noent: true`, `fast-xml-parser` entity options, SAML/SOAP/docx/xlsx/SVG processors that parse user documents.

**Other interpreters**
- LDAP: filters built by concatenation (`"(uid=" + user + ")"`, `DirContext.search`). XPath: `xpath.select("//u[@n='"+user+"']")`, `selectNodes`.
- Expression languages: Spring `SpelExpressionParser().parseExpression(user)` with `StandardEvaluationContext`, `@PreAuthorize` / `@Value` strings built from input, OGNL/Struts `%{…}`, JSP/JSF EL, MVEL, Elasticsearch/Groovy script fields. (GraphQL is C27.)
- Header/CRLF and log injection: `res.setHeader(name, userValue)`, `res.redirect(userUrl)`, `header("Location: ".$_GET['u'])`, `response.addHeader`, hand-built `Set-Cookie`, SMTP fields from input (extra headers / BCC), `logger.info(userValue)` where newlines forge entries, plus `${jndi:…}` lookups in log4j2 < 2.17.

### How to check
1. Run `scan.mjs` (rules `C24-*`) and list each sink with its argument expression.
2. For each, ask whether any part of the string/array/object is user-influenced (request, DB values users wrote, file contents, queue payloads, webhooks, third-party data, filenames). Trace through helpers — a "safe" wrapper around `exec` is the usual culprit.
3. Shell sinks: array + no shell means metacharacters are inert, but still check **argument injection** (below). A string command with hand-written quoting is a finding.
4. Deserialization: identify the data origin. Cookies, request bodies, uploaded model/pickle files, cache and queue messages, and values signed with a weak or leaked key are untrusted; a private file the app wrote itself is not.
5. XML: look at parser construction, not only `parse()`; check library versions where defaults differ.
6. Templates: separate `render(template_file, data)` (safe) from `render(string_with_user_input)` (SSTI). Also check user-editable email/notification templates stored in the DB. Quick proof pattern: `{{7*7}}` rendering `49`.

### Unsafe vs. safe — the details that matter
| Stack | Unsafe | Safe |
|---|---|---|
| Node | `` exec(`convert ${name} out.png`) ``; `spawn(cmd, { shell: true })` | `execFile('convert', ['--', name, 'out.png'])` — no shell, `--` before user values |
| Python | `subprocess.run(f"ffmpeg -i {f}", shell=True)`; `os.system(...)` | `subprocess.run(["ffmpeg","-i",f], check=True, timeout=60)` |
| PHP | `system("convert $f")`; `escapeshellcmd` | `proc_open([...array...])` (PHP ≥ 7.4); `escapeshellarg` per argument as fallback; prefer native libs |
| Ruby | `` `convert #{f}` ``; `system("tar xf #{f}")` | `system("tar", "xf", f)` (multi-arg form skips the shell) |
| Java | `Runtime.exec("sh -c " + cmd)` | `new ProcessBuilder(List.of("tar","xf",f)).start()` |
| .NET | `Process.Start("cmd", "/c " + x)` | `ProcessStartInfo` with `ArgumentList.Add(...)`, `UseShellExecute = false` |
| Go | `exec.Command("sh","-c", s)` | `exec.Command("tar","xf", f)` |
| PyYAML | `yaml.load(s)` | `yaml.safe_load(s)` |
| pickle | `pickle.loads(body)` | JSON + pydantic; unpickle only data you wrote, after an HMAC check |
| Jinja2 | `render_template_string(user)` | `render_template("x.html", v=user)`; `SandboxedEnvironment` for tenant templates (reduces, does not eliminate) |
| Java XML | default `DocumentBuilderFactory.newInstance()` | `FEATURE_SECURE_PROCESSING`, `disallow-doctype-decl = true`, `setXIncludeAware(false)`, `setExpandEntityReferences(false)` |
| PHP | `unserialize($_COOKIE['x'])` | `json_decode`, or `unserialize($s, ['allowed_classes' => false])` |
| Jackson | `mapper.enableDefaultTyping()` | no default typing; `PolymorphicTypeValidator` allowlist if polymorphism is required |
| Json.NET | `TypeNameHandling.Auto/All` on untrusted JSON | `TypeNameHandling.None` + `SerializationBinder` allowlist if needed |

**Argument injection** — with an array and no shell, a value starting with `-` still becomes an option:
- `git clone --upload-pack=<cmd>`, `git -c core.sshCommand=…`, `git ls-remote ext::sh -c …`, `git diff --output=file`; `curl -o`, `-K`, `@file`, `file://`, `gopher://`; `ffmpeg`/`ffprobe` follow `concat:`/HLS playlists and read local files or make network calls (restrict with `-protocol_whitelist`, never feed user playlists); ImageMagick handles `@file`, `msl:`, `ephemeral:`, `url:` pseudo-formats (use `policy.xml`, prefix with an explicit format such as `png:`, or use libvips/Sharp); `tar --checkpoint-action`, `--to-command`; `rsync -e`; `zip -TT`; `find -exec`; `sendmail -X/-C`.
- Fix: `--` before positional user values, reject values starting with `-`, validate with a strict regex/allowlist, pass vetted absolute paths (C25), run without network.
- Wildcard injection: shell globs over directories containing user-named files (`tar cf x.tar *`) make a file named `--checkpoint-action=exec=sh` an option.

### False-positive traps
- `exec` with a constant string or a validated-enum value; `execFile` / `spawn` without `shell: true` and a fixed executable (still check argument injection).
- `yaml.safe_load`, `yaml.load(x, Loader=SafeLoader)`, `JSON.parse`, `json.loads`.
- `eval` / `new Function` in build tooling or bundler output; `vm` running trusted code.
- Template `render(file, data)` where data contains `{{7*7}}` — that is just text. SSTI requires the user text to be the template source.
- `pickle` reading a file the app wrote to a private path with no user write route (record the assumption; flag if upload dirs overlap — C13/C25).
- Parsers hardened by default (`defusedxml`, modern .NET `XmlDocument`, PHP 8 libxml defaults) — confirm nothing turns entity loading back on.
- Structured JSON loggers are not log-injection sinks.

### Severity guide
Reachable command/code/template injection or untrusted native deserialization: **critical** (unauthenticated) / **high** (authenticated user) — all are RCE. SpEL/OGNL on user input: **critical**. SSTI in a sandboxed engine: **medium–high**. XXE with file read or SSRF: **high**; XXE limited to entity-expansion DoS: **medium** (C29 related). LDAP/XPath injection giving auth bypass: **high**. Argument injection needing a dangerous option on the binary: **medium–high**, by binary. CRLF with demonstrable response splitting or cookie injection: **medium**, otherwise **low**; log injection: **low**. Prototype pollution that reaches a code-execution gadget: **high**, filed here with C03 related. Sink fed only by trusted admin configuration: `hardening`.

### Fix patterns
- **Remove the interpreter**: use library APIs (Sharp/libvips instead of ImageMagick shell-outs, `archiver` instead of `zip`, a driver instead of `psql`, a git library with fixed arguments).
- When a subprocess is unavoidable: fixed executable, array arguments, `--`, strict validation, timeout, minimal environment (`env: {}`), non-root user, no network, resource limits; operate on filenames you generated (C25).
- Replace `eval`-style dispatch with lookup tables (`handlers[name]` after an allowlist check) or real parsers (`JSON.parse`, `ast.literal_eval`).
- Templates: never compile user strings. For tenant-authored content use a logic-less engine (Liquid/Mustache) with an allowlisted helper set, run it with CPU/time limits, or render sanitized Markdown. Thymeleaf: return fixed view names; validate path variables before concatenating.
- Deserialization: switch to JSON + schema. If a native format is unavoidable, verify an HMAC/signature **before** parsing and restrict classes (`ObjectInputFilter` allowlist, `allowed_classes`, `SerializationBinder`, a `find_class` override for pickle). `torch.load(..., weights_only=True)` or `safetensors`; Rails `YAML.safe_load(str, permitted_classes: [...])` and rotate `secret_key_base` if it ever leaked.
- XML: `defusedxml`; lxml `XMLParser(resolve_entities=False, no_network=True, load_dtd=False, huge_tree=False)`; Java as in the table plus `ACCESS_EXTERNAL_DTD=""` and `ACCESS_EXTERNAL_SCHEMA=""`; .NET `XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersFromEntities = 1024 }`; PHP never pass `LIBXML_NOENT` / `LIBXML_DTDLOAD`; cap document size (C29).
- LDAP/XPath: escape with the library function (`ldap.filter.escape_filter_chars`, Spring `LdapEncoder.filterEncode`) or use parameterized XPath variables; bind as the user rather than search-and-compare.
- Headers/CRLF: current Node, Python and Go reject newlines in header values (verify the framework version); older stacks, hand-built raw responses, SMTP and `Location` do not — strip or reject `[\r\n]`, or validate against an allowlist. For logs, encode user fields as JSON or escape control characters; keep log4j2 ≥ 2.17.1.

---

## C25 Path traversal and filesystem safety

### Pass criteria
- User-controlled names/paths never reach filesystem APIs (read, write, delete, list, `sendFile`, `include`, static serving) unless **resolved to a canonical absolute path and checked to lie inside an intended base directory** (prefix check that includes the separator, or `relative()` not starting with `..`).
- Better: users choose an ID, and the server maps it to a server-generated path or object key.
- Archive extraction (zip, tar, jar, war, 7z, nupkg) validates every entry's resolved destination, rejects absolute paths and links escaping the root, and enforces size/entry/ratio limits (C29).
- Symlinks are not followed out of the base in user-reachable directories (`realpath` after resolve, `O_NOFOLLOW`, no user-writable directory in the chain).
- Temp files use secure APIs (random names, exclusive create, mode 0600, private temp dir) and are removed.
- Permissions: secrets/keys/DB files 0600, directories 0700, sane umask (0027 / 0077), uploads not executable, the app not running as root or with write access to its own code.
- Uploaded/user content is stored outside the web root or in private object storage (C13).

### Sinks to search
- Node: `fs.readFile/readFileSync/createReadStream/writeFile/unlink/rm/readdir/stat/open`, `fs.promises.*`, `fs.cp`, `res.sendFile`, `res.download`, `express.static` with a user-built or project-root path, `path.join(base, user)`, `require(user)`, `sharp(userPath)`, Next.js handlers joining `process.cwd()` with params.
- Python: `open(`, `os.path.join(base, user)`, `Path(base) / user`, `send_file` (vs. `send_from_directory`), `FileResponse(path)`, `shutil.*`, `os.remove`, `zipfile.extractall`, `tarfile.extractall`.
- PHP: `file_get_contents`, `fopen`, `readfile`, `include` / `require` with a variable, `file_put_contents($user…)`, `move_uploaded_file`, `unlink`, `Storage::get($request->path)`, `response()->file($path)`, `ZipArchive::extractTo`, `phar://`.
- Java: `new File(base, user)`, `Paths.get(base, user)`, `Files.*`, `getResourceAsStream(user)`, `ClassPathResource(user)`, `FileSystemResource`, `ZipInputStream` / `ZipFile` / `TarArchiveInputStream`.
- .NET: `File.*`, `Path.Combine(base, user)` (an absolute second argument discards the base), `PhysicalFile`, `ZipFile.ExtractToDirectory`, `ZipArchiveEntry.ExtractToFile`, `Server.MapPath`.
- Ruby: `File.read/open/join`, `send_file params[:path]`, `render file:`, `Zip::File#extract`. Go: `os.Open`, `os.ReadFile`, `filepath.Join(base, user)`, `http.ServeFile`, `http.FileServer(http.Dir(..))`, `archive/zip` `f.Name`, `archive/tar` `hdr.Name`.

### How to check
1. Run `scan.mjs` (rules `C25-*`) and list every file path argument that is not a literal.
2. Trace each path: where does the string come from, and what normalization happens **after** decoding? Frameworks URL-decode before your handler; an extra `decodeURIComponent` inside it re-opens `%2e%2e`.
3. Read the check against the pitfalls table.
4. Write/delete sinks outrank reads: look for overwrite of `authorized_keys`, crontab, application code, templates, `.htaccess` / `web.config`.
5. For extraction code, test mentally with entries named `../../x`, `/abs/x`, `C:\x`, a symlink to `/etc`, a hardlink, and a very high compression ratio.
6. Check temp-file creation and the runtime user (Dockerfile `USER`, volume modes).

### Pitfalls a check must survive
| Pitfall | Example | Why the common check fails |
|---|---|---|
| `..` segments, encoded | `../`, `..%2f`, `%2e%2e/`, `..%252f` (double-decoded), `..\` on Windows | blacklist of literal `../`; stripping once (`....//` becomes `../`) |
| Absolute path replaces base | Python `os.path.join(base, '/etc/passwd')`, `path.resolve(base, '/etc/passwd')`, .NET `Path.Combine(base, "C:\\x")` | assuming "join" always keeps the base (Node `path.join` does, `resolve` does not — know which one is used) |
| Prefix check without separator | `resolved.startsWith('/srv/files')` accepts `/srv/files-evil/x` | compare with `base + path.sep`, or use `relative` |
| Check before normalize | validating the raw string, then the OS canonicalizes | canonicalize first, check second, **use the canonical value** |
| Windows specifics | drive letters, UNC `\\host\share` (NTLM leak), `\\?\`, devices `CON`/`NUL`, alternate streams `file::$DATA`, trailing dots/spaces, 8.3 names, `/` equals `\` | a check tested only on Linux |
| Null byte | `file.php%00.jpg` truncates in old PHP/C-based APIs; modern runtimes throw | reject `\0` anyway |
| Symlinks | uploaded/extracted `link -> /etc`, later read follows it | `realpath` and re-check; `O_NOFOLLOW` |
| TOCTOU | check path, open later; attacker swaps a symlink in between | open first and check the descriptor, or use a private directory |
| Case-insensitive FS | macOS/Windows evade name-based allow/deny lists | normalize case or avoid name policy |
| Static server rooted at project | `express.static('.')`, `/.env`, `/.git/config`, Spring `file:` locations | serve only a dedicated `public/` directory; `dotfiles: 'deny'` |
| LFI through include | `include($_GET['page'].'.php')`, `render file:`, `php://filter/...` | include is code execution if any writable file (uploads, logs) can be reached (C24) |

### Archive extraction (zip slip and relatives)
- Zip slip: an entry named `../../app/routes/x.js` written via `outDir + entry.name`. For every entry resolve `join(dest, name)`, require it inside `dest` + separator, reject absolute/drive names, refuse symlink/hardlink/device entries (or validate their targets), and track total uncompressed bytes, entry count and ratio (zip bombs, C29).
- Tar symlink: entry one is `x -> /`, entry two is `x/etc/cron.d/job` — only a link-aware check stops it. Python 3.12+ `tarfile.extractall(path, filter='data')`; Node `tar` keeps `preservePaths: false` by default (verify); Java `ZipEntry.getName()` and `commons-compress` entries need the same check; .NET `ExtractToFile(Path.Combine(...))` does not validate; Go `archive/zip` and `archive/tar` names must be validated by the caller (Go 1.20+ `zipinsecurepath` helps only partially).
- Archive-shaped inputs: `.docx` / `.xlsx` / `.jar` / `.war` / `.nupkg` / `.whl` / `.apk` are zips; npm tarballs, Helm charts, plugin/theme uploads — each is an extraction surface.

### False-positive traps
- Paths built entirely from server-generated IDs/UUIDs with a shape-validated format (`^[0-9a-f-]{36}$`) — record the validation.
- `send_from_directory`, `res.sendFile(name, { root })` (root performs containment), Rails `send_file` with a constant path, Laravel `Storage::get($model->path)` where `path` was generated by the app — but if that DB column is user-writable it is a mass-assignment route to traversal (C03/C11).
- `express.static` over a dedicated public directory with defaults.
- `path.basename(user)` inside a fixed directory with an extension allowlist is acceptable — still mention it if the directory holds sensitive files.
- Frameworks that already normalize and refuse `..` (Spring resource handling, tower-http `ServeDir`) — confirm version and that custom handlers do not bypass them.
- `mkdtemp` / `NamedTemporaryFile` / `os.CreateTemp` usage.

### Severity guide
Arbitrary file **write/delete** by a user (webshell, overwrite code/cron/keys): **critical** (unauthenticated) / **high**. Arbitrary file **read** of secrets (`.env`, private keys, `/proc/self/environ`, database files): **high–critical** by what it unlocks; read limited to non-sensitive files: **medium**. Zip slip on an authenticated admin-only import: **medium–high**. Predictable temp files or loose modes against a local-attacker-only model: **low** / `hardening`; world-readable secrets on a shared host: **medium**. A root-running app with writable code merely raises the severity of a reachable primitive; it is not its own finding.

### Fix patterns
Node (resolve, containment check, then use the resolved value):
```js
import path from 'node:path';
import fs from 'node:fs/promises';
const BASE = path.resolve('/srv/app/files');
export async function safeOpen(userName) {
  if (typeof userName !== 'string' || userName.includes('\0')) throw new Error('bad name');
  const target = path.resolve(BASE, userName);       // absolute input escapes join, so check afterwards
  if (!target.startsWith(BASE + path.sep)) throw new Error('outside base');
  const real = await fs.realpath(target);             // defeats symlinks
  if (!real.startsWith(BASE + path.sep)) throw new Error('symlink escape');
  return fs.open(real, 'r');
}
// or: res.sendFile(userName, { root: BASE, dotfiles: 'deny' })
```
- Python: `p = (base / name).resolve(); if not p.is_relative_to(base.resolve()): abort(400)`; Flask `send_from_directory`; Django `django.utils._os.safe_join` (raises `SuspiciousFileOperation`).
- PHP: `$p = realpath($base.'/'.$name); if ($p === false || strncmp($p, $base.DIRECTORY_SEPARATOR, strlen($base)+1) !== 0) abort(400);` and never `include` a user-derived path — map a key to a fixed list. Laravel: generated names through `Storage`, `basename()` plus an extension allowlist.
- Java: `Path p = base.toRealPath().resolve(name).normalize(); if (!p.startsWith(base)) throw …` (`Path.startsWith` is component-wise, so the separator pitfall does not apply). .NET: `var full = Path.GetFullPath(Path.Combine(root, name)); if (!full.StartsWith(root + Path.DirectorySeparatorChar, StringComparison.Ordinal)) …`.
- Go: `filepath.Join(base, filepath.Clean("/"+name))` then verify with `filepath.Rel`; on Go 1.24+ prefer `os.Root` (`root.Open(name)`), which enforces containment including symlinks. Ruby: `File.expand_path(name, base).start_with?(base + File::SEPARATOR)`.
- Archives: apply the same containment check per entry, refuse links, cap bytes/entries/ratio, extract into a fresh private temp directory, then move. Node `tar.x({ cwd, strict: true, filter: (p, e) => e.type === 'File' || e.type === 'Directory' })`; Python `extractall(dest, filter='data')`; Java reject entries failing `startsWith(dest)`.
- Temp files and permissions: Node `fs.mkdtemp(path.join(os.tmpdir(), 'app-'))` and open with flag `'wx'`, mode `0o600`; Python `tempfile.mkstemp` / `NamedTemporaryFile` / `TemporaryDirectory` (never `mktemp()` or `/tmp/name-<pid>`); PHP `tempnam` / `tmpfile`; Java `Files.createTempFile` with `PosixFilePermissions`; Go `os.CreateTemp`. Set `umask 027`, create secrets 0600, run containers as non-root with a read-only root filesystem and a writable volume only for data. Serve user content from separate storage/domain (C13).
