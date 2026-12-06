#!/usr/bin/env node
// security-hardening · scan.mjs
// Regex signal scanner mapped to the 37 controls (core rules here + rule packs in scripts/rules/). Every hit is a SIGNAL to triage, not a finding.
// Also reports "presence" indicators (does any defense for a control appear at all?) and
// known-vulnerable / deprecated npm package versions from package.json files.
// Usage: node scan.mjs <target> [--out signals.json] [--controls C04,C05] [--json] [--include-tests]
import { writeFileSync, readdirSync } from 'node:fs'
import { join } from 'node:path'
import { spawnSync } from 'node:child_process'
import { walk, readText, parseArgs, isTestPath, basename, extname, SCRIPT_VERSION } from './lib/files.mjs'
import { CONTROL_IDS } from './lib/catalog.mjs'
import { loadRulePacks } from './rules/index.mjs'
import { typosquatOf, npmLockfileFindings, unusedNpmDependencies } from './lib/supply-chain.mjs'

const args = parseArgs(process.argv.slice(2))
const root = args._[0]
if (!root) { console.error('usage: node scan.mjs <target> [--out file] [--controls C01,C02] [--json] [--include-tests]'); process.exit(2) }
const only = args.controls ? new Set(String(args.controls).split(',').map(s => s.trim().toUpperCase())) : null

const CODE = ['.js', '.mjs', '.cjs', '.jsx', '.ts', '.mts', '.cts', '.tsx', '.vue', '.svelte', '.astro', '.py', '.php', '.rb', '.go', '.java', '.kt', '.cs', '.scala', '.groovy', '.rs', '.swift', '.dart', '.c', '.cc', '.cpp', '.cxx', '.h', '.hpp', '.m', '.mm', '.ex', '.exs', '.lua']
const JS = ['.js', '.mjs', '.cjs', '.jsx', '.ts', '.mts', '.cts', '.tsx', '.vue', '.svelte', '.astro']
const TEMPLATES = ['.html', '.htm', '.ejs', '.hbs', '.handlebars', '.mustache', '.pug', '.njk', '.jinja', '.j2', '.twig', '.php', '.vue', '.svelte']
const CONFIG = ['.json', '.yml', '.yaml', '.toml', '.ini', '.cfg', '.conf', '.env', '.tf', '.tfvars', '.hcl', '.properties', '.xml']
const ANY = null
const WORKFLOW = (rel) => /(^|\/)(\.github\/workflows\/[^/]+\.ya?ml|\.gitlab-ci\.yml|\.circleci\/config\.yml|bitbucket-pipelines\.yml|azure-pipelines\.yml)$/.test(rel)
const COMPOSE = (rel) => /(^|\/)(docker-)?compose[^/]*\.ya?ml$/.test(rel)
const ENVFILE = (rel) => /(^|\/)(\.env[^/]*|\.dev\.vars)$/.test(rel)
const PLACEHOLDER = /(changeme|change_me|example|your[-_]|<[^>]+>|\$\{|xxx+|\*{3,}|placeholder|dummy|sample|redacted|todo|replace|insert|process\.env|os\.environ|getenv|env\(|import\.meta\.env|^test$|^password$|^secret$)/i

// rule: { id, control, level: 'high'|'medium'|'low'|'info' (signal strength, not severity), re, ext?: [], file?: fn, exclude?: re (line),
//         excludeWindow?: [before, after] (exclude is tested on those surrounding lines too), secret?: bool, msg }
const RULES = [
  // ---- C01 Authentication
  { id: 'C01-fast-hash', control: 'C01', level: 'medium', re: /createHash\(\s*['"](md5|sha1|sha256|sha512)['"]\s*\)|hashlib\.(md5|sha1|sha256)\(|\b(md5|sha1)\(\s*\$|CryptoJS\.(MD5|SHA1|SHA256)\(/i, ext: CODE, msg: 'Fast hash. A finding only if it hashes passwords or other low-entropy secrets (fine for checksums, ETags, or hashing random tokens).' },
  { id: 'C26-math-random', control: 'C26', level: 'medium', re: /Math\.random\(\)/, ext: JS, msg: 'Math.random is not a CSPRNG. A finding if used for tokens, IDs, codes, passwords or secrets.' },
  { id: 'C26-py-random', control: 'C26', level: 'medium', re: /\brandom\.(random|randint|choice|choices|getrandbits|randrange)\(/, ext: ['.py'], msg: 'random module is not a CSPRNG; use secrets for tokens/codes.' },
  { id: 'C01-php-rand', control: 'C01', level: 'medium', re: /\b(rand|mt_rand|uniqid|lcg_value)\(/, ext: ['.php'], msg: 'Not a CSPRNG; use random_bytes / Str::random for tokens.' },
  { id: 'C01-jwt-decode', control: 'C01', level: 'high', re: /\bjwt\.decode\(|jwtDecode\(|jwt_decode\(|decodeJwt\(/, ext: CODE, exclude: /algorithms\s*=|key\s*=|options\s*=\s*\{[^}]*verify_signature[^}]*True/, msg: 'JWT decoded without verification (Node jsonwebtoken/jwt-decode). PyJWT/python-jose jwt.decode with algorithms= verifies and is skipped. A critical finding if the result is trusted for identity/authorization.' },
  { id: 'C01-py-jwt-noverify', control: 'C01', level: 'high', re: /verify_signature['"]?\s*:\s*False|jwt\.decode\([^)]*verify\s*=\s*False|algorithms\s*=\s*\[[^\]]*['"]none['"]/i, ext: ['.py'], msg: 'JWT verification disabled.' },
  { id: 'C01-jwt-verify-no-alg', control: 'C01', level: 'low', re: /jwt\.verify\(\s*[^,()]+,\s*[^,()]+\)/, ext: JS, msg: 'jwt.verify without options: algorithms not pinned. Check the secret type and pin algorithms.' },
  { id: 'C01-jwt-sign', control: 'C01', level: 'info', re: /jwt\.sign\(|new SignJWT\(|jwt\.encode\(/, ext: CODE, msg: 'Token issuance: check expiry (expiresIn/exp), algorithm, and secret source.' },
  { id: 'C01-alg-none', control: 'C01', level: 'high', re: /algorithms?\s*[:=]\s*\[?\s*['"]none['"]/i, ext: CODE, msg: 'alg "none" accepted.' },
  { id: 'C01-plain-password-compare', control: 'C01', level: 'medium', re: /\b\w*\.?password\s*(===|!==|==|!=)\s*\w+|\b(password|passwd)\s*(===|!==|==|!=)\s*\w+\.password/i, ext: CODE, exclude: /(length|confirm|undefined|null|''|""|typeof)/, msg: 'Direct password comparison: possible plaintext storage or non-constant-time compare.' },
  { id: 'C01-weak-bcrypt-cost', control: 'C01', level: 'medium', re: /(bcrypt\w*\.(hash|hashSync|genSalt|genSaltSync)\([^)]*,\s*[1-9]\s*\)|genSalt(Sync)?\(\s*[1-9]\s*\)|rounds\s*[:=]\s*[1-9]\b)/, ext: CODE, msg: 'bcrypt cost below 10.' },
  { id: 'C01-non-constant-compare', control: 'C01', level: 'medium', re: /\b[\w.]*(key|token|secret|signature|hmac|apiKey|api_key)\b\s*(!==|===|!=|==)\s*[\w.]*(key|token|secret|signature|hmac|apiKey|api_key)\b/i, ext: CODE, exclude: /(typeof|length|null|undefined|\.kind|\.type)/, msg: 'Secret compared with ==/=== (not constant time); also check whether the stored value is plaintext (API keys and tokens should be stored hashed).' },
  { id: 'C01-host-header-link', control: 'C01', level: 'high', re: /https?:\/\/\$\{\s*(req\.get\(\s*['"]host['"]\)|req\.headers\.host|req\.hostname|req\.headers\[['"]host['"]\]|request\.headers\.get\(\s*['"]host)|request\.(host_url|url_root|base_url)|build_absolute_uri\(|\$_SERVER\[['"]HTTP_HOST['"]\]/, ext: CODE, msg: 'Absolute URL built from the request Host header: host header poisoning (password-reset/invite links sent to an attacker domain) unless the host is validated against an allowlist.' },
  // ---- C02 Authorization
  { id: 'C02-client-identity-header', control: 'C02', level: 'high', re: /(req\.get|req\.header|req\.headers\.get|request\.headers\.get)\(\s*['"]x-(tenant|org|organization|account|workspace|user|role|company)[-\w]*['"]\)|req\.headers\[\s*['"]x-(tenant|org|organization|account|workspace|user|role|company)[-\w]*['"]\s*\]|request\.headers\[\s*['"]x-(tenant|org|account|user|role)[-\w]*['"]\s*\]/i, ext: CODE, msg: 'Tenant/user/role taken from a client-controlled header: cross-tenant access or privilege escalation unless the value is checked against the authenticated user\'s memberships.' },
  { id: 'C02-py-setattr-loop', control: 'C02', level: 'high', re: /setattr\(\s*\w+\s*,\s*(field|key|k|name|attr)\s*,\s*\w+\s*\)/, ext: ['.py'], msg: 'Generic setattr from request data: mass assignment (role, password_hash, owner) unless keys are allowlisted.' },
  { id: 'C02-mass-assign', control: 'C02', level: 'high', re: /Object\.assign\(\s*[\w.]+\s*,\s*(req\.body|body|input|data|await req\.json\(\))\s*\)|\.\.\.\s*req\.body|data\s*:\s*(req\.body|await req\.json\(\)|body|input|payload|formData|values)\s*[,}]|\.(update|updateOne|updateMany|findOneAndUpdate|findByIdAndUpdate|create|insert|save)\(\s*(req\.body|request\.json)/, ext: JS, msg: 'Request object passed into a write: mass assignment (role/isAdmin/ownerId) unless validated with an allowlist schema first.' },
  { id: 'C02-laravel-mass-assign', control: 'C02', level: 'high', re: /\$guarded\s*=\s*\[\s*\]|->(fill|update|create|forceFill)\(\s*\$request->all\(\)|::create\(\s*\$request->all\(\)/, ext: ['.php'], msg: 'Mass assignment from $request->all().' },
  { id: 'C02-drf-all-fields', control: 'C02', level: 'medium', re: /fields\s*=\s*['"]__all__['"]/, ext: ['.py'], msg: 'Serializer/form exposes all fields; check writable privileged fields.' },
  { id: 'C02-drf-allowany', control: 'C02', level: 'medium', re: /AllowAny|permission_classes\s*=\s*\[\s*\]/, ext: ['.py'], msg: 'Endpoint open to anonymous users; confirm it is public by design.' },
  { id: 'C02-middleware-matcher', control: 'C02', level: 'info', re: /matcher\s*:/, file: (r) => /(^|\/)(src\/)?(middleware|proxy)\.(t|j)s$/.test(r), msg: 'Next.js middleware/proxy matcher (proxy.ts is the Next.js 16 name for middleware.ts): compare its coverage with the real route tree; it must not be the only auth layer.' },
  { id: 'C02-fail-open-catch', control: 'C02', level: 'low', re: /catch\s*(\(\s*\w*\s*\))?\s*\{\s*(next\(\)|return\s+next\(\)|return\s+true;?)\s*\}/, ext: JS, msg: 'Catch block that continues/allows: check that auth failures do not fail open.' },
  // ---- C03 Input validation and related injection
  { id: 'C03-schema-passthrough', control: 'C03', level: 'medium', re: /\.passthrough\(\)|extra\s*=\s*['"]allow['"]|Extra\.allow|forbidUnknownValues\s*:\s*false|whitelist\s*:\s*false/, ext: CODE, msg: 'Schema keeps unknown keys: if the parsed object is written to the database, clients can set columns the schema never listed (tenant_id, role, owner).' },
  { id: 'C03-redirect-prefix-check', control: 'C03', level: 'medium', re: /startsWith\(\s*['"]\/['"]\s*\)|startswith\(\s*['"]\/['"]\s*\)|\[0\]\s*===?\s*['"]\/['"]/, ext: CODE, msg: 'Relative-path check by leading "/": "//evil.com" and "/\\evil.com" pass it. If this guards a redirect, it is an open redirect.' },
  { id: 'C03-open-redirect', control: 'C03', level: 'medium', re: /(res\.redirect|redirect|NextResponse\.redirect|HttpResponseRedirect|RedirectResponse|redirect\(\)->to|Redirect::to)\(\s*(req\.(query|body|params)|searchParams\.get|request\.(GET|args|query_params)|\$request->|new URL\(\s*(searchParams|req\.query|params))/, ext: CODE, msg: 'Redirect target from request input: open redirect unless restricted to relative paths/allowlist.' },
  { id: 'C03-proto-pollution', control: 'C03', level: 'medium', re: /(_\.merge|_\.mergeWith|_\.defaultsDeep|lodash\.merge|deepmerge|deepMerge|merge)\(\s*[^,()]+,\s*(req\.(body|query)|body|input|JSON\.parse)/, ext: JS, msg: 'Deep merge of request data: prototype pollution risk.' },
  { id: 'C23-ssrf', control: 'C23', level: 'medium', re: /(fetch|axios(\.(get|post|request))?|got|needle|request|http\.get|https\.get|requests\.(get|post|request)|httpx\.(get|post)|urlopen|file_get_contents|Http::(get|post)|curl_init)\(\s*(req\.|request\.|params\.|searchParams|body\.|query\.|\$request|\$_(GET|POST)|url\b|userUrl|targetUrl|input\.)/, ext: CODE, msg: 'Server-side request to a URL from input: SSRF unless scheme/host are restricted and private ranges blocked.' },
  { id: 'C24-command-exec', control: 'C24', level: 'high', re: /\b(execSync|execFileSync)\(|\bexec\(\s*`|\bexec\(\s*['"][^'"]*['"]\s*\+|spawn\([^)]*shell\s*:\s*true|os\.system\(|subprocess\.\w+\([^)]*shell\s*=\s*True|\bshell_exec\(|\bpassthru\(|\bproc_open\(|\bsystem\(\s*\$/, ext: CODE, msg: 'Shell execution: command injection if any argument derives from input.' },
  { id: 'C25-path-traversal', control: 'C25', level: 'medium', re: /(readFile|readFileSync|createReadStream|sendFile|res\.download|writeFile|writeFileSync|unlink|unlinkSync|send_file|send_from_directory|open)\([^)]*(req\.(params|query|body)|params\.|searchParams|originalname|file\.name|filename\b|\$request)/, ext: CODE, msg: 'File path from input: path traversal unless normalized and prefix-checked.' },
  { id: 'C24-unsafe-deserialize', control: 'C24', level: 'high', re: /node-serialize|serialize\.unserialize|pickle\.loads?\(|yaml\.load\((?![^)]*(SafeLoader|safe_load))|\bunserialize\(|marshal\.loads|jsonpickle\.decode/, ext: CODE, msg: 'Unsafe deserialization.' },
  { id: 'C24-eval', control: 'C24', level: 'medium', re: /\beval\(|new Function\(|setTimeout\(\s*['"`]|vm\.runIn|render_template_string\(|Template\(\s*request/, ext: CODE, exclude: /\.eval\(\)|model\.eval|\.evaluate\(/, msg: 'Dynamic code evaluation / template rendering from strings.' },
  // ---- C04 Injection
  { id: 'C04-sql-template', control: 'C04', level: 'high', re: /`\s*(SELECT|INSERT|UPDATE|DELETE|WITH|REPLACE)\b[^`]*\$\{/i, ext: JS, exclude: /(\$queryRaw|\$executeRaw|\bsql|Prisma\.sql|\bSQL)\s*`/, msg: 'SQL built with template-literal interpolation. Safe only if it is a tagged template (Prisma $queryRaw``, drizzle sql``) or the value is a server-side constant.' },
  { id: 'C04-sql-call-template', control: 'C04', level: 'high', re: /\b(query|execute|raw|whereRaw|orderByRaw|selectRaw|havingRaw|\$queryRawUnsafe|\$executeRawUnsafe|unsafe)\s*\(\s*`[^`]*\$\{/, ext: JS, msg: 'Raw query call with interpolated template string.' },
  { id: 'C04-sql-concat', control: 'C04', level: 'high', re: /(['"`])\s*(SELECT|INSERT|UPDATE|DELETE)\b[^'"`]*\1\s*\+|(WHERE|AND|OR|ORDER BY|LIMIT|VALUES)\b[^'"`]*['"`]\s*\+\s*[\w.[\]]+/i, ext: CODE, msg: 'SQL built by string concatenation.' },
  { id: 'C04-raw-from-request', control: 'C04', level: 'high', re: /\.(orderByRaw|whereRaw|havingRaw|groupByRaw|selectRaw|joinRaw|raw|literal|order_by|order|sort)\(\s*(req\.(query|body|params)|request\.(query_params|args|GET|json)|query\.|params\.|searchParams\.get|\$request->)/, ext: CODE, msg: 'Raw SQL fragment or sort expression taken directly from the request: SQL injection unless mapped through an allowlist (column + direction).' },
  { id: 'C04-orm-unsafe', control: 'C04', level: 'high', re: /\$(queryRawUnsafe|executeRawUnsafe)\(|Prisma\.raw\(|sql\.raw\(|sequelize\.literal\(|Sequelize\.literal\(/, ext: JS, msg: 'Unsafe raw API: injectable if any part is user-controlled.' },
  { id: 'C04-py-sql-format', control: 'C04', level: 'high', re: /\.(execute|executemany|raw|extra)\(\s*f['"]|text\(\s*f['"]|\.(execute|raw)\(\s*['"][^'"]*['"]\s*%\s*[\w(]|\.(execute|raw)\([^)]*\.format\(|RawSQL\(\s*f['"]/, ext: ['.py'], msg: 'SQL formatted with f-string/%/format.' },
  { id: 'C04-php-sql-interp', control: 'C04', level: 'high', re: /DB::(raw|select|statement|insert|update|delete|unprepared)\(\s*"[^"]*\$|->(whereRaw|orderByRaw|selectRaw|havingRaw|groupByRaw)\(\s*("[^"]*\$|\$request|\$_)|mysqli_query\([^,]+,\s*"[^"]*\$|->query\(\s*"[^"]*\$/, ext: ['.php'], msg: 'SQL with interpolated PHP variables.' },
  { id: 'C04-nosql-filter', control: 'C04', level: 'high', re: /\.(find|findOne|findOneAndUpdate|findOneAndDelete|updateOne|updateMany|deleteOne|deleteMany|countDocuments|exists)\(\s*(req\.(body|query)|request\.json|body\b|query\b)|\$where\s*:/, ext: JS, msg: 'Request object used as a MongoDB filter: operator injection ({"$ne": null}).' },
  // ---- C05 XSS
  { id: 'C05-dangerously-set-inner-html', control: 'C05', level: 'medium', re: /dangerouslySetInnerHTML/, ext: JS, exclude: /sanitize|DOMPurify|purify|xss\(/i, msg: 'Raw HTML sink without visible sanitizer on this line: trace the value.' },
  { id: 'C05-dom-sink', control: 'C05', level: 'medium', re: /\.(innerHTML|outerHTML)\s*=(?!=)|insertAdjacentHTML\(|document\.write(ln)?\(|\.html\(\s*[^)'"\s]/, ext: [...JS, '.html', '.htm'], exclude: /sanitize|DOMPurify|purify|innerHTML\s*=\s*['"`]{2}/i, msg: 'DOM HTML sink.' },
  { id: 'C05-framework-raw-html', control: 'C05', level: 'medium', re: /v-html=|\{@html\s|\[innerHTML\]|bypassSecurityTrust\w+\(/, ext: ['.vue', '.svelte', '.html', '.ts', '.js'], msg: 'Framework raw-HTML binding.' },
  { id: 'C05-template-unescaped', control: 'C05', level: 'medium', re: /<%-|\{\{\{|\|\s*safe\b|\{!!|\|\s*raw\b|autoescape\s+(off|false)|\{%\s*autoescape\s+false/, ext: TEMPLATES, msg: 'Unescaped template output.' },
  { id: 'C05-py-markup', control: 'C05', level: 'medium', re: /mark_safe\(|Markup\(|format_html\(\s*f['"]|SafeString\(/, ext: ['.py'], msg: 'Marking a string safe in Python templates.' },
  { id: 'C05-html-string-response', control: 'C05', level: 'high', re: /(res\.(send|write|end)|ctx\.body\s*=|c\.html|new Response)\(?\s*`[^`]*<[a-zA-Z][^`]*\$\{|HttpResponse\(\s*f['"][^'"]*<|return\s+f['"]\s*<[a-zA-Z]|echo\s+["'][^"']*<[a-zA-Z][^"']*\$/, ext: CODE, exclude: /escape|sanitize|encode/i, msg: 'HTML built from interpolated values in a response: XSS unless every value is escaped.' },
  { id: 'C05-markdown-html', control: 'C05', level: 'low', re: /markdown-?it\([^)]*html\s*:\s*true|rehype-raw|\bmarked(\.parse)?\(|showdown|remarkable/i, ext: JS, msg: 'Markdown renderer: check that raw HTML is disabled or output is sanitized.' },
  { id: 'C05-user-url-attr', control: 'C05', level: 'low', re: /href=\{\s*[\w.?]+\.(url|link|website|href|homepage|redirect\w*)\s*\}/i, ext: JS, msg: 'User-provided URL in href: javascript: URLs execute unless the scheme is validated.' },
  // ---- C06 CSRF
  { id: 'C06-csrf-exempt', control: 'C06', level: 'medium', re: /@csrf_exempt|csrf_exempt\(|validateCsrfTokens\(\s*except|protected\s+\$except\s*=\s*\[\s*['"]/, ext: ['.py', '.php'], msg: 'CSRF protection disabled for some routes.' },
  { id: 'C06-samesite-none', control: 'C06', level: 'medium', re: /sameSite\s*:\s*['"]none['"]|SameSite=None|SAMESITE\s*=\s*['"]?None|same_site['"]?\s*=>\s*['"]none/i, ext: ANY, msg: 'SameSite=None cookie: cross-site requests carry it; CSRF defenses required.' },
  { id: 'C06-get-state-change', control: 'C06', level: 'low', re: /\.get\(\s*['"`][^'"`]*\/(delete|remove|logout|signout|destroy|unsubscribe|approve|transfer|reset)[^'"`]*['"`]|Route::get\(\s*['"][^'"]*(delete|remove|logout|destroy)/i, ext: CODE, msg: 'State-changing action on GET.' },
  { id: 'C06-csurf', control: 'C06', level: 'info', re: /require\(\s*['"]csurf['"]\s*\)|from\s+['"]csurf['"]/, ext: JS, msg: 'csurf is deprecated (2022); works if configured, recommend csrf-csrf or origin checks.' },
  // ---- C07 CORS
  { id: 'C07-cors-reflect', control: 'C07', level: 'high', re: /origin\s*:\s*true|origin\s*:\s*\(\s*\w*\s*,\s*(cb|callback|done)\s*\)\s*=>\s*(cb|callback|done)\(\s*null\s*,\s*true\s*\)|['"]Access-Control-Allow-Origin['"]\s*:\s*(origin\b|req\.headers|request\.headers|req\.get\()|headers\.get\(\s*['"]origin['"]\s*\)\s*(\?\?|\|\|)\s*['"]\*['"]|['"]Access-Control-Allow-Origin['"]\s*,\s*(req\.headers\.origin|req\.get\(\s*['"]origin|origin\b|request\.headers\.get\(\s*['"]origin)|allow_origin_regex\s*=\s*['"]\.\*/i, ext: CODE, msg: 'CORS reflects any Origin. High if credentials are allowed.' },
  { id: 'C07-cors-wildcard', control: 'C07', level: 'medium', re: /Access-Control-Allow-Origin['"]?\s*[,:=]\s*['"]\*['"]|origin\s*:\s*['"]\*['"]|allow_origins\s*=\s*\[\s*['"]\*['"]|CORS_(ALLOW_ALL_ORIGINS|ORIGIN_ALLOW_ALL)\s*=\s*True|['"]allowed_origins['"]\s*=>\s*\[\s*['"]\*['"]/, ext: ANY, msg: 'Wildcard CORS: fine for public data without credentials. Starlette/FastAPI CORSMiddleware and django-cors-headers echo the request Origin when "*" is combined with allow_credentials=True — that is origin reflection with credentials (high).' },
  { id: 'C07-cors-credentials', control: 'C07', level: 'info', re: /credentials\s*:\s*true|Access-Control-Allow-Credentials|allow_credentials\s*=\s*True|supports_credentials|CORS_ALLOW_CREDENTIALS\s*=\s*True/, ext: ANY, msg: 'Credentialed CORS: origins must be an exact allowlist.' },
  { id: 'C07-cors-loose-match', control: 'C07', level: 'high', re: /origin\??\.(includes|endsWith|indexOf|startsWith|match)\(|new RegExp\([^)]*origin/i, ext: CODE, msg: 'Loose Origin matching (substring/suffix/unanchored regex).' },
  { id: 'C07-origin-regex-unanchored', control: 'C07', level: 'high', re: /\b\w*(origin|cors|allowed)\w*\s*[:=]\s*\[?\s*\/(?!\^)[^/\n]+\/[gimsuy]*|allow_origin_regex\s*=\s*r?['"](?!\^)|\/(?!\^)[^/\n]*\\\.[a-z]{2,}\$?\/[gimsuy]*\.test\(\s*origin/i, ext: CODE, msg: 'Origin regex without a leading ^ (and escaped dots/scheme): /example\\.com$/ also matches https://evilexample.com. Anchor it: /^https:\\/\\/([a-z0-9-]+\\.)?example\\.com$/.' },
  // ---- C08 HTTPS/TLS
  { id: 'C26-tls-verify-off', control: 'C26', level: 'high', re: /rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED|verify\s*=\s*False|CURLOPT_SSL_VERIFY(PEER|HOST)\s*(=>|,)\s*(false|0)|InsecureSkipVerify\s*:\s*true|sslmode=(disable|allow|prefer)\b|ssl\s*[:=]\s*false|tls\s*:\s*\{\s*rejectUnauthorized\s*:\s*false|'verify'\s*=>\s*false/i, ext: ANY, msg: 'TLS verification disabled or optional.' },
  { id: 'C08-http-url', control: 'C08', level: 'low', re: /['"`]http:\/\/(?!localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|host\.docker\.internal|www\.w3\.org|schemas\.|json-schema|xmlns|ns\.adobe|purl\.org|example\.(com|org)|[a-z0-9-]+:\d+\/?['"`]|[a-z0-9_-]+(:\d+)?\/)[^'"`\s]+/i, ext: [...CODE, ...TEMPLATES, '.json', '.yml', '.yaml', '.toml', '.env'], file: (r) => !/package(-lock)?\.json$|\.lock$|yarn\.lock$/.test(r), msg: 'Plain-HTTP URL (mixed content / cleartext). Internal docker service names are usually fine.' },
  // ---- C09 Cookies
  { id: 'C09-cookie-set', control: 'C09', level: 'info', re: /res\.cookie\(|cookies\(\)\.set\(|\.cookies\.set\(|setcookie\(|set_cookie\(|['"]Set-Cookie['"]|cookie\s*:\s*\{/, ext: CODE, msg: 'Cookie issuance: check HttpOnly, Secure, SameSite, Domain, Max-Age.' },
  { id: 'C09-flag-off', control: 'C09', level: 'medium', re: /httpOnly\s*:\s*false|SESSION_COOKIE_HTTPONLY\s*=\s*False|['"]http_only['"]\s*=>\s*false|\bsecure\s*:\s*false|SESSION_COOKIE_SECURE\s*=\s*False|CSRF_COOKIE_SECURE\s*=\s*False|['"]secure['"]\s*=>\s*false/i, ext: ANY, msg: 'Cookie security flag explicitly disabled.' },
  { id: 'C09-token-in-storage', control: 'C09', level: 'medium', re: /(localStorage|sessionStorage)\.setItem\(\s*['"`][^'"`]*(token|jwt|auth|session|access|refresh)/i, ext: JS, msg: 'Auth token in web storage: readable by any XSS.' },
  // ---- C10 Rate limiting
  { id: 'C10-trust-proxy-true', control: 'C10', level: 'low', re: /set\(\s*['"]trust proxy['"]\s*,\s*true\s*\)/, ext: JS, msg: 'trust proxy = true trusts any X-Forwarded-For: rate-limit keys and IP logs become spoofable unless always behind a proxy that overwrites it.' },
  { id: 'C10-body-limit-large', control: 'C10', level: 'low', re: /limit\s*:\s*['"]\d{3,}mb['"]|bodySizeLimit\s*:\s*['"]\d{3,}mb['"]/i, ext: JS, msg: 'Very large body limit.' },
  // ---- C11 IDOR hints
  { id: 'C11-lookup-by-id', control: 'C11', level: 'info', re: /\b(db|session|self\.db|self\.session)\.get\(\s*\w+\s*,\s*\w*_?id\b|\.(findById|findByPk|findOrFail|get_object_or_404)\(\s*(req\.params|params|request|\$request|\$id|id|pk)\b|where\s*:\s*\{\s*id\s*(:\s*[\w.[\]'"]+)?\s*\}|WHERE\s+id\s*=\s*(\$\d|\?|:id|%s)\s*['"`]/i, ext: CODE, exclude: /req\.user\.id|session\.user|request\.user|user_id\s*=|userId\s*[:,}]|auth\.uid|currentUser/i, msg: 'Lookup by id only: confirm ownership/tenant/role is enforced for this resource.' },
  // Query builders spread a query over several lines (.from().select().eq('id', id).eq('user_id', uid)), so the
  // ownership filter is looked for in a small window around the hit, not only on the same line.
  { id: 'C11-query-builder-by-id', control: 'C11', level: 'low', re: /\.eq\(\s*['"]id['"]\s*,|\beq\(\s*\w+\.id\s*,/, ext: JS, excludeWindow: [3, 4], exclude: /\.eq\(\s*['"](user_id|owner_id|author_id|tenant_id|org_id|created_by)['"]|\beq\(\s*\w+\.(userId|ownerId|authorId|tenantId|orgId|createdBy|user_id|owner_id|author_id)\b|\beq\(\s*\w+\.id\s*,\s*(session|ctx\.session|req\.user|user|currentUser|me)\b[\w.?]*\)|auth\.uid/i, msg: 'Supabase / Drizzle query filtered by id only: confirm ownership is enforced. Supabase: an RLS policy comparing the owner column with auth.uid() covers the anon/user client, but a service-role client bypasses RLS and needs .eq("user_id", user.id). Drizzle has no RLS: add the owner column, e.g. where(and(eq(t.id, id), eq(t.userId, user.id))).' },
  // ---- C12 Secrets (values redacted in output)
  { id: 'C12-aws-key', control: 'C12', level: 'high', secret: true, re: /\b(AKIA|ASIA)[0-9A-Z]{16}\b/, ext: ANY, msg: 'AWS access key ID.' },
  { id: 'C12-private-key', control: 'C12', level: 'high', secret: true, re: /-----BEGIN (RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----/, ext: ANY, msg: 'Private key material.' },
  { id: 'C12-stripe-live', control: 'C12', level: 'high', secret: true, re: /\b(sk|rk)_live_[0-9a-zA-Z]{10,}/, ext: ANY, msg: 'Stripe live secret/restricted key.' },
  { id: 'C12-stripe-test', control: 'C12', level: 'low', secret: true, re: /\b(sk|rk)_test_[0-9a-zA-Z]{10,}/, ext: ANY, msg: 'Stripe (or Clerk) test secret/restricted key.' },
  { id: 'C12-github-token', control: 'C12', level: 'high', secret: true, re: /\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})/, ext: ANY, msg: 'GitHub token.' },
  { id: 'C12-slack-token', control: 'C12', level: 'high', secret: true, re: /\bxox[baprs]-[A-Za-z0-9-]{10,}/, ext: ANY, msg: 'Slack token.' },
  { id: 'C12-google-api-key', control: 'C12', level: 'medium', secret: true, re: /\bAIza[0-9A-Za-z_-]{35}\b/, ext: ANY, msg: 'Google API key (some are public by design, e.g. Firebase web config; check restrictions).' },
  { id: 'C12-sk-api-key', control: 'C12', level: 'high', secret: true, re: /\bsk-(proj-|ant-|svcacct-)?[A-Za-z0-9_-]{20,}/, ext: ANY, msg: 'OpenAI/Anthropic-style API key.' },
  { id: 'C12-jwt-literal', control: 'C12', level: 'medium', secret: true, re: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/, ext: ANY, msg: 'Hardcoded JWT (could be a service-role or long-lived token).' },
  { id: 'C12-conn-string-password', control: 'C12', level: 'medium', secret: true, re: /\b(postgres(ql)?|mysql|mariadb|mongodb(\+srv)?|redis|rediss|amqps?|mssql):\/\/[^:\s'"/@]+:[^@\s'"]{3,}@[^\s'"]+/i, ext: ANY, msg: 'Connection string with embedded password.' },
  { id: 'C12-generic-assignment', control: 'C12', level: 'medium', secret: true, re: /\b[A-Za-z0-9_]*(secret|password|passwd|pwd|api[_-]?key|apikey|access[_-]?key|auth[_-]?token|private[_-]?key|client[_-]?secret)[A-Za-z0-9_]*['"]?\s*[:=]\s*['"]([^'"\s]{8,})['"]/i, ext: ANY, valueGroup: 2, msg: 'Hardcoded credential-like value.' },
  { id: 'C12-env-file-value', control: 'C12', level: 'medium', secret: true, re: /^\s*[A-Z0-9_]*(SECRET|PASSWORD|PASS|TOKEN|KEY|PRIVATE|CREDENTIAL)[A-Z0-9_]*\s*=\s*['"]?([^'"\s#]{6,})/, file: ENVFILE, valueGroup: 2, msg: 'Secret value in an env file (check whether the file is tracked; .env.example should hold placeholders only).' },
  { id: 'C12-secret-fallback', control: 'C12', level: 'high', re: /process\.env\.[A-Z0-9_]*(SECRET|KEY|TOKEN|PASSWORD|PASS|SALT)[A-Z0-9_]*\s*(\|\||\?\?)\s*['"`]|os\.(getenv|environ\.get)\(\s*['"][A-Z0-9_]*(SECRET|KEY|TOKEN|PASSWORD)[A-Z0-9_]*['"]\s*,\s*['"][^'"]+['"]|env\(\s*['"][A-Z0-9_]*(SECRET|KEY|PASSWORD|TOKEN)[A-Z0-9_]*['"]\s*,\s*['"][^'"]+['"]/, ext: CODE, exclude: /(SECRET|KEY|TOKEN|PASSWORD|PASS|SALT)[A-Z0-9_]*_(MINUTES|SECONDS|HOURS|DAYS|TTL|EXPIRES|EXPIRY|LIFETIME|LENGTH|SIZE|URL|URI|NAME|ID|PATH|FILE|HEADER|ALGORITHM|ALG)\b|(TOKEN|KEY)_(TYPE|PREFIX)\b/, msg: 'Secret with a hardcoded fallback: the app runs with a known secret when the env var is missing (fail open).' },
  { id: 'C12-public-env-secret', control: 'C12', level: 'high', re: /\b(NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|PUBLIC|NUXT_PUBLIC|GATSBY)_[A-Z0-9_]*(SECRET|PRIVATE|SERVICE_ROLE|PASSWORD|TOKEN|ADMIN)[A-Z0-9_]*/, ext: ANY, msg: 'Secret-named variable exposed to the client bundle.' },
  { id: 'C12-docker-secret-arg', control: 'C12', level: 'medium', re: /^\s*(ARG|ENV)\s+[A-Z0-9_]*(SECRET|PASSWORD|TOKEN|KEY)[A-Z0-9_]*(\s*=\s*\S+)?/i, file: (r) => /(^|\/)(Dockerfile[^/]*|Containerfile)$/.test(r), msg: 'Secret in Docker ARG/ENV is baked into image layers/history.' },
  // ---- C13 Upload
  { id: 'C13-upload-handler', control: 'C13', level: 'info', re: /multer\(|busboy|formidable|@fastify\/multipart|\bas File\b|instanceof File|\.files?\s*\?\.\s*\[|UploadFile|request\.FILES|->file\(|->store(As)?\(|putObject|createPresignedPost|getSignedUrl/, ext: CODE, msg: 'Upload handling: check size limits, content-based type check, generated names, private storage, served as attachment.' },
  { id: 'C13-public-dest', control: 'C13', level: 'high', re: /(dest|destination|uploadDir|UPLOAD_DIR|upload_folder|UPLOAD_FOLDER)\s*[:=(]\s*[^,\n]*public|public_path\(|join\([^;\n]*['"]public['"]/i, ext: CODE, msg: 'Uploads stored under a publicly served directory.' },
  { id: 'C13-original-name', control: 'C13', level: 'medium', re: /originalname|getClientOriginalName\(\)|file\.name\b|\.filename\b|secure_filename\(/, ext: CODE, exclude: /original_?name\s*:|original_?name\s*=\s*[\w.]+\.(slice|substring|substr)\(|client_extension\(|extname\(|splitext\(/i, msg: 'Client-supplied filename used (traversal/overwrite/stored XSS via .html/.svg) unless replaced by a generated name.' },
  { id: 'C13-mime-trust', control: 'C13', level: 'low', re: /\.mimetype\b|file\.type\b|content_type\b|getClientMimeType\(\)/, ext: CODE, msg: 'Client-declared MIME type: not a content check.' },
  // ---- C14 Errors
  { id: 'C14-stack-to-client', control: 'C14', level: 'medium', re: /\b(stack|trace)\s*:\s*\w+\.stack|(err|error|e|ex)\.stack\b.*(res\.|json|send|Response)|traceback\.format_exc\(\)|getTraceAsString\(\)/, ext: CODE, exclude: /console\.|logger\.|log\.(error|warn|info|debug)/, msg: 'Stack trace possibly returned to the client.' },
  { id: 'C14-message-to-client', control: 'C14', level: 'low', re: /(error|message|detail|msg)\s*:\s*(err|error|e|ex|exception)\.message|(res\.(status\(\d+\)\.)?(json|send)|NextResponse\.json|Response\.json|jsonify|JsonResponse)\([^)]*(err|error|e|ex)\.message|str\(e\)/, ext: CODE, exclude: /console\.|logger\.|log\./, msg: 'Raw error message returned: leaks internals for unexpected errors (DB/library).' },
  { id: 'C14-debug-on', control: 'C14', level: 'high', re: /^\s*DEBUG\s*=\s*True|app\.run\([^)]*debug\s*=\s*True|FLASK_DEBUG\s*=\s*1|APP_DEBUG\s*=\s*true|FastAPI\([^)]*debug\s*=\s*True|require\(\s*['"]errorhandler['"]\)|app\.use\(\s*errorhandler\(\)/i, ext: ANY, msg: 'Debug mode enabled (check it cannot reach production).' },
  { id: 'C14-empty-catch', control: 'C14', level: 'info', re: /catch\s*(\(\s*\w*\s*\))?\s*\{\s*\}|except[^:\n]*:\s*pass\b/, ext: CODE, msg: 'Swallowed exception.' },
  // ---- C15 Headers
  { id: 'C15-unsafe-csp', control: 'C15', level: 'low', re: /'unsafe-inline'|'unsafe-eval'|script-src[^;'"]*\*/, ext: ANY, msg: 'Weak CSP directive.' },
  { id: 'C15-powered-by', control: 'C15', level: 'info', re: /poweredByHeader\s*:\s*true|expose_php\s*=\s*On/i, ext: ANY, msg: 'Version disclosure header enabled.' },
  // ---- C16 Logging
  { id: 'C16-sensitive-log', control: 'C16', level: 'medium', re: /(console\.(log|info|warn|error|debug)|logger\.\w+|log\.(info|debug|warn|error)|print|logging\.\w+|Log::\w+|error_log)\([^)\n]*(password|passwd|token|secret|authorization|cookie|req\.body|req\.headers|request\.headers|session\b|creditcard|card_number|cvv|model_dump\(|\.dict\(\)|tckn|tc_kimlik|national_id|ssn\b|diagnosis|iban)/i, ext: CODE, msg: 'Sensitive data possibly written to logs (credentials, full request/record dumps, national IDs, health data — KVKK/GDPR special-category data must not be logged).' },
  { id: 'C16-headers-logged', control: 'C16', level: 'medium', re: /headers\s*:\s*req\.headers\b|headers\s*:\s*request\.headers\b|log\w*\([^)\n]*\breq\.headers\b(?!\.)|log\w*\([^)\n]*\brequest\.headers\b(?!\.)/, ext: CODE, msg: 'Full request headers logged: Cookie/Authorization values (session tokens) end up in logs unless the logger redacts every one of them.' },
  // ---- C17 Dependencies: handled by package.json analysis below
  // ---- C18 Database
  { id: 'C18-default-db-password', control: 'C18', level: 'medium', re: /(POSTGRES_PASSWORD|MYSQL_ROOT_PASSWORD|MYSQL_PASSWORD|MONGO_INITDB_ROOT_PASSWORD|DB_PASSWORD|REDIS_PASSWORD)\s*[:=]\s*['"]?(postgres|password|admin|root|secret|123456|changeme|example|pass)\b/i, ext: ANY, msg: 'Default/weak database password.' },
  { id: 'C18-db-port-published', control: 'C18', level: 'low', re: /(?:^|[\s'"[-])(?:0\.0\.0\.0:|\[::\]:)?(5432|3306|27017|6379|9200|5984|1433|11211):(5432|3306|27017|6379|9200|5984|1433|11211)\b/, file: COMPOSE, msg: 'Database port published on all interfaces (bind to 127.0.0.1 or remove for non-dev).' },
  { id: 'C18-superuser', control: 'C18', level: 'medium', re: /(POSTGRES_USER|DB_USER(NAME)?|DATABASE_USER|MYSQL_USER)\s*[:=]\s*['"]?(postgres|root|sa|admin)\b|postgres(ql)?:\/\/postgres[:@]|mysql:\/\/root[:@]|['"]?user(name)?['"]?\s*:\s*['"](postgres|root|sa)['"]/i, ext: ANY, msg: 'Application may connect as a database superuser.' },
  { id: 'C18-public-db-iac', control: 'C18', level: 'high', re: /publicly_accessible\s*=\s*true|storage_encrypted\s*=\s*false|cidr_blocks\s*=\s*\[\s*"0\.0\.0\.0\/0"\s*\]/, ext: ['.tf', '.hcl'], msg: 'Database publicly accessible / unencrypted / open ingress in IaC.' },
  { id: 'C18-sensitive-plain-field', control: 'C18', level: 'low', re: /\b(twoFactorSecret|two_factor_secret|totpSecret|totp_secret|otpSecret|otp_secret|mfaSecret|mfa_secret|refreshToken|refresh_token|accessToken|access_token|apiKey|api_key|tcKimlik|tc_kimlik|nationalId|national_id|iban|ssn)\b\s+(String|Text|VARCHAR|TEXT|CharField|TextField|string|text)/i, ext: ['.prisma', '.sql', '.py', '.ts', '.js', '.php'], msg: 'Sensitive field stored as plain text: consider application-level encryption (or hashing for tokens).' },
  { id: 'C18-rls-disabled', control: 'C18', level: 'high', re: /disable\s+row\s+level\s+security/i, ext: ['.sql'], msg: 'RLS disabled on a table.' },
  { id: 'C18-select-all-user', control: 'C18', level: 'info', re: /\b(prisma\.)?user\.(findMany|findUnique|findFirst)\(\s*(\{\s*where[^}]*\}\s*)?\)|SELECT\s+\*\s+FROM\s+users/i, ext: CODE, msg: 'Full user record fetched: check passwordHash/tokens are not returned to clients.' },
  // ---- C19 Backup
  { id: 'C19-backup-disabled', control: 'C19', level: 'medium', re: /backup_retention_period\s*=\s*0|skip_final_snapshot\s*=\s*true|deletion_protection\s*=\s*false|point_in_time_recovery_enabled\s*=\s*false/, ext: ['.tf', '.hcl', '.yml', '.yaml'], msg: 'Backups/deletion protection disabled in IaC.' },
  // ---- C20 CI/CD
  { id: 'C20-pull-request-target', control: 'C20', level: 'high', re: /pull_request_target|workflow_run\s*:|issue_comment\s*:|pull_request_review_comment\s*:|discussion_comment\s*:/, file: WORKFLOW, msg: 'Privileged trigger (runs with secrets and a write token for events anyone can create): must not run PR code or interpolate event text, and comment-triggered jobs must check the commenter\'s permission (author_association / collaborator API).' },
  { id: 'C20-pr-head-checkout', control: 'C20', level: 'high', re: /ref\s*:\s*\$\{\{\s*(github\.event\.pull_request\.head\.(sha|ref)|github\.head_ref)/, file: WORKFLOW, msg: 'Checks out PR head code.' },
  { id: 'C20-script-injection', control: 'C20', level: 'high', re: /\$\{\{\s*github\.(event\.(pull_request\.(title|body|head\.ref|head\.label)|issue\.(title|body)|comment\.body|review\.body|review_comment\.body|head_commit\.message|commits|pages)|head_ref)/, file: WORKFLOW, exclude: /^\s*(?!run\s*:|script\s*:|-\s*run\s*:)[A-Za-z_][A-Za-z0-9_-]*\s*:\s*['"]?\$\{\{/, msg: 'Untrusted GitHub context expression: script injection if used inside run: (pass via env instead). Lines that assign it to an env: key are the safe pattern and are skipped.' },
  { id: 'C20-yaml-plain-colon', control: 'C20', level: 'medium', re: /^\s*-?\s*(run|name|if)\s*:\s+(?!['"|>])[^#\n]*:\s/, file: WORKFLOW, msg: 'Plain (unquoted) YAML value contains ": " — the workflow likely fails to parse and never runs. Quote the value or use a block scalar (run: |); re-assess the exploitability of CI findings in this file.' },
  { id: 'C20-write-all', control: 'C20', level: 'medium', re: /permissions\s*:\s*write-all|contents\s*:\s*write/, file: WORKFLOW, msg: 'Broad token permissions.' },
  { id: 'C20-unpinned-third-party-action', control: 'C20', level: 'low', re: /uses\s*:\s*(?!actions\/|github\/|\.\/|docker:\/\/)[\w.-]+\/[\w.\/-]+@(?![0-9a-f]{40}\b)[\w.-]+/, file: WORKFLOW, msg: 'Third-party action not pinned to a commit SHA.' },
  { id: 'C20-secret-echo', control: 'C20', level: 'high', re: /(echo|printf|cat)\b[^\n]*\$\{\{\s*secrets\./, file: WORKFLOW, msg: 'Secret printed in a CI step.' },
  { id: 'C20-curl-pipe-shell', control: 'C20', level: 'medium', re: /(curl|wget)\b[^|\n]*\|\s*(sudo\s+)?(ba|z)?sh\b/, ext: ANY, msg: 'Remote script piped to a shell.' },
]
// Rule packs (C21–C37 and extra coverage for C01–C20): scripts/rules/*.mjs; every pack rule carries safe/unsafe
// examples that tests/rule-packs.test.mjs runs, so a noisy or broken regex fails the test suite.
for (const r of await loadRulePacks()) if (!RULES.some(x => x.id === r.id)) RULES.push(r)

// presence indicators per control (positive signals)
const PRESENCE = {
  C01: /\b(bcrypt|argon2|scrypt|pbkdf2|next-auth|NextAuth|@auth\/|lucia|passport|@clerk|supabase\.auth|firebase\/auth|Hash::make|make_password|PasswordHasher|django\.contrib\.auth|timingSafeEqual|compare_digest|hash_equals)\b/,
  C02: /\b(requireRole|requireAdmin|@Roles|RolesGuard|isAdmin|permission_classes|Gate::|->authorize\(|\$this->authorize|can\(|policy|has_perm|IsAdminUser|ability|casl)\b/,
  C03: /\b(zod|z\.object|Joi\.|yup\.|valibot|class-validator|ValidationPipe|pydantic|BaseModel|serializers\.|->validate\(|FormRequest|ajv|superstruct)\b/,
  C04: /(\$queryRaw`|\bsql`|\$\d\b|\?\s*,\s*\[|cursor\.execute\([^)]*,|bindings|replacements\s*:|sanitizeFilter|mongo-sanitize)/,
  C05: /\b(DOMPurify|dompurify|sanitize-html|sanitizeHtml|bleach|nh3|escapeHtml|escape_html|he\.encode|xss\()\b/,
  C06: /(csrf|csurf|csrf-csrf|CsrfViewMiddleware|VerifyCsrfToken|ValidateCsrfToken|sec-fetch-site|Sec-Fetch-Site|assertSameOrigin|sameOrigin|allowedOrigins)/i,
  C07: /\b(cors\(|enableCors|@fastify\/cors|CORSMiddleware|corsheaders|CORS_ALLOWED_ORIGINS|Access-Control-Allow-Origin|allowed_origins)\b/,
  C08: /(Strict-Transport-Security|hsts|SECURE_SSL_REDIRECT|SECURE_HSTS_SECONDS|forceScheme\(|trust proxy|TrustProxies|ProxyFix|SECURE_PROXY_SSL_HEADER|redirectToHttps|x-forwarded-proto)/i,
  C09: /(httpOnly\s*:\s*true|HttpOnly|SESSION_COOKIE_SECURE\s*=\s*True|sameSite\s*:|SESSION_SECURE_COOKIE|__Host-|__Secure-)/,
  C10: /(rate-?limit|RateLimit|ratelimit|limiter|throttle|Throttler|slowapi|django-ratelimit|axes|flask_limiter|RateLimiter::for)/i,
  C11: /(userId\s*:\s*(session|user|req\.user|ctx)|user_id\s*=\s*(\$\d|\?|:user|%s)|owner\s*=\s*request\.user|\bownerId\b|tenantId\s*:|isOwner|->user\(\)->|where\(\s*['"]user_id['"]|authorize\(\s*['"](view|update|delete)|ROW LEVEL SECURITY|auth\.uid\(\))/i,
  C12: /(dotenv|process\.env\.|os\.environ|getenv\(|env\(|SecretsManager|secretmanager|vault|@aws-sdk\/client-secrets-manager|doppler|infisical)/,
  C13: /(file-type|fileTypeFromBuffer|python-magic|filetype\.guess|fileFilter|mimes:|mimetypes:|limits\s*:\s*\{|maxFileSize|fileSize\s*:|clamav|clamscan)/i,
  C14: /(setErrorHandler|ExceptionFilter|@Catch\(|app\.use\(\s*\(\s*err|\(err,\s*req,\s*res,\s*next\)|global-error|exception_handler|withExceptions|handler500|errorhandler|onError\()/,
  C15: /(helmet|Content-Security-Policy|X-Frame-Options|X-Content-Type-Options|Referrer-Policy|Permissions-Policy|SecurityMiddleware|django-csp|CSP_DEFAULT_SRC|frame-ancestors|flask_talisman|Talisman\()/,
  C16: /\b(pino|winston|bunyan|structlog|monolog|audit|AuditLog|auditLog|activitylog|auditlog|logger\.)\b/i,
  C17: /(dependabot|renovate|npm audit|pnpm audit|pip-audit|composer audit|osv-scanner|snyk|dependency-review)/i,
  C18: /(sslmode=(require|verify-ca|verify-full)|ssl\s*:\s*\{|ssl\s*:\s*true|rediss:\/\/|tls\s*=\s*true|ENABLE ROW LEVEL SECURITY|createCipheriv|aes-256-gcm|encrypt\(|Crypt::encrypt|Fernet|pgcrypto|storage_encrypted\s*=\s*true)/i,
  C19: /(pg_dump|mysqldump|mongodump|backup_retention_period|point_in_time|pitr|snapshot|velero|restic|borg|backup)/i,
  C20: /(codeql|semgrep|gitleaks|trufflehog|npm audit|pnpm audit|dependency-review|osv-scanner|zizmor|snyk|trivy|permissions\s*:)/i,
}

// npm advisories (knowledge snapshot; always prefer `npm audit`): name -> [{ below, note }] or { deprecated }
const NPM_KNOWN = {
  jsonwebtoken: [{ below: '9.0.0', note: 'CVE-2022-23529/23539/23540/23541: key handling and algorithm confusion issues; upgrade to >=9.0.0' }],
  lodash: [{ below: '4.17.21', note: 'CVE-2021-23337 (template command injection), CVE-2020-8203 (prototype pollution)' }],
  express: [{ below: '4.20.0', note: 'CVE-2024-29041 (open redirect, fixed 4.19.2), CVE-2024-43796 (XSS in redirect, fixed 4.20.0)' }],
  'body-parser': [{ below: '1.20.3', note: 'CVE-2024-45590 (DoS with url encoding)' }],
  axios: [{ below: '1.12.0', note: 'CVE-2024-39338 (SSRF via protocol-relative URL, fixed 1.7.4), CVE-2025-27152 (SSRF/credential leak via absolute URL, fixed 1.8.2), CVE-2025-58754 (data: URI memory DoS, fixed 1.12.0); CVE-2023-45857 applies only below 1.6.0' }],
  multer: [{ below: '2.0.2', note: 'CVE-2025-47935, CVE-2025-47944, CVE-2025-48997, CVE-2025-7338 (DoS)' }],
  minimist: [{ below: '1.2.6', note: 'CVE-2021-44906 (prototype pollution)' }],
  moment: [{ below: '2.29.4', note: 'CVE-2022-31129 (ReDoS), CVE-2022-24785 (path traversal)' }],
  cookie: [{ below: '0.7.0', note: 'CVE-2024-47764 (cookie name/path injection)' }],
  xml2js: [{ below: '0.5.0', note: 'CVE-2023-0842 (prototype pollution)' }],
  'crypto-js': [{ below: '4.2.0', note: 'CVE-2023-46233 (weak PBKDF2 defaults); library is discontinued' }],
  next: [
    { below: '12.3.5', note: 'CVE-2025-29927 middleware authorization bypass' },
    { major: 13, below: '13.5.9', note: 'CVE-2025-29927 middleware authorization bypass' },
    { major: 14, below: '14.2.25', note: 'CVE-2025-29927 middleware authorization bypass (and CVE-2024-34351 SSRF in Server Actions < 14.1.1)' },
    { major: 15, below: '15.2.3', note: 'CVE-2025-29927 middleware authorization bypass' },
    { major: 15, verify: true, note: 'Next 15.x/16.x App Router: verify the React Server Components RCE advisory (CVE-2025-66478 / CVE-2025-55182) is patched in this exact version' },
    { major: 16, verify: true, note: 'Next 16.x: verify the React Server Components RCE advisory (CVE-2025-66478 / CVE-2025-55182) is patched in this exact version' },
  ],
  mongoose: [{ major: 8, below: '8.9.5', note: 'CVE-2024-53900 / CVE-2025-23061 ($where search injection)' }],
  ws: [{ major: 8, below: '8.17.1', note: 'CVE-2024-37890 (DoS via many headers)' }],
}
const NPM_DEPRECATED = { request: 'deprecated since 2020; CVE-2023-28155 SSRF unfixed', csurf: 'deprecated (2022); migrate to csrf-csrf or Origin/Fetch-Metadata checks', 'node-serialize': 'unsafe deserialization (RCE), unmaintained', 'express-fileupload': 'check version and configuration carefully (prototype pollution history)', 'event-stream': 'compromised 3.3.6 incident; verify version', 'md5': 'not suitable for passwords' }

// PyPI advisories (knowledge snapshot; prefer pip-audit): name (lowercase) -> [{ below, note }]
const PYPI_KNOWN = {
  'python-multipart': [{ below: '0.0.18', note: 'CVE-2024-24762 (ReDoS, fixed 0.0.7), CVE-2024-53981 (DoS, fixed 0.0.18)' }],
  jinja2: [{ below: '3.1.6', note: 'CVE-2024-22195, CVE-2024-34064 (xmlattr XSS), CVE-2024-56201/56326, CVE-2025-27516 (sandbox escapes)' }],
  requests: [{ below: '2.32.4', note: 'CVE-2023-32681 (proxy auth leak), CVE-2024-35195 (verify=False persists), CVE-2024-47081 (.netrc credential leak)' }],
  urllib3: [{ below: '2.5.0', note: 'CVE-2024-37891, CVE-2025-50181/50182 (redirect handling)' }],
  django: [{ major: 4, below: '4.2.17', note: 'multiple 4.2.x security releases (SQLi/DoS); verify against the latest 4.2 patch' }],
  flask: [{ below: '2.3.2', note: 'CVE-2023-30861 (session cookie caching)' }],
  werkzeug: [{ below: '3.0.6', note: 'CVE-2024-34069 (debugger RCE), CVE-2024-49766/49767' }],
  pyjwt: [{ below: '2.4.0', note: 'CVE-2022-29217 (algorithm confusion)' }],
  pyyaml: [{ below: '5.4', note: 'CVE-2020-14343 (full_load RCE)' }],
}

function parseVer(v) { const m = String(v).match(/(\d+)\.(\d+)\.(\d+)/) || String(v).match(/(\d+)\.(\d+)/) || String(v).match(/(\d+)/); return m ? [Number(m[1]), Number(m[2] || 0), Number(m[3] || 0)] : null }
function lt(a, b) { for (let i = 0; i < 3; i++) { if (a[i] < b[i]) return true; if (a[i] > b[i]) return false } return false }

// Comment lines are skipped for non-secret rules (a commented-out `pull_request_target` or an explanatory
// "never use $queryRawUnsafe" note is not a signal). Secrets in comments are still leaks, so secret rules see them.
const HASH_COMMENT_EXT = new Set(['.py', '.rb', '.sh', '.bash', '.yml', '.yaml', '.toml', '.ini', '.cfg', '.conf', '.env', '.tf', '.tfvars', '.hcl', '.properties', '.ps1'])
function isCommentLine(line, ext, rel) {
  const t = line.trimStart()
  if (t.startsWith('//') || t.startsWith('/*') || t.startsWith('* ') || t === '*' || t.startsWith('<!--') || t.startsWith('{/*')) return true
  if (t.startsWith('#') && (HASH_COMMENT_EXT.has(ext) || /(^|\/)(Dockerfile[^/]*|Containerfile|Makefile|Procfile|\.env[^/]*|\.dev\.vars|\.gitignore|\.dockerignore)$/.test(rel))) return true
  if (ext === '.php' && t.startsWith('#') && !t.startsWith('#[')) return true
  if (ext === '.sql' && t.startsWith('--')) return true
  return false
}

function redact(s) { return s.length <= 4 ? '…' : `${s.slice(0, 4)}…(${s.length} chars)` }

// Every snippet passes through this, so a non-secret rule that happens to match a line
// containing a credential (e.g. a superuser connection string) never prints the value.
const SECRET_RULES = RULES.filter(r => r.secret)
function redactAll(snippet) {
  let out = snippet
  for (const r of SECRET_RULES) {
    const re = new RegExp(r.re.source, r.re.flags.includes('g') ? r.re.flags : r.re.flags + 'g')
    out = out.replace(re, (...m) => {
      const value = r.valueGroup ? m[r.valueGroup] : m[0]
      if (!value || value.includes('…') || (r.valueGroup && PLACEHOLDER.test(value))) return m[0]
      return m[0].split(value).join(redact(value))
    })
  }
  // passwords inside URLs: scheme://user:password@host
  out = out.replace(/(\b[a-z][a-z0-9+.-]*:\/\/[^:\s'"/@]+:)([^@\s'"]{3,})(@)/gi, (_, a, pw, c) => (PLACEHOLDER.test(pw) ? `${a}${pw}${c}` : `${a}${redact(pw)}${c}`))
  return out
}

// Multi-line HTML built in a template literal passed to a response (res.send(`...`), c.html(`...`)).
// Flags interpolations on lines that contain markup and no visible escaping call.
function multilineHtmlSinks(text) {
  const found = []
  const lines = text.split(/\r?\n/)
  for (let i = 0; i < lines.length; i++) {
    if (!/(res\.(send|write|end)|ctx\.body\s*=|c\.html|reply\.(send|type\([^)]*\)\.send)|new Response)\(?\s*`/.test(lines[i])) continue
    for (let j = i; j < Math.min(lines.length, i + 80); j++) {
      const l = lines[j]
      if (j > i && /^\s*`?\s*\)?\s*;?\s*$/.test(l) && l.includes('`')) break
      const interps = [...l.matchAll(/\$\{([^}]*)\}/g)]
      if (!interps.length || !/<[a-zA-Z/!]/.test(l)) continue
      const unsafe = interps.filter(m => !/escape|sanitize|encode|purify|JSON\.stringify|Number\(|parseInt|toFixed/i.test(m[1]) && !/\?\s*`/.test(m[1]))
      if (unsafe.length) found.push({ line: j + 1, snippet: l.trim().slice(0, 220), expr: unsafe.map(m => m[1].trim()).join(', ') })
      if (j > i && /`\s*\)/.test(l) && !/\$\{[^}]*`/.test(l)) break
    }
  }
  return found
}

const files = walk(root)
const hits = []
let historyNote = null
const presence = Object.fromEntries(Object.keys(PRESENCE).map(k => [k, { count: 0, examples: [] }]))
const perRuleCap = 200
const ruleCount = {}

for (const rel of files) {
  const test = isTestPath(rel)
  if (test && !args['include-tests']) continue
  const name = basename(rel)
  if (/(^|\/)(package-lock\.json|pnpm-lock\.yaml|yarn\.lock|composer\.lock|poetry\.lock|Cargo\.lock|go\.sum|uv\.lock|bun\.lock)$/.test(rel)) continue
  const isSkillOwn = /(^|\/)skills\/security-hardening\//.test(rel)
  if (isSkillOwn) continue
  const ext = extname(name).toLowerCase() || (ENVFILE(rel) ? '.env' : '')
  const text = readText(root, rel)
  if (!text || text.includes('\u0000')) continue
  const lines = text.split(/\r?\n/)
  const isDoc = ext === '.md' || ext === '.txt'
  for (const rule of RULES) {
    if (only && !only.has(rule.control)) continue
    if (rule.file && !rule.file(rel)) continue
    if (!rule.file && rule.ext && !rule.ext.includes(ext) && !(ENVFILE(rel) && rule.ext === ANY)) continue
    if (!rule.file && isDoc && !rule.secret) continue
    if ((ruleCount[rule.id] || 0) >= perRuleCap) continue
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i]
      if (line.length > 2000) continue
      if (!rule.secret && isCommentLine(line, ext, rel)) continue
      const m = line.match(rule.re)
      if (!m) continue
      if (rule.exclude && rule.exclude.test(rule.excludeWindow ? lines.slice(Math.max(0, i - rule.excludeWindow[0]), i + rule.excludeWindow[1] + 1).join('\n') : line)) continue
      let snippet = line.trim().slice(0, 220)
      if (rule.secret) {
        const value = rule.valueGroup ? m[rule.valueGroup] : m[0]
        if (rule.valueGroup && PLACEHOLDER.test(value)) continue
        if (/example|sample|template|dist/i.test(name) && ['C12-env-file-value', 'C12-generic-assignment', 'C12-conn-string-password', 'C12-jwt-literal'].includes(rule.id)) continue
        if (rule.id === 'C12-conn-string-password' && /:\/\/[^:]*:(password|pass|pwd|changeme|secret|\$\{[^}]*\}|<[^>]*>|\*+|x+)@/i.test(value)) continue
        snippet = snippet.split(value).join(redact(value))
      }
      snippet = redactAll(snippet)
      hits.push({ rule: rule.id, control: rule.control, level: rule.level, file: rel, line: i + 1, snippet, note: rule.msg, ...(test ? { in_test: true } : {}) })
      ruleCount[rule.id] = (ruleCount[rule.id] || 0) + 1
      if (ruleCount[rule.id] >= perRuleCap) break
    }
  }
  // file-level checks
  if (CODE.includes(ext) && (!only || only.has('C05'))) {
    for (const f of multilineHtmlSinks(text)) {
      if (hits.some(h => h.file === rel && h.line === f.line && h.control === 'C05')) continue
      hits.push({ rule: 'C05-html-template-interp', control: 'C05', level: 'high', file: rel, line: f.line, snippet: redactAll(f.snippet), note: `HTML response template interpolates without escaping: ${f.expr}. XSS if the value is user-controlled (including stored values).` , ...(test ? { in_test: true } : {}) })
    }
  }
  if (WORKFLOW(rel) && /\.github\/workflows\//.test(rel) && (!only || only.has('C20')) && !/^permissions\s*:/m.test(text)) {
    hits.push({ rule: 'C20-no-top-level-permissions', control: 'C20', level: 'medium', file: rel, line: 1, snippet: '(no top-level permissions: block)', note: 'Workflow token gets the repository default permissions (often write). Add top-level permissions: contents: read.' })
  }
  if (!isDoc) for (const [ctl, re] of Object.entries(PRESENCE)) {
    if (only && !only.has(ctl)) continue
    const idx = text.search(re)
    if (idx >= 0) {
      presence[ctl].count++
      if (presence[ctl].examples.length < 6) presence[ctl].examples.push(`${rel}:${text.slice(0, idx).split('\n').length}`)
    }
  }
}

// dependency checks from package.json (C17)
const depFindings = []
if (!only || only.has('C17')) {
  for (const rel of files.filter(f => basename(f) === 'package.json')) {
    let pkg; try { pkg = JSON.parse(readText(root, rel)) } catch { continue }
    for (const [section, prod] of [['dependencies', true], ['devDependencies', false], ['optionalDependencies', true]]) {
      for (const [dep, spec] of Object.entries(pkg[section] || {})) {
        if (NPM_DEPRECATED[dep]) depFindings.push({ file: rel, package: dep, spec, prod, kind: 'deprecated', note: NPM_DEPRECATED[dep] })
        if (/^(git\+|git:|github:|gitlab:|bitbucket:|https?:|file:|link:)/.test(String(spec)) || /^[\w.-]+\/[\w.-]+(#.*)?$/.test(String(spec))) depFindings.push({ file: rel, package: dep, spec, prod, kind: 'non-registry-source', note: 'Dependency from git/URL/file: mutable or unreviewed source, not covered by registry advisories.' })
        const rules = NPM_KNOWN[dep]; const v = parseVer(spec)
        if (!rules || !v) continue
        for (const r of rules) {
          if (r.major !== undefined && v[0] !== r.major) continue
          if (r.verify) { depFindings.push({ file: rel, package: dep, spec, prod, kind: 'verify', note: r.note }); continue }
          if (r.major === undefined && r.below && v[0] > parseVer(r.below)[0]) continue
          if (lt(v, parseVer(r.below))) depFindings.push({ file: rel, package: dep, spec, prod, kind: 'known-vulnerable', fixed_in: r.below, note: r.note })
        }
      }
    }
  }
}

if (!only || only.has('C17')) {
  for (const rel of files.filter(f => /(^|\/)requirements[^/]*\.txt$/i.test(f))) {
    for (const m of readText(root, rel).matchAll(/^\s*([A-Za-z0-9_.-]+)(\[[^\]]*\])?\s*==\s*([0-9][^\s;#]*)/gm)) {
      const name = m[1].toLowerCase(); const v = parseVer(m[3]); const rules = PYPI_KNOWN[name]
      if (!rules || !v) continue
      for (const r of rules) {
        if (r.major !== undefined && v[0] !== r.major) continue
        if (lt(v, parseVer(r.below))) depFindings.push({ file: rel, package: name, spec: m[3], prod: true, kind: 'known-vulnerable', fixed_in: r.below, note: r.note })
      }
    }
    if (!/==/.test(readText(root, rel))) depFindings.push({ file: rel, package: '(all)', spec: 'unpinned', prod: true, kind: 'unpinned', note: 'No == pins: builds are not reproducible; use a lock (pip-tools, uv, poetry).' })
  }
}

// supply chain (C33): typosquat candidates among direct dependencies, lockfile sources/integrity/install scripts,
// declared-but-unused packages (offline)
if (!only || only.has('C33')) {
  for (const rel of files.filter(f => basename(f) === 'package.json' && !/(^|\/)node_modules\//.test(f))) {
    let pkg; try { pkg = JSON.parse(readText(root, rel)) } catch { continue }
    const pkgDir = rel.includes('/') ? rel.slice(0, rel.lastIndexOf('/')) : ''
    for (const u of unusedNpmDependencies(pkg, pkgDir, files, (f) => readText(root, f))) depFindings.push({ file: rel, package: u.package, spec: (u.prod ? pkg.dependencies : pkg.devDependencies)[u.package], prod: u.prod, kind: 'unused-dependency', control: 'C33', note: 'Declared but never imported, required, or named in scripts/config: remove it to shrink the attack surface and maintenance load (check dynamic imports and plugin names first).' })
    for (const [section, prod] of [['dependencies', true], ['devDependencies', false], ['optionalDependencies', true]]) {
      for (const dep of Object.keys(pkg[section] || {})) {
        const like = typosquatOf(dep, 'npm')
        if (like) depFindings.push({ file: rel, package: dep, spec: pkg[section][dep], prod, kind: 'typosquat-candidate', control: 'C33', note: `name is very close to the popular package "${like}": confirm this is the intended package (check its registry page, publisher and download count) before trusting it.` })
      }
    }
  }
  for (const rel of files.filter(f => /(^|\/)requirements[^/]*\.txt$/i.test(f))) {
    for (const m of readText(root, rel).matchAll(/^\s*([A-Za-z0-9][A-Za-z0-9_.-]*)/gm)) {
      const like = typosquatOf(m[1], 'pypi')
      if (like) depFindings.push({ file: rel, package: m[1], spec: '', prod: true, kind: 'typosquat-candidate', control: 'C33', note: `name is very close to the popular package "${like}": confirm this is the intended package before trusting it.` })
    }
  }
  for (const rel of files.filter(f => basename(f) === 'package-lock.json' && !/(^|\/)node_modules\//.test(f))) {
    const npmrc = readText(root, rel.includes('/') ? `${rel.slice(0, rel.lastIndexOf('/'))}/.npmrc` : '.npmrc')
    const reg = (npmrc.match(/^\s*registry\s*=\s*(\S+)/m) || [])[1]
    depFindings.push(...npmLockfileFindings(rel, readText(root, rel), reg ? { registry: reg.endsWith('/') ? reg : `${reg}/` } : {}))
  }
}


// git history secrets (C12): with --history, added lines of every commit are checked with the secret rules.
// A secret that was ever committed is leaked even if HEAD no longer has it (rotation is an owner action).
if (args.history && (!only || only.has('C12'))) {
  const maxCommits = Number(args['history-max'] || 2000)
  const r = spawnSync('git', ['-C', root, 'log', '-p', '--all', '--no-color', '--no-ext-diff', '-U0', `--max-count=${maxCommits}`, '--format=@@commit %H %ad', '--date=short'], { encoding: 'utf8', maxBuffer: 512 * 1024 * 1024 })
  if (r.status === 0) {
    let commit = null, date = null, file = null
    const seen = new Set()
    for (const line of r.stdout.split('\n')) {
      if (line.startsWith('@@commit ')) { [, commit, date] = line.split(' '); continue }
      if (line.startsWith('+++ ')) { file = line.slice(4).replace(/^b\//, ''); continue }
      if (!line.startsWith('+') || line.startsWith('+++') || !file || line.length > 2000) continue
      if (/(^|\/)(package-lock\.json|pnpm-lock\.yaml|yarn\.lock|composer\.lock|poetry\.lock|Cargo\.lock|go\.sum|uv\.lock)$/.test(file)) continue
      const text = line.slice(1)
      for (const rule of SECRET_RULES) {
        const m = text.match(rule.re)
        if (!m) continue
        const value = rule.valueGroup ? m[rule.valueGroup] : m[0]
        if (!value || (rule.valueGroup && PLACEHOLDER.test(value))) continue
        if (/example|sample|template|dist/i.test(basename(file)) && ['C12-env-file-value', 'C12-generic-assignment', 'C12-conn-string-password', 'C12-jwt-literal'].includes(rule.id)) continue
        const key = `${rule.id}:${value}`
        if (seen.has(key)) continue
        seen.add(key)
        let present = false
        try { present = readText(root, file).includes(value) } catch {}
        hits.push({ rule: rule.id, control: 'C12', level: 'high', file, line: null, commit: commit.slice(0, 12), commit_date: date, in_history: true, still_in_head: present, snippet: redactAll(text.trim().slice(0, 220).split(value).join(redact(value))), note: `${rule.msg} Found in git history (${commit.slice(0, 12)}, ${date})${present ? ' and still in the working tree' : '; no longer in the working tree but still leaked — rotate it'}.` })
      }
    }
  } else historyNote = 'git history not scanned: not a git repository or git unavailable'
}

// Files that must never be served: secrets, dumps, keys, VCS folders and backups inside directories a web server or
// static host publishes (public/, static/, www/, wwwroot/, htdocs/), plus Docker build contexts that ship .git/.env.
// Walks those directories directly (all file types, dotfiles included), because the text walker skips binaries and .git.
if (!only || only.has('C12') || only.has('C32')) {
  const SERVED_DIR = /^(public|static|www|wwwroot|htdocs|public_html|webroot)$/i
  const SENSITIVE = [
    { re: /^\.env(\..+)?$/i, level: 'high', control: 'C12', what: 'environment file' },
    { re: /^\.git$|^\.svn$|^\.hg$/, level: 'high', control: 'C12', what: 'version-control folder (full source and history)', dir: true },
    { re: /\.(sql|dump|sqlite3?|db|mdb|bson)$|^dump\.rdb$/i, level: 'high', control: 'C12', what: 'database file or dump' },
    { re: /\.(pem|key|p12|pfx|jks|keystore|ppk)$|^id_(rsa|dsa|ecdsa|ed25519)$|^\.htpasswd$|credentials\.json$|service-account[^/]*\.json$/i, level: 'high', control: 'C12', what: 'private key or credential file' },
    { re: /\.(bak|backup|old|orig|save|swp|tmp)$|~$/i, level: 'medium', control: 'C12', what: 'backup or editor copy (may contain source or settings)' },
    { re: /\.(zip|tar|tgz|gz|7z|rar)$/i, level: 'low', control: 'C32', what: 'archive (check it is a published download, not a source or data backup)' },
  ]
  const SKIP = new Set(['node_modules', '.next', '.nuxt', 'vendor', '.venv', 'venv', '__pycache__', '.security-hardening'])
  const served = []
  const findServed = (dir, depth) => {
    if (depth > 6) return
    let entries = []
    try { entries = readdirSync(join(root, dir), { withFileTypes: true }) } catch { return }
    for (const e of entries) {
      if (!e.isDirectory() || e.name === '.git' || SKIP.has(e.name)) continue
      const rel = dir ? `${dir}/${e.name}` : e.name
      if (SERVED_DIR.test(e.name)) served.push(rel)
      else findServed(rel, depth + 1)
    }
  }
  findServed('', 0)
  let budget = 20000
  const inspect = (dir) => {
    let entries = []
    try { entries = readdirSync(join(root, dir), { withFileTypes: true }) } catch { return }
    for (const e of entries) {
      if (--budget < 0) return
      const rel = `${dir}/${e.name}`
      const s = SENSITIVE.find(x => x.re.test(e.name) && (!!x.dir === e.isDirectory()))
      if (s && !/\.example$|\.sample$|\.template$/i.test(e.name)) hits.push({ rule: `${s.control}-served-sensitive-file`, control: s.control, level: s.level, file: rel, line: null, snippet: `${rel}${e.isDirectory() ? '/' : ''}`, note: `${s.what} inside a published directory (${dir.split('/')[0] === dir ? dir : dir.split('/').slice(-1)[0]}/): anyone can download it if this folder is served as-is. Remove it and rotate anything it contains.` })
      if (e.isDirectory() && !SKIP.has(e.name) && e.name !== '.git') inspect(rel)
    }
  }
  for (const d of served) inspect(d)

  // Docker build context: COPY/ADD of the whole context without excluding .git / .env
  const dockerfiles = files.filter(f => /(^|\/)(Dockerfile[^/]*|Containerfile|[^/]*\.dockerfile)$/.test(f))
  for (const df of dockerfiles) {
    const text = readText(root, df)
    const m = /^\s*(COPY|ADD)\s+(--[^\s]+\s+)*\.\/?\s+\S+/im.exec(text)
    if (!m) continue
    const ctx = df.includes('/') ? df.slice(0, df.lastIndexOf('/')) : ''
    const ignore = readText(root, ctx ? `${ctx}/.dockerignore` : '.dockerignore') || readText(root, '.dockerignore')
    const line = text.slice(0, m.index).split('\n').length
    const lines = ignore.split(/\r?\n/).map(l => l.trim())
    const covers = (re) => lines.some(l => re.test(l))
    if (!covers(/^(\*\*\/)?\.git\/?(\*\*)?$|^\*$/)) hits.push({ rule: 'C32-docker-context-includes-git', control: 'C32', level: 'low', file: df, line, snippet: m[0].trim().slice(0, 120), note: `Copies the whole build context but ${ignore ? '.dockerignore does not exclude' : 'there is no .dockerignore to exclude'} .git: the image then carries the full source history (and any secret ever committed).` })
    if (!covers(/^(\*\*\/)?\.env(\*|\..*)?$|^\*$/)) hits.push({ rule: 'C12-docker-context-includes-env', control: 'C12', level: 'medium', file: df, line, snippet: m[0].trim().slice(0, 120), note: `Copies the whole build context but ${ignore ? '.dockerignore does not exclude' : 'there is no .dockerignore to exclude'} .env files: local secrets end up inside the image layers.` })
  }
}
// One signal per file:line:control. Overlapping rules (a core rule and a pack rule for the same sink) are merged:
// the strongest level wins, the other rule ids are kept in also_matched so nothing is lost.
const RANK = { high: 3, medium: 2, low: 1, info: 0 }
const merged = new Map()
for (const h of hits) {
  const k = h.in_history ? `history:${h.commit}:${h.rule}:${h.snippet}` : `${h.file}:${h.line}:${h.control}`
  const prev = merged.get(k)
  if (!prev) { merged.set(k, h); continue }
  const [keep, other] = RANK[h.level] > RANK[prev.level] ? [h, prev] : [prev, h]
  keep.also_matched = [...new Set([...(keep.also_matched || []), other.rule, ...(other.also_matched || [])])]
  merged.set(k, keep)
}
hits.length = 0
hits.push(...merged.values())

const result = { script_version: SCRIPT_VERSION, generated_at: new Date().toISOString(), root, files_scanned: files.length, hits, presence, dependencies: depFindings, history: args.history ? { scanned: !historyNote, note: historyNote, findings: hits.filter(h => h.in_history).length } : null, note: 'Signals only. Triage each against the control reference; dependency list is a knowledge snapshot — run the ecosystem audit tool when available.' }
if (args.out) writeFileSync(args.out, JSON.stringify(result, null, 2))
if (args.json) { process.stdout.write(JSON.stringify(result, null, 2)); process.exit(0) }

const p = (...a) => console.log(...a)
const LEVEL_RANK = { high: 0, medium: 1, low: 2, info: 3 }
p(`# Signal scan: ${root} (${files.length} files, security-hardening scripts v${SCRIPT_VERSION})`)
const byControl = {}
for (const h of hits) (byControl[h.control] ||= []).push(h)
const order = CONTROL_IDS
p('\n## Presence of defenses (files with at least one indicator)')
p(order.filter(c => !only || only.has(c)).map(c => `${c}:${presence[c] ? presence[c].count : '-'}`).join('  '))
for (const c of order) {
  const list = byControl[c]
  if (!list) continue
  p(`\n## ${c} — ${list.length} signal(s)`)
  // Strongest signals first; every "high" signal is printed even past the 40-line cap, so a real key in a
  // noisy project is never hidden behind low-signal hits that happen to come earlier in file order.
  list.sort((a, b) => LEVEL_RANK[a.level] - LEVEL_RANK[b.level])
  const shown = list.filter((h, i) => i < 40 || h.level === 'high')
  for (const h of shown) p(`[${h.level}] ${h.rule}  ${h.file}:${h.line}${h.in_test ? ' (test)' : ''}\n    ${h.snippet}`)
  if (list.length > shown.length) p(`    ... ${list.length - shown.length} more (lower signal) in signals.json`)
}
if (depFindings.length) { p(`\n## C17 — dependency manifest review (${depFindings.length})`); for (const d of depFindings) p(`[${d.kind}] ${d.package}@${d.spec} (${d.prod ? 'prod' : 'dev'}) ${d.file}${d.fixed_in ? ` → fixed in ${d.fixed_in}` : ''}: ${d.note}`) }
p('\nRule notes are in signals.json (field "note"). Signals are not findings: confirm each in source.')
