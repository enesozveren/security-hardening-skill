// Data table for scan.test.mjs: one unsafe fixture (pos) and one safe variant (neg) per rule.
const BT = '`'

export const CASES = [
  // C01
  { rule: 'C01-fast-hash', control: 'C01', pos: { 'app.js': "const h = crypto.createHash('md5').update(pw).digest('hex')" }, neg: { 'app.js': "const h = crypto.createHmac('sha256', k)" } },
  { rule: 'C26-math-random', control: 'C26', pos: { 'app.js': 'const token = Math.random().toString(36)' }, neg: { 'app.js': 'const token = crypto.randomBytes(32).toString("hex")' } },
  { rule: 'C26-py-random', control: 'C26', pos: { 'a.py': 'code = random.randint(100000, 999999)' }, neg: { 'a.py': 'code = secrets.token_hex(16)' } },
  { rule: 'C01-php-rand', control: 'C01', pos: { 'a.php': '<?php $t = md5(uniqid());' }, neg: { 'a.php': '<?php $t = bin2hex(random_bytes(16));' } },
  { rule: 'C01-jwt-decode', control: 'C01', pos: { 'app.js': 'const d = jwt.decode(token)' }, neg: { 'a.py': 'd = jwt.decode(token, key, algorithms=["HS256"])' } },
  { rule: 'C01-py-jwt-noverify', control: 'C01', pos: { 'a.py': 'd = jwt.decode(t, options={"verify_signature": False})' }, neg: { 'a.py': 'd = jwt.decode(t, key, algorithms=["HS256"])' } },
  { rule: 'C01-jwt-verify-no-alg', control: 'C01', pos: { 'app.js': 'jwt.verify(token, secret)' }, neg: { 'app.js': "jwt.verify(token, secret, { algorithms: ['HS256'] })" } },
  { rule: 'C01-jwt-sign', control: 'C01', pos: { 'app.js': "jwt.sign({ id }, secret, { expiresIn: '1h' })" }, neg: { 'app.js': 'const x = 1' } },
  { rule: 'C01-alg-none', control: 'C01', pos: { 'app.js': "jwt.verify(t, k, { algorithms: ['none'] })" }, neg: { 'app.js': "jwt.verify(t, k, { algorithms: ['HS256'] })" } },
  { rule: 'C01-plain-password-compare', control: 'C01', pos: { 'app.js': 'if (user.password === input) ok()' }, neg: { 'app.js': 'if (await bcrypt.compare(password, user.hash)) ok()' } },
  { rule: 'C01-weak-bcrypt-cost', control: 'C01', pos: { 'app.js': 'const h = await bcrypt.hash(pw, 4)' }, neg: { 'app.js': 'const h = await bcrypt.hash(pw, 12)' } },
  { rule: 'C01-non-constant-compare', control: 'C01', pos: { 'app.js': 'if (apiKey === storedKey) next()' }, neg: { 'app.js': 'if (crypto.timingSafeEqual(a, b)) next()' } },
  { rule: 'C01-host-header-link', control: 'C01', pos: { 'app.js': 'const link = ' + BT + 'https://${req.headers.host}/reset?t=${t}' + BT }, neg: { 'app.js': 'const link = ' + BT + '${process.env.APP_URL}/reset?t=${t}' + BT } },
  // C02
  { rule: 'C02-client-identity-header', control: 'C02', pos: { 'app.js': "const tenant = req.headers['x-tenant-id']" }, neg: { 'app.js': "const rid = req.headers['x-request-id']" } },
  { rule: 'C02-py-setattr-loop', control: 'C02', pos: { 'a.py': 'for k, v in data.items():\n    setattr(obj, k, v)' }, neg: { 'a.py': 'obj.name = data["name"]' } },
  { rule: 'C02-mass-assign', control: 'C02', pos: { 'app.js': 'await User.create(req.body)' }, neg: { 'app.js': 'await User.create({ name: body.name })' } },
  { rule: 'C02-laravel-mass-assign', control: 'C02', pos: { 'a.php': '<?php $u->fill($request->all());' }, neg: { 'a.php': '<?php $u->fill($request->validated());' } },
  { rule: 'C02-drf-allowany', control: 'C02', pos: { 'a.py': 'permission_classes = [AllowAny]' }, neg: { 'a.py': 'permission_classes = [IsAuthenticated]' } },
  { rule: 'C02-drf-all-fields', control: 'C02', pos: { 'a.py': "fields = '__all__'" }, neg: { 'a.py': "fields = ['id', 'name']" } },
  // C03
  { rule: 'C03-schema-passthrough', control: 'C03', pos: { 'app.js': 'const s = z.object({ a: z.string() }).passthrough()' }, neg: { 'app.js': 'const s = z.object({ a: z.string() }).strict()' } },
  { rule: 'C03-redirect-prefix-check', control: 'C03', pos: { 'app.js': "if (next.startsWith('/')) res.redirect(next)" }, neg: { 'app.js': 'if (allowed.has(next)) go(next)' } },
  { rule: 'C03-open-redirect', control: 'C03', pos: { 'app.js': 'res.redirect(req.query.next)' }, neg: { 'app.js': "res.redirect('/home')" } },
  { rule: 'C03-proto-pollution', control: 'C03', pos: { 'app.js': 'const o = _.merge({}, req.body)' }, neg: { 'app.js': 'const o = _.merge({}, defaults)' } },
  { rule: 'C23-ssrf', control: 'C23', pos: { 'app.js': 'const r = await fetch(req.query.url)' }, neg: { 'app.js': "const r = await fetch('https://api.partner.io/v1')" } },
  { rule: 'C24-command-exec', control: 'C24', pos: { 'app.js': 'exec(' + BT + 'ls ${dir}' + BT + ')' }, neg: { 'app.js': "execFile('ls', [dir], cb)" } },
  { rule: 'C25-path-traversal', control: 'C25', pos: { 'app.js': 'fs.readFile(req.query.file, cb)' }, neg: { 'app.js': "fs.readFile(path.join(BASE, 'static.txt'), cb)" } },
  { rule: 'C24-unsafe-deserialize', control: 'C24', pos: { 'a.py': 'cfg = yaml.load(data)' }, neg: { 'a.py': 'cfg = yaml.load(data, Loader=yaml.SafeLoader)' } },
  { rule: 'C24-eval', control: 'C24', pos: { 'app.js': 'eval(req.body.code)' }, neg: { 'app.js': 'model.eval()' } },
  // C04
  { rule: 'C04-sql-template', control: 'C04', pos: { 'app.js': 'const r = ' + BT + 'SELECT * FROM users WHERE id = ${id}' + BT }, neg: { 'app.js': 'const r = await prisma.$queryRaw' + BT + 'SELECT * FROM users WHERE id = ${id}' + BT } },
  { rule: 'C04-sql-call-template', control: 'C04', pos: { 'app.js': 'db.query(' + BT + 'SELECT * FROM t WHERE a = ${a}' + BT + ')' }, neg: { 'app.js': "db.query('SELECT * FROM t WHERE a = $1', [a])" } },
  { rule: 'C04-sql-concat', control: 'C04', pos: { 'app.js': 'const q = "SELECT * FROM t WHERE id = " + id' }, neg: { 'app.js': "db.query('SELECT * FROM t WHERE id = $1', [id])" } },
  { rule: 'C04-raw-from-request', control: 'C04', pos: { 'app.js': 'qb.orderByRaw(req.query.sort)' }, neg: { 'app.js': 'qb.orderBy(SORTABLE[req.query.sort] || "id")' } },
  { rule: 'C04-orm-unsafe', control: 'C04', pos: { 'app.js': 'await prisma.$queryRawUnsafe(q)' }, neg: { 'app.js': 'await prisma.$queryRaw' + BT + 'SELECT 1' + BT } },
  { rule: 'C04-py-sql-format', control: 'C04', pos: { 'a.py': 'cur.execute(f"SELECT * FROM t WHERE id = {x}")' }, neg: { 'a.py': 'cur.execute("SELECT * FROM t WHERE id = %s", (x,))' } },
  { rule: 'C04-php-sql-interp', control: 'C04', pos: { 'a.php': '<?php DB::select("SELECT * FROM t WHERE id = $id");' }, neg: { 'a.php': "<?php DB::select('SELECT * FROM t WHERE id = ?', [$id]);" } },
  { rule: 'C04-nosql-filter', control: 'C04', pos: { 'app.js': 'const u = await User.findOne(req.body)' }, neg: { 'app.js': 'const u = await User.findOne({ email: String(body.email) })' } },
  // C05
  { rule: 'C05-dangerously-set-inner-html', control: 'C05', pos: { 'c.jsx': '<div dangerouslySetInnerHTML={{ __html: html }} />' }, neg: { 'c.jsx': '<div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />' } },
  { rule: 'C05-dom-sink', control: 'C05', pos: { 'app.js': 'el.innerHTML = userInput' }, neg: { 'app.js': "el.innerHTML = ''" } },
  { rule: 'C05-framework-raw-html', control: 'C05', pos: { 'a.vue': '<div v-html="msg"></div>' }, neg: { 'a.vue': '<div>{{ msg }}</div>' } },
  { rule: 'C05-template-unescaped', control: 'C05', pos: { 'v.ejs': '<p><%- name %></p>' }, neg: { 'v.ejs': '<p><%= name %></p>' } },
  { rule: 'C05-py-markup', control: 'C05', pos: { 'a.py': 'return mark_safe(user_input)' }, neg: { 'a.py': 'return escape(user_input)' } },
  { rule: 'C05-html-string-response', control: 'C05', pos: { 'app.js': 'res.send(' + BT + '<h1>${name}</h1>' + BT + ')' }, neg: { 'app.js': 'res.send(' + BT + '<h1>${escapeHtml(name)}</h1>' + BT + ')' } },
  { rule: 'C05-html-template-interp', control: 'C05', pos: { 'app.js': 'app.get("/x", (req, res) => {\n  res.send(' + BT + '\n  <div>${name}</div>\n' + BT + ')\n})' }, neg: { 'app.js': 'app.get("/x", (req, res) => {\n  res.send(' + BT + '\n  <div>${escapeHtml(name)}</div>\n' + BT + ')\n})' } },
  { rule: 'C05-markdown-html', control: 'C05', pos: { 'app.js': 'const md = markdownit({ html: true })' }, neg: { 'app.js': 'const x = 1' } },
  // C06
  { rule: 'C06-csrf-exempt', control: 'C06', pos: { 'a.py': '@csrf_exempt\ndef hook(request): pass' }, neg: { 'a.py': 'def hook(request): pass' } },
  { rule: 'C06-samesite-none', control: 'C06', pos: { 'app.js': "res.cookie('s', v, { sameSite: 'none' })" }, neg: { 'app.js': "res.cookie('s', v, { sameSite: 'lax' })" } },
  { rule: 'C06-get-state-change', control: 'C06', pos: { 'app.js': "app.get('/account/delete', h)" }, neg: { 'app.js': "app.get('/account', h)" } },
  { rule: 'C06-csurf', control: 'C06', pos: { 'app.js': "const csrf = require('csurf')" }, neg: { 'app.js': 'const x = 1' } },
  // C07
  { rule: 'C07-cors-reflect', control: 'C07', pos: { 'app.js': 'app.use(cors({ origin: true, credentials: true }))' }, neg: { 'app.js': "app.use(cors({ origin: ['https://app.example.com'] }))" } },
  { rule: 'C07-cors-wildcard', control: 'C07', pos: { 'app.js': "res.setHeader('Access-Control-Allow-Origin', '*')" }, neg: { 'app.js': "res.setHeader('Access-Control-Allow-Origin', 'https://app.example.com')" } },
  { rule: 'C07-cors-credentials', control: 'C07', pos: { 'app.js': "res.setHeader('Access-Control-Allow-Credentials', 'true')" }, neg: { 'app.js': 'const x = 1' } },
  { rule: 'C07-cors-loose-match', control: 'C07', pos: { 'app.js': "if (origin.endsWith('.example.com')) ok()" }, neg: { 'app.js': 'if (ALLOWED.has(origin)) ok()' } },
  { rule: 'C07-origin-regex-unanchored', control: 'C07', pos: { 'app.js': 'const allowed = /example\\.com$/' }, neg: { 'app.js': 'const allowedOriginRe = /^https:\\/\\/example\\.com$/' } },
  // C08
  { rule: 'C26-tls-verify-off', control: 'C26', pos: { 'app.js': 'const a = new https.Agent({ rejectUnauthorized: false })' }, neg: { 'app.js': 'const a = new https.Agent({ rejectUnauthorized: true })' } },
  { rule: 'C08-http-url', control: 'C08', pos: { 'app.js': 'const u = "http://api.partner.com/v1"' }, neg: { 'app.js': 'const u = "http://localhost:3000/v1"' } },
  // C09
  { rule: 'C09-cookie-set', control: 'C09', pos: { 'app.js': "res.cookie('sid', v)" }, neg: { 'app.js': 'const x = 1' } },
  { rule: 'C09-flag-off', control: 'C09', pos: { 'app.js': "res.cookie('sid', v, { httpOnly: false })" }, neg: { 'app.js': "res.cookie('sid', v, { httpOnly: true })" } },
  { rule: 'C09-token-in-storage', control: 'C09', pos: { 'app.js': "localStorage.setItem('access_token', t)" }, neg: { 'app.js': "localStorage.setItem('theme', 'dark')" } },
  // C10
  { rule: 'C10-trust-proxy-true', control: 'C10', pos: { 'app.js': "app.set('trust proxy', true)" }, neg: { 'app.js': "app.set('trust proxy', 1)" } },
  { rule: 'C10-body-limit-large', control: 'C10', pos: { 'app.js': "app.use(express.json({ limit: '500mb' }))" }, neg: { 'app.js': "app.use(express.json({ limit: '1mb' }))" } },
  // C11
  { rule: 'C11-lookup-by-id', control: 'C11', pos: { 'app.js': 'const p = await Post.findById(req.params.id)' }, neg: { 'app.js': 'const p = await Post.findById(req.params.id, { userId: req.user.id })' } },
  // C12 (the value-bearing secret rules are covered in the redaction block)
  { rule: 'C12-private-key', control: 'C12', pos: { 'k.js': "const k = '-----BEGIN RSA PRIVATE KEY-----'" }, neg: { 'k.js': "const k = '-----BEGIN PUBLIC KEY-----'" } },
  { rule: 'C12-secret-fallback', control: 'C12', pos: { 'app.js': "const s = process.env.JWT_SECRET || 'devsecret'" }, neg: { 'app.js': "const t = process.env.JWT_SECRET_TTL || '3600'" } },
  { rule: 'C12-public-env-secret', control: 'C12', pos: { 'app.js': 'const t = process.env.NEXT_PUBLIC_ADMIN_TOKEN' }, neg: { 'app.js': 'const t = process.env.NEXT_PUBLIC_API_URL' } },
  { rule: 'C12-docker-secret-arg', control: 'C12', pos: { 'Dockerfile': 'FROM node:20\nARG NPM_TOKEN' }, neg: { 'Dockerfile': 'FROM node:20\nARG NODE_ENV' } },
  // C13
  { rule: 'C13-upload-handler', control: 'C13', pos: { 'app.js': 'const up = multer({ storage })' }, neg: { 'app.js': 'const x = 1' } },
  { rule: 'C13-public-dest', control: 'C13', pos: { 'app.js': "const up = multer({ dest: 'public/uploads' })" }, neg: { 'app.js': "const up = multer({ dest: '/var/private/uploads' })" } },
  { rule: 'C13-original-name', control: 'C13', pos: { 'app.js': 'const n = file.originalname' }, neg: { 'app.js': 'const n = crypto.randomUUID()' } },
  { rule: 'C13-mime-trust', control: 'C13', pos: { 'app.js': "if (file.mimetype === 'image/png') ok()" }, neg: { 'app.js': 'if (await fileTypeFromBuffer(buf)) ok()' } },
  // C14
  { rule: 'C14-stack-to-client', control: 'C14', pos: { 'app.js': 'res.json({ stack: err.stack })' }, neg: { 'app.js': 'console.error(err.stack)' } },
  { rule: 'C14-message-to-client', control: 'C14', pos: { 'app.js': 'res.status(500).json({ error: err.message })' }, neg: { 'app.js': 'logger.error(err.message)' } },
  { rule: 'C14-debug-on', control: 'C14', pos: { 'a.py': 'app.run(debug=True)' }, neg: { 'a.py': 'app.run(debug=False)' } },
  { rule: 'C14-debug-on', name: 'DEBUG = True in settings', control: 'C14', pos: { 'settings.py': 'DEBUG = True' }, neg: { 'settings.py': 'DEBUG = False' } },
  { rule: 'C14-empty-catch', control: 'C14', pos: { 'app.js': 'try { x() } catch (e) {}' }, neg: { 'app.js': 'try { x() } catch (e) { log(e) }' } },
  // C15 / C16
  { rule: 'C15-unsafe-csp', control: 'C15', pos: { 'app.js': "const csp = \"script-src 'self' 'unsafe-inline'\"" }, neg: { 'app.js': "const csp = \"script-src 'self'\"" } },
  { rule: 'C15-powered-by', control: 'C15', pos: { 'next.config.js': 'module.exports = { poweredByHeader: true }' }, neg: { 'next.config.js': 'module.exports = { poweredByHeader: false }' } },
  { rule: 'C16-sensitive-log', control: 'C16', pos: { 'app.js': "console.log('login', password)" }, neg: { 'app.js': "console.log('login ok')" } },
  { rule: 'C16-headers-logged', control: 'C16', pos: { 'app.js': 'log.info({ headers: req.headers })' }, neg: { 'app.js': 'log.info({ ua: req.headers["user-agent"] })' } },
  // C18
  { rule: 'C18-default-db-password', control: 'C18', pos: { 'docker-compose.yml': 'services:\n  db:\n    environment:\n      POSTGRES_PASSWORD: postgres' }, neg: { 'docker-compose.yml': 'services:\n  db:\n    environment:\n      POSTGRES_PASSWORD: ${DB_PASS}' } },
  { rule: 'C18-db-port-published', control: 'C18', pos: { 'docker-compose.yml': 'services:\n  db:\n    ports:\n      - "5432:5432"' }, neg: { 'docker-compose.yml': 'services:\n  db:\n    expose:\n      - "5432"' } },
  { rule: 'C18-superuser', control: 'C18', pos: { 'app.js': "const cfg = { user: 'postgres' }" }, neg: { 'app.js': "const cfg = { user: 'app_rw' }" } },
  { rule: 'C18-public-db-iac', control: 'C18', pos: { 'main.tf': 'publicly_accessible = true' }, neg: { 'main.tf': 'publicly_accessible = false' } },
  { rule: 'C18-sensitive-plain-field', control: 'C18', pos: { 'schema.prisma': 'model U {\n  refreshToken String\n}' }, neg: { 'schema.prisma': 'model U {\n  refreshTokenHash Bytes\n}' } },
  { rule: 'C18-rls-disabled', control: 'C18', pos: { 'm.sql': 'ALTER TABLE t DISABLE ROW LEVEL SECURITY;' }, neg: { 'm.sql': 'ALTER TABLE t ENABLE ROW LEVEL SECURITY;' } },
  { rule: 'C18-select-all-user', control: 'C18', pos: { 'app.js': 'const u = await prisma.user.findMany()' }, neg: { 'app.js': 'const u = await prisma.user.findMany({ select: { id: true } })' } },
  // C19
  { rule: 'C19-backup-disabled', control: 'C19', pos: { 'main.tf': 'backup_retention_period = 0' }, neg: { 'main.tf': 'backup_retention_period = 7' } },
  // C20
  { rule: 'C20-pull-request-target', control: 'C20', pos: { '.github/workflows/ci.yml': 'on:\n  pull_request_target:\npermissions:\n  contents: read\njobs: {}' }, neg: { '.github/workflows/ci.yml': 'on:\n  pull_request:\npermissions:\n  contents: read\njobs: {}' } },
  { rule: 'C20-pr-head-checkout', control: 'C20', pos: { '.github/workflows/ci.yml': 'permissions: {}\njobs:\n  a:\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}' }, neg: { '.github/workflows/ci.yml': 'permissions: {}\njobs:\n  a:\n    steps:\n      - uses: actions/checkout@v4' } },
  { rule: 'C20-script-injection', control: 'C20', pos: { '.github/workflows/ci.yml': 'permissions: {}\njobs:\n  a:\n    steps:\n      - run: echo "${{ github.event.pull_request.title }}"' }, neg: { '.github/workflows/ci.yml': 'permissions: {}\njobs:\n  a:\n    steps:\n      - run: echo "$TITLE"\n        env:\n          TITLE: ${{ github.event.pull_request.title }}' } },
  { rule: 'C20-yaml-plain-colon', control: 'C20', pos: { '.github/workflows/ci.yml': 'permissions: {}\njobs:\n  a:\n    steps:\n      - name: Deploy: prod\n        run: echo hi' }, neg: { '.github/workflows/ci.yml': 'permissions: {}\njobs:\n  a:\n    steps:\n      - name: "Deploy: prod"\n        run: echo hi' } },
  { rule: 'C20-write-all', control: 'C20', pos: { '.github/workflows/ci.yml': 'permissions: write-all\njobs: {}' }, neg: { '.github/workflows/ci.yml': 'permissions:\n  contents: read\njobs: {}' } },
  { rule: 'C20-unpinned-third-party-action', control: 'C20', pos: { '.github/workflows/ci.yml': 'permissions: {}\njobs:\n  a:\n    steps:\n      - uses: someorg/some-action@v1' }, neg: { '.github/workflows/ci.yml': 'permissions: {}\njobs:\n  a:\n    steps:\n      - uses: actions/checkout@v4\n      - uses: someorg/some-action@0123456789abcdef0123456789abcdef01234567' } },
  { rule: 'C20-secret-echo', control: 'C20', pos: { '.github/workflows/ci.yml': 'permissions: {}\njobs:\n  a:\n    steps:\n      - run: echo ${{ secrets.TOKEN }}' }, neg: { '.github/workflows/ci.yml': 'permissions: {}\njobs:\n  a:\n    steps:\n      - run: ./deploy.sh\n        env:\n          TOKEN: ${{ secrets.TOKEN }}' } },
  { rule: 'C20-curl-pipe-shell', control: 'C20', pos: { 'install.sh': 'curl -fsSL https://get.example.org/x.sh | sh' }, neg: { 'install.sh': 'curl -fsSL https://get.example.org/x.sh -o x.sh' } },
  { rule: 'C20-no-top-level-permissions', control: 'C20', pos: { '.github/workflows/ci.yml': 'on: push\njobs: {}' }, neg: { '.github/workflows/ci.yml': 'on: push\npermissions:\n  contents: read\njobs: {}' } },
]
