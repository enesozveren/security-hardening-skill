// Offline supply-chain checks (C33): typosquat candidates, install scripts recorded in lockfiles,
// lockfile sources and integrity. No network. Results are leads to verify, not verdicts.

// Popular package names (a snapshot; enough to catch the common typosquat targets).
export const POPULAR_NPM = ['react', 'react-dom', 'next', 'vue', 'nuxt', 'svelte', 'angular', '@angular/core', 'express', 'koa', 'fastify', 'hapi', 'nestjs', '@nestjs/core',
  'lodash', 'underscore', 'ramda', 'axios', 'node-fetch', 'got', 'request', 'superagent', 'undici', 'ky', 'cross-fetch', 'isomorphic-fetch',
  'moment', 'dayjs', 'date-fns', 'luxon', 'uuid', 'nanoid', 'chalk', 'colors', 'debug', 'commander', 'yargs', 'minimist', 'inquirer', 'ora', 'dotenv',
  'typescript', 'ts-node', 'tsx', 'esbuild', 'vite', 'webpack', 'rollup', 'parcel', 'babel-core', '@babel/core', 'eslint', 'prettier', 'jest', 'mocha',
  'chai', 'vitest', 'sinon', 'supertest', 'nodemon', 'pm2', 'cors', 'helmet', 'body-parser', 'cookie-parser', 'express-session', 'morgan', 'multer',
  'passport', 'jsonwebtoken', 'bcrypt', 'bcryptjs', 'argon2', 'crypto-js', 'node-forge', 'jose', 'mongoose', 'mongodb', 'mysql', 'mysql2', 'pg',
  'sequelize', 'typeorm', 'prisma', '@prisma/client', 'knex', 'redis', 'ioredis', 'socket.io', 'ws', 'graphql', 'apollo-server', '@apollo/server',
  'zod', 'joi', 'yup', 'ajv', 'validator', 'class-validator', 'rxjs', 'tslib', 'core-js', 'regenerator-runtime', 'classnames', 'clsx', 'styled-components',
  'tailwindcss', 'postcss', 'autoprefixer', 'sass', 'less', 'jquery', 'bootstrap', 'd3', 'three', 'chart.js', 'electron', 'puppeteer', 'playwright',
  'cheerio', 'jsdom', 'marked', 'markdown-it', 'dompurify', 'sanitize-html', 'xss', 'qs', 'query-string', 'semver', 'glob', 'rimraf', 'mkdirp', 'fs-extra',
  'chokidar', 'async', 'bluebird', 'q', 'yaml', 'js-yaml', 'xml2js', 'fast-xml-parser', 'csv-parse', 'papaparse', 'sharp', 'jimp', 'nodemailer',
  'aws-sdk', '@aws-sdk/client-s3', 'firebase', 'firebase-admin', 'stripe', 'twilio', '@sendgrid/mail', 'openai', '@anthropic-ai/sdk', 'langchain',
  'winston', 'pino', 'bunyan', 'lru-cache', 'node-cache', 'bull', 'bullmq', 'agenda', 'cron', 'node-cron', 'http-proxy', 'http-proxy-middleware',
  'compression', 'serve-static', 'path-to-regexp', 'cookie', 'mime', 'mime-types', 'form-data', 'busboy', 'formidable', 'ethers', 'web3', 'event-stream',
  'coffee-script', 'cross-env', 'concurrently', 'husky', 'lint-staged', 'react-router', 'react-router-dom', 'redux', '@reduxjs/toolkit', 'zustand',
  'react-query', '@tanstack/react-query', 'swr', 'next-auth', 'react-hook-form', 'formik', 'framer-motion', 'socket.io-client', 'electron-updater']
export const POPULAR_PYPI = ['requests', 'urllib3', 'httpx', 'aiohttp', 'flask', 'django', 'fastapi', 'starlette', 'uvicorn', 'gunicorn', 'werkzeug', 'jinja2',
  'sqlalchemy', 'psycopg2', 'psycopg2-binary', 'psycopg', 'pymysql', 'mysqlclient', 'pymongo', 'redis', 'celery', 'kombu', 'pydantic', 'marshmallow',
  'numpy', 'pandas', 'scipy', 'scikit-learn', 'matplotlib', 'seaborn', 'tensorflow', 'torch', 'torchvision', 'keras', 'transformers', 'tokenizers',
  'openai', 'anthropic', 'langchain', 'llama-index', 'boto3', 'botocore', 'awscli', 's3transfer', 'google-cloud-storage', 'azure-storage-blob',
  'pyyaml', 'toml', 'tomli', 'python-dotenv', 'click', 'typer', 'rich', 'colorama', 'tqdm', 'six', 'attrs', 'certifi', 'idna', 'chardet',
  'charset-normalizer', 'cryptography', 'pycryptodome', 'pyjwt', 'python-jose', 'bcrypt', 'passlib', 'argon2-cffi', 'paramiko', 'pillow',
  'beautifulsoup4', 'lxml', 'html5lib', 'selenium', 'playwright', 'scrapy', 'pytest', 'pytest-cov', 'coverage', 'tox', 'nose', 'mock', 'black',
  'flake8', 'pylint', 'mypy', 'isort', 'ruff', 'setuptools', 'wheel', 'pip', 'virtualenv', 'poetry', 'twine', 'packaging', 'python-dateutil',
  'pytz', 'arrow', 'pendulum', 'simplejson', 'ujson', 'orjson', 'msgpack', 'protobuf', 'grpcio', 'websockets', 'websocket-client', 'tornado',
  'twisted', 'gevent', 'eventlet', 'greenlet', 'asyncpg', 'aiofiles', 'sqlmodel', 'alembic', 'django-rest-framework', 'djangorestframework',
  'django-cors-headers', 'flask-cors', 'flask-login', 'flask-sqlalchemy', 'flask-wtf', 'wtforms', 'jsonschema', 'docker', 'kubernetes',
  'pyopenssl', 'jmespath', 'markdown', 'pygments', 'docutils', 'sphinx', 'networkx', 'sympy', 'opencv-python', 'xgboost', 'lightgbm',
  'stripe', 'twilio', 'sendgrid', 'slack-sdk', 'discord.py', 'tweepy', 'pyautogui', 'pywin32', 'psutil', 'sentry-sdk', 'prometheus-client']

// Real packages that sit within edit distance of a popular one: never flag these.
const KNOWN_NEIGHBOURS = new Set(['preact', 'react-dnd', 'react-dom', 'pino', 'vue-router', 'redux', 'husky', 'koa', 'nuxt', 'chai', 'sass', 'mysql', 'mysql2',
  'ioredis', 'bcryptjs', 'bcrypt', 'node-fetch', 'cross-fetch', 'got', 'jose', 'jsdom', 'yaml', 'js-yaml', 'dotenv', 'colors', 'chalk', 'ethers', 'mocha',
  'execa', 'globby', 'fastify', 'next-auth', 'swr', 'zustand', 'immer', 'luxon', 'boto', 'boto3', 'httpie', 'httpx', 'pytz', 'tzdata', 'black', 'flask', 'flake8',
  'aiohttp', 'aiofiles', 'uvloop', 'orjson', 'ujson', 'rjsmin', 'jsmin', 'click', 'typer', 'rich', 'mypy', 'pyright', 'ruff', 'pydantic', 'pymysql', 'pymongo'])
const norm = (s) => s.toLowerCase().replace(/[-_.]+/g, '-')

// Damerau-Levenshtein (optimal string alignment) distance, early exit above max.
export function editDistance(a, b, max = 3) {
  if (Math.abs(a.length - b.length) > max) return max + 1
  const d = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array(b.length).fill(0)])
  for (let j = 0; j <= b.length; j++) d[0][j] = j
  for (let i = 1; i <= a.length; i++) {
    let rowMin = Infinity
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1
      d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1)
      rowMin = Math.min(rowMin, d[i][j])
    }
    if (rowMin > max) return max + 1
  }
  return d[a.length][b.length]
}

const HOMOGLYPH = (s) => s.replace(/rn/g, 'm').replace(/1/g, 'l').replace(/0/g, 'o').replace(/vv/g, 'w')

/** Returns the popular name a dependency resembles, or null. */
export function typosquatOf(name, ecosystem) {
  const list = ecosystem === 'pypi' ? POPULAR_PYPI : POPULAR_NPM
  const n = norm(name)
  const set = new Set(list.map(norm))
  if (set.has(n) || KNOWN_NEIGHBOURS.has(n)) return null
  // npm scopes belong to their owner: a scoped name cannot squat an unscoped one by accident.
  if (n.startsWith('@')) return null
  const bare = n.replace(/^@[^/]+\//, '')
  for (const p of list) {
    const pn = norm(p)
    const pbare = pn.replace(/^@[^/]+\//, '')
    if (pbare.length < 4) continue
    // scope dropped or added: "@nestjs/core" vs "nestjs-core", "core" alone is too generic to flag
    if (n !== pn && (bare === pn || n === pbare) && pbare.length >= 6) return p
    if (HOMOGLYPH(bare) === HOMOGLYPH(pbare) && bare !== pbare) return p
    if (bare.length < 5 || pbare.length < 5) continue
    const maxD = pbare.length >= 8 ? 2 : 1
    const dist = editDistance(bare, pbare, maxD)
    if (dist > 0 && dist <= maxD) {
      // common legitimate pairs: plural/suffix variants of different real packages are too noisy — require same length class
      if (/^(@types\/)/.test(n)) continue
      return p
    }
    // affix squats: "lodash-js", "node-axios", "py-requests", "requests2"
    const stripped = bare.replace(/^(node-|py-|python-)|(-js|js|-node|-py|-dev|-lib|2|3)$/g, '')
    if (stripped !== bare && stripped === pbare && pbare.length >= 5) return p
  }
  return null
}

// Packages that are used without ever being imported by name in source (types, toolchain, CLI-only, framework peers).
const IMPLICIT = /^(@types\/|typescript$|tslib$|react$|preact$|solid-js$|ts-node$|tsx$|@swc\/|@babel\/|babel-|eslint|@eslint\/|@typescript-eslint\/|prettier|husky$|lint-staged$|nodemon$|concurrently$|cross-env$|dotenv-cli$|rimraf$|npm-run-all|autoprefixer$|postcss$|tailwindcss$|@tailwindcss\/|vite$|@vitejs\/|webpack|rollup|esbuild$|parcel$|turbo$|jest$|vitest$|mocha$|@playwright\/|playwright$|cypress$|@testing-library\/|react-dom$|next$|nuxt$|@nuxt\/|svelte$|@sveltejs\/|astro$|@astrojs\/|expo$|react-native$|electron$|electron-builder$|@electron-forge\/|prisma$|drizzle-kit$|wrangler$|vercel$|netlify-cli$|serve$|pm2$|patch-package$|husky-|@commitlint\/|semantic-release|@changesets\/|lovable-tagger$)/

/**
 * Declared npm dependencies that nothing references: not imported/required in code, not named in package.json scripts,
 * not mentioned in any config file of the package. Leads, not verdicts (dynamic imports and plugin strings exist).
 */
export function unusedNpmDependencies(pkg, pkgDir, files, readText) {
  const deps = [...Object.keys(pkg.dependencies || {}).map(n => [n, true]), ...Object.keys(pkg.devDependencies || {}).map(n => [n, false])]
  if (!deps.length) return []
  const inPkg = (rel) => (pkgDir ? rel.startsWith(`${pkgDir}/`) : true) && !/(^|\/)node_modules\//.test(rel)
  // Imports are searched across the whole repository: in monorepos a package often declares what a bundled sibling uses.
  const code = files.filter(f => !/(^|\/)node_modules\//.test(f) && /\.(m?[jt]sx?|cjs|cts|mts|vue|svelte|astro|css|scss|sass|less|html)$/.test(f))
  const configs = files.filter(f => inPkg(f) && /(\.config\.[cm]?[jt]s$|\.config\.json$|(^|\/)\.(eslintrc|babelrc|prettierrc|swcrc|postcssrc)[^/]*$|(^|\/)(tsconfig[^/]*|jsconfig|app|nest-cli|angular|vercel|netlify)\.json$|(^|\/)netlify\.toml$)/.test(f))
  let haystackCode = ''
  for (const f of code) haystackCode += readText(f) + '\n'
  let haystackConfig = JSON.stringify(pkg.scripts || {}) + JSON.stringify(pkg.eslintConfig || {}) + JSON.stringify(pkg.babel || {}) + JSON.stringify(pkg.prettier || '') + JSON.stringify(pkg.jest || {})
  for (const f of configs) haystackConfig += readText(f) + '\n'
  const out = []
  for (const [name, prod] of deps) {
    if (IMPLICIT.test(name)) continue
    const esc = name.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&')
    // imported/required (incl. subpaths, CSS @import), or named as a string literal (knex client: 'pg', plugin lists, createRequire)
    const imported = new RegExp(`['"\`]~?${esc}(/[^'"\`]*)?['"\`]|node_modules/${esc}/`).test(haystackCode)
    if (imported) continue
    const bare = name.replace(/^@[^/]+\//, '')
    if (haystackConfig.includes(name) || (bare.length > 3 && new RegExp(`(^|[^\\w-])${bare.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}([^\\w-]|$)`).test(haystackConfig))) continue
    out.push({ package: name, prod })
  }
  return out
}

/** Lockfile checks for package-lock.json v2/v3 text. */
export function npmLockfileFindings(rel, text, { registry = 'https://registry.npmjs.org/' } = {}) {
  const out = []
  let lock
  try { lock = JSON.parse(text) } catch { return out }
  const pkgs = lock.packages || {}
  const install = [], noIntegrity = []
  for (const [key, p] of Object.entries(pkgs)) {
    if (!key) continue
    const name = key.replace(/^.*node_modules\//, '')
    if (p.hasInstallScript) install.push(name)
    if (p.link) continue
    if (typeof p.resolved === 'string') {
      if (/^http:\/\//.test(p.resolved)) out.push({ file: rel, package: name, kind: 'lockfile-insecure-source', control: 'C33', note: `resolved over plain HTTP: ${p.resolved.slice(0, 120)}` })
      else if (/^https:\/\//.test(p.resolved) && !p.resolved.startsWith(registry) && !/^https:\/\/(registry\.yarnpkg\.com|npm\.pkg\.github\.com)\//.test(p.resolved)) out.push({ file: rel, package: name, kind: 'lockfile-foreign-source', control: 'C33', note: `resolved from a non-default host: ${new URL(p.resolved).host} (expected for a private registry; verify it is yours)` })
      else if (/^git\+|^git:|^github:/.test(p.resolved) && !/#[0-9a-f]{40}$/.test(p.resolved)) out.push({ file: rel, package: name, kind: 'lockfile-unpinned-git', control: 'C33', note: 'git dependency not pinned to a full commit' })
      if (/^https?:\/\//.test(p.resolved) && !p.integrity) noIntegrity.push(name)
    }
  }
  if (noIntegrity.length) out.push({ file: rel, package: `(${noIntegrity.length} packages)`, kind: 'lockfile-missing-integrity', control: 'C33', note: `no integrity hash recorded (npm cannot detect a tampered tarball): ${noIntegrity.slice(0, 20).join(', ')}${noIntegrity.length > 20 ? ', …' : ''}` })
  if (install.length) out.push({ file: rel, package: `(${install.length} packages)`, kind: 'install-scripts', control: 'C33', note: `packages with install scripts (run on npm install unless --ignore-scripts): ${install.slice(0, 40).join(', ')}${install.length > 40 ? ', …' : ''}` })
  return out
}
