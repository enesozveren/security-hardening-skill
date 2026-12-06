// Shared file-walking helpers for inventory.mjs and scan.mjs. Node 18+, no dependencies.
import { readdirSync, statSync, readFileSync } from 'node:fs'
import { join, relative, sep, extname, basename } from 'node:path'
import { execFileSync } from 'node:child_process'

export const SKIP_DIRS = new Set([
  'node_modules', '.git', '.hg', '.svn', '.next', '.nuxt', '.svelte-kit', '.output', '.vercel', '.netlify',
  '.turbo', '.cache', '.parcel-cache', 'dist', 'build', 'out', 'coverage', '.nyc_output', 'vendor',
  'venv', '.venv', 'env', '__pycache__', '.mypy_cache', '.pytest_cache', '.tox', 'target', 'obj',
  '.idea', '.vscode', '.terraform', '.security-hardening', 'storage', 'bower_components', 'Pods', '.gradle',
])

const TEXT_EXT = new Set([
  '.js', '.mjs', '.cjs', '.jsx', '.ts', '.mts', '.cts', '.tsx', '.vue', '.svelte', '.astro',
  '.py', '.php', '.rb', '.go', '.rs', '.java', '.kt', '.cs', '.html', '.htm', '.ejs', '.hbs', '.handlebars',
  '.mustache', '.pug', '.njk', '.jinja', '.j2', '.twig', '.json', '.yml', '.yaml', '.toml', '.ini', '.cfg',
  '.conf', '.env', '.sql', '.prisma', '.graphql', '.gql', '.tf', '.tfvars', '.hcl', '.sh', '.bash', '.ps1',
  '.xml', '.properties', '.rules', '.txt', '.md', '.css', '.scss', '.sass', '.less', '.example', '.sample', '.template', '.dist', '.lock',
  // v1 stacks: JVM, .NET, Ruby, Rust, mobile, native, more IaC
  '.kts', '.gradle', '.scala', '.groovy', '.cshtml', '.razor', '.csproj', '.fsproj', '.vbproj', '.sln', '.config', '.resx',
  '.erb', '.haml', '.slim', '.gemspec', '.rake', '.ru', '.swift', '.m', '.mm', '.h', '.hpp', '.hh', '.c', '.cc', '.cpp', '.cxx',
  '.dart', '.plist', '.entitlements', '.pbxproj', '.bicep', '.jsonnet', '.libsonnet', '.cue', '.proto', '.lua', '.ex', '.exs',
])

const SPECIAL_NAMES = /^(Dockerfile.*|Containerfile|Makefile|Procfile|\.env.*|\.dev\.vars|\.gitignore|\.dockerignore|\.npmrc|\.yarnrc(\.yml)?|\.pypirc|pip\.conf|\.nvmrc|Caddyfile|Jenkinsfile|nginx.*|go\.(mod|sum|work)|Gemfile|Rakefile|Podfile|Cartfile|Brewfile|Vagrantfile|Tiltfile|CMakeLists\.txt|BUILD(\.bazel)?|WORKSPACE|Pipfile|\.htaccess|\.terraform\.lock\.hcl|gradlew|mvnw|config\.ru|\.replit|replit\.nix|firestore\.rules|storage\.rules)$/i

export const MAX_FILE_BYTES = 1_500_000

export function toPosix(p) { return p.split(sep).join('/') }

export function isTextCandidate(name) {
  if (SPECIAL_NAMES.test(name)) return true
  if (/\.min\.(js|css)$/i.test(name)) return false
  return TEXT_EXT.has(extname(name).toLowerCase())
}

/** Recursively list candidate text files under root. Returns repo-relative POSIX paths. */
export function walk(root, { extraSkip = [] } = {}) {
  const skip = new Set([...SKIP_DIRS, ...extraSkip])
  const out = []
  const stack = [root]
  while (stack.length) {
    const dir = stack.pop()
    let entries
    try { entries = readdirSync(dir, { withFileTypes: true }) } catch { continue }
    for (const e of entries) {
      if (e.isSymbolicLink()) continue
      const full = join(dir, e.name)
      if (e.isDirectory()) {
        if (!skip.has(e.name)) stack.push(full)
      } else if (e.isFile() && isTextCandidate(e.name)) {
        try { if (statSync(full).size <= MAX_FILE_BYTES) out.push(toPosix(relative(root, full))) } catch { /* unreadable */ }
      }
    }
  }
  return out.sort()
}

export function readText(root, rel) {
  try { return readFileSync(join(root, rel), 'utf8') } catch { return '' }
}

export function gitInfo(root) {
  const run = (args) => execFileSync('git', ['-C', root, ...args], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], maxBuffer: 64 * 1024 * 1024 }).trim()
  try {
    const inside = run(['rev-parse', '--is-inside-work-tree'])
    if (inside !== 'true') return { is_repo: false }
  } catch { return { is_repo: false } }
  const info = { is_repo: true, head: null, dirty: null, tracked: [] }
  try { info.head = run(['rev-parse', '--short', 'HEAD']) } catch { info.head = null }
  try { info.dirty = run(['status', '--porcelain']).length > 0 } catch { /* ignore */ }
  try { info.tracked = run(['ls-files']).split('\n').filter(Boolean) } catch { /* ignore */ }
  return info
}

export function lineOf(text, index) {
  let line = 1
  for (let i = 0; i < index && i < text.length; i++) if (text.charCodeAt(i) === 10) line++
  return line
}

export function isTestPath(rel) {
  return /(^|\/)(__tests__|tests?|spec|e2e|cypress|playwright|fixtures?|mocks?|__mocks__)(\/|$)|\.(test|spec)\.[a-z]+$/i.test(rel)
}

// Printed by every script and stored in its JSON output, so two runs can be compared reliably.
export const SCRIPT_VERSION = '1.2.0'

export function parseArgs(argv) {
  const args = { _: [] }
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    if (a.startsWith('--')) {
      const key = a.slice(2)
      const next = argv[i + 1]
      if (next !== undefined && !next.startsWith('--')) { args[key] = next; i++ } else args[key] = true
    } else args._.push(a)
  }
  return args
}

export { basename, extname }
