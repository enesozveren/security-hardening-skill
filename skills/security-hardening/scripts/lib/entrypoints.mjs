// security-hardening · lib/entrypoints.mjs
// Entry-point detectors for stacks that declare routes with annotations / DSL calls rather than `app.get('/x')`:
// Java/Kotlin Spring, ASP.NET Core, Rails routes.rb, Rust (axum / actix-web / rocket), Go (net/http, chi, gorilla, gin, echo, fiber),
// and Electron IPC. Zero dependencies.
//
// Every detector receives ctx = { rel, text, push, files, read, flags, addStack, addFramework } and calls push(entry) with the same
// object shape as the built-in detectors in inventory.mjs (kind, method, path, full_path, file, line, ...). Private fields that
// finalizeFile() consumes and then deletes:
//   _hint   { auth: true|false, role?: bool, source?: string, note?: string }   explicit auth hint (annotation, filter, middleware)
//   _gstart first line (1-based) of the annotation block belonging to this entry, so signals look at the annotations above the route
//   _single the signal window is exactly the entry's own line (routes.rb: neighbouring lines are other routes, not handler code)
//
// All detectors are best-effort regex scanners: dynamic registration, routes defined in other files, constants used as
// paths and generated routes are missed. Each detector documents its own limits.

export const joinPath = (...parts) => ('/' + parts.map(p => String(p ?? '')).filter(p => p !== '').join('/')).replace(/\/{2,}/g, '/')

/** Blank out comments (keeping string literals and all newlines/offsets) so commented-out routes are not detected. */
export function maskComments(text, { line = '//', block = true, sq = 'char', bt = false } = {}) {
  const out = text.split('')
  const n = text.length
  const blank = (a, b) => { for (let k = a; k < b; k++) if (out[k] !== '\n' && out[k] !== '\r') out[k] = ' ' }
  let i = 0
  while (i < n) {
    const c = text[i]
    if (block && c === '/' && text[i + 1] === '*') { let j = text.indexOf('*/', i + 2); j = j < 0 ? n : j + 2; blank(i, j); i = j; continue }
    if (text.startsWith(line, i)) { let j = text.indexOf('\n', i); if (j < 0) j = n; blank(i, j); i = j; continue }
    if (c === '"' || (bt && c === '`') || (sq === 'string' && c === "'")) {
      let j = i + 1
      while (j < n && text[j] !== c) { if (text[j] === '\\') j++; else if (text[j] === '\n' && c !== '`') break; j++ }
      i = j + 1; continue
    }
    if (sq === 'char' && c === "'") { const m = /^'(?:\\.[^'\n]{0,6}|[^\\'\n])'/.exec(text.slice(i, i + 10)); i += m ? m[0].length : 1; continue }
    i++
  }
  return out.join('')
}

/** Comment-masked text plus a predicate telling whether an index lies inside a string literal (route-looking text in strings is not a route). */
export function prepare(text, opts = {}) {
  const masked = maskComments(text, opts)
  const { sq = 'char', bt = false } = opts
  const spans = []
  const n = masked.length
  let i = 0
  while (i < n) {
    const c = masked[i]
    if (c === '"' || (bt && c === '`') || (sq === 'string' && c === "'")) {
      let j = i + 1
      while (j < n && masked[j] !== c) { if (masked[j] === '\\') j++; else if (masked[j] === '\n' && c !== '`') break; j++ }
      spans.push([i, j]); i = j + 1; continue
    }
    if (sq === 'char' && c === "'") { const m = /^'(?:\\.[^'\n]{0,6}|[^\\'\n])'/.exec(masked.slice(i, i + 10)); i += m ? m[0].length : 1; continue }
    i++
  }
  return { masked, inStr: (idx) => spans.some(([a, b]) => a < idx && idx < b) }
}

export function lineTools(text) {
  const starts = [0]
  for (let i = 0; i < text.length; i++) if (text.charCodeAt(i) === 10) starts.push(i + 1)
  const lineAt = (idx) => { let lo = 0, hi = starts.length - 1; while (lo < hi) { const mid = (lo + hi + 1) >> 1; if (starts[mid] <= idx) lo = mid; else hi = mid - 1 } return lo + 1 }
  return { starts, lineAt }
}

/** Index of the bracket closing the one at openIdx (double-quoted strings skipped), or -1. */
export function balanced(text, openIdx, open = '(', close = ')') {
  let depth = 0
  for (let k = openIdx; k < text.length; k++) {
    const c = text[k]
    if (c === '"') { k++; while (k < text.length && text[k] !== '"') { if (text[k] === '\\') k++; k++ } continue }
    if (c === open) depth++
    else if (c === close) { depth--; if (depth === 0) return k }
  }
  return -1
}

/** End of the statement starting at idx: `;` at depth 0, an unmatched closer, or (newline mode, Go) a newline not followed by `.`. */
export function chainEnd(text, idx, newline = false) {
  let depth = 0
  for (let k = idx; k < text.length; k++) {
    const c = text[k]
    if (c === '"') { k++; while (k < text.length && text[k] !== '"' && text[k] !== '\n') { if (text[k] === '\\') k++; k++ } continue }
    if (c === '`' && newline) { const j = text.indexOf('`', k + 1); k = j < 0 ? text.length : j; continue }
    if (c === "'") { const m = /^'(?:\\.[^'\n]{0,6}|[^\\'\n])'/.exec(text.slice(k, k + 10)); if (m) k += m[0].length - 1; continue }
    if (c === '(' || c === '[' || c === '{') depth++
    else if (c === ')' || c === ']' || c === '}') { depth--; if (depth < 0) return k }
    else if (c === ';' && depth <= 0) return k
    else if (c === '\n' && depth <= 0 && newline) { const nx = text.slice(k + 1).match(/^\s*(\S)/); if (!nx || nx[1] !== '.') return k }
  }
  return text.length
}

const parenBalance = (l) => { const s = l.replace(/"(?:[^"\\]|\\.)*"/g, '""'); return (s.match(/[(\[]/g) || []).length - (s.match(/[)\]]/g) || []).length }

/** The run of annotation/attribute lines around line idx (0-based): { start, end, text }. ch is '@' (Java/Kotlin) or '[' (C#). */
export function annotationGroup(lines, idx, ch, down = true) {
  const isAnn = (l) => { const t = l.trim(); return t === '' || t.startsWith(ch) || /^(\/\/|\/\*|\*)/.test(t) || /^[)"\]]|^\w+\s*=[^=]/.test(t) && !/[;{}]$/.test(t) }
  let a = idx
  while (a > 0 && isAnn(lines[a - 1])) a--
  while (a < idx && lines[a].trim() === '') a++
  let b = idx
  if (down) {
    let bal = parenBalance(lines[idx])
    while (b + 1 < lines.length && (bal > 0 || lines[b + 1].trim().startsWith(ch))) { b++; bal += parenBalance(lines[b]) }
  }
  return { start: a, end: b, text: lines.slice(a, b + 1).join('\n') }
}

const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
const symList = (s) => [...String(s).replace(/^%i/, '').matchAll(/\w+/g)].map(m => m[0])

// ---------------------------------------------------------------- Java / Kotlin: Spring
const SPRING_VERBS = { Get: 'GET', Post: 'POST', Put: 'PUT', Delete: 'DELETE', Patch: 'PATCH' }
const springPaths = (args) => {
  const m = args.match(/(?:^|[,\s(])(?:value|path)\s*=\s*(\{[^}]*\}|\[[^\]]*\]|"[^"]*")/) || args.match(/^\s*(\{[^}]*\}|\[[^\]]*\]|"[^"]*")/)
  return m ? [...m[1].matchAll(/"([^"]*)"/g)].map(x => x[1]) : []
}
function springAuth(text) {
  const names = [...text.matchAll(/(?<![\w.])@(PreAuthorize|PostAuthorize|Secured|RolesAllowed|PermitAll|DenyAll)\b/g)].map(m => m[1])
  if (!names.length) return null
  const permit = names.includes('PermitAll') || /@PreAuthorize\(\s*"\s*(permitAll\(\)|isAnonymous\(\))/.test(text)
  const role = !permit && /@(Secured|RolesAllowed)\b|hasRole|hasAnyRole|hasAuthority|hasAnyAuthority/.test(text)
  return { permit, role, name: names.find(n => n !== 'PermitAll') || names[0] }
}

/**
 * Spring MVC: @Get/Post/Put/Delete/Patch/RequestMapping on methods; class-level @RequestMapping is the prefix; every path of an
 * array becomes its own entry; @RequestMapping(method = ...) gives the verbs (none = ANY).
 * Auth hints: @PreAuthorize/@PostAuthorize/@Secured/@RolesAllowed/@DenyAll on the method or class (method wins; @PermitAll or
 * PreAuthorize("permitAll()") = explicitly public). SecurityFilterChain matcher rules are NOT read; annotations are inert without
 * @EnableMethodSecurity, which is flagged afterwards as auth_warning. @FeignClient interfaces are clients and are skipped.
 */
export function detectSpring(ctx) {
  const { rel, text, push, flags } = ctx
  if (/@Enable(Global)?MethodSecurity/.test(text)) flags.springMethodSecurity = true
  if (!/@\w*Mapping\b/.test(text)) return
  const { masked, inStr } = prepare(text)
  const lines = masked.split('\n')
  const { lineAt } = lineTools(masked)
  const classes = []
  lines.forEach((l, i) => {
    const m = l.match(/^\s*(?:@\w+(?:\([^)]*\))?\s+)*(?:(?:public|private|protected|abstract|final|open|data|internal|sealed|static)\s+)*(?:class|interface)\s+(\w+)/)
    if (!m) return
    const group = annotationGroup(lines, i, '@', false)
    let prefixes = ['']
    const rm = /(?<![\w.])@RequestMapping\b/.exec(group.text)
    if (rm) {
      const open = group.text.slice(rm.index + rm[0].length).match(/^\s*\(/)
      if (open) { const p = rm.index + rm[0].length + open[0].length - 1; const close = balanced(group.text, p); const paths = springPaths(group.text.slice(p + 1, close < 0 ? undefined : close)); if (paths.length) prefixes = paths }
    }
    classes.push({ line: i, name: m[1], group, prefixes, auth: springAuth(group.text), feign: /@FeignClient\b/.test(group.text) })
  })
  const re = /(?<![\w"'.@])@(Get|Post|Put|Delete|Patch|Request)Mapping\b/g
  for (const m of masked.matchAll(re)) {
    if (inStr(m.index)) continue
    const li = lineAt(m.index) - 1
    if (classes.some(c => li >= c.group.start && li <= c.line)) continue // class-level annotation, used as prefix
    const owner = [...classes].reverse().find(c => c.line < li)
    if (owner && owner.feign) continue
    let args = ''
    const after = m.index + m[0].length
    const open = masked.slice(after).match(/^\s*\(/)
    if (open) { const p = after + open[0].length - 1; const close = balanced(masked, p); args = masked.slice(p + 1, close < 0 ? p + 200 : close) }
    let methods
    if (m[1] === 'Request') {
      const mm = args.match(/method\s*=\s*(\{[^}]*\}|\[[^\]]*\]|[\w.]+)/)
      methods = mm ? [...mm[1].matchAll(/RequestMethod\.(\w+)/g)].map(x => x[1].toUpperCase()) : []
      if (!methods.length) methods = ['ANY']
    } else methods = [SPRING_VERBS[m[1]]]
    const paths = springPaths(args)
    if (!paths.length) paths.push('')
    const group = annotationGroup(lines, li, '@')
    const ma = springAuth(group.text), ca = owner && owner.auth
    let hint
    if (ma) hint = ma.permit ? { auth: false, note: `@PermitAll / permitAll() on method` } : { auth: true, role: ma.role, source: `@${ma.name} on method` }
    else if (ca) hint = ca.permit ? { auth: false, note: `@PermitAll / permitAll() on class` } : { auth: true, role: ca.role, source: `@${ca.name} on class` }
    for (const method of methods) for (const prefix of (owner ? owner.prefixes : [''])) for (const p of paths)
      push({ kind: 'spring-route', method, path: joinPath(p), full_path: joinPath(prefix, p), file: rel, line: li + 1, _gstart: group.start + 1, ...(hint ? { _hint: { ...hint } } : {}) })
    ctx.addStack('jvm'); ctx.addFramework('spring')
  }
}

// ---------------------------------------------------------------- C#: ASP.NET Core
const HTTP_VERBS_CS = 'Get|Post|Put|Delete|Patch|Head|Options'
/**
 * ASP.NET Core MVC controllers: [HttpGet|Post|Put|Delete|Patch("...")], class-level [Route("...")] as the prefix ([controller] and
 * [action] tokens become the lowercased class name without "Controller" / the lowercased method name; a method path starting with
 * / or ~/ ignores the prefix). Minimal APIs: x.MapGet|Post|Put|Delete|Patch("..."), with MapGroup("...") prefixes when the group is
 * assigned to a variable (nested groups chain) or chained inline.
 * Auth hints: [Authorize] on method/class, .RequireAuthorization( on the endpoint or its group, [AllowAnonymous] / .AllowAnonymous()
 * (method wins over class; turns auth off). A FallbackPolicy anywhere in the repo is surfaced as auth_note on routes without a hint.
 */
export function detectAspNet(ctx) {
  const { rel, text, push, flags } = ctx
  if (/FallbackPolicy/.test(text)) flags.aspnetFallbackPolicy = true
  if (!/\[\s*Http(Get|Post|Put|Delete|Patch)\b|\.Map(Get|Post|Put|Delete|Patch)\(/.test(text)) return
  const { masked, inStr } = prepare(text)
  const lines = masked.split('\n')
  const { lineAt } = lineTools(masked)
  const authOf = (t) => {
    const out = { authorize: false, anon: false, role: false }
    for (const m of t.matchAll(/[\[,]\s*(Authorize|AllowAnonymous)(?!\w)(\([^)]*\))?/g)) { if (m[1] === 'Authorize') { out.authorize = true; if (/\b(Roles|Policy)\s*=/.test(m[2] || '')) out.role = true } else out.anon = true }
    return out
  }
  // ----- controllers
  const classes = []
  lines.forEach((l, i) => {
    const m = l.match(/^\s*(?:\[[^\]]*\]\s*)*(?:(?:public|internal|private|protected|sealed|abstract|partial|static)\s+)*class\s+(\w+)/)
    if (!m) return
    const group = annotationGroup(lines, i, '[', false)
    classes.push({ line: i, name: m[1], group, routes: [...group.text.matchAll(/\[\s*Route\(\s*"([^"]*)"\s*\)\s*\]/g)].map(x => x[1]), auth: authOf(group.text) })
  })
  for (const m of masked.matchAll(new RegExp(`(?<![\\w"'.])\\[\\s*Http(${HTTP_VERBS_CS})\\b(?:\\(\\s*(?:"([^"]*)")?[^)]*\\))?(?=\\s*[\\],])`, 'g'))) {
    if (inStr(m.index)) continue
    const li = lineAt(m.index) - 1
    const owner = [...classes].reverse().find(c => c.line < li)
    const group = annotationGroup(lines, li, '[')
    let name = ''
    for (let k = group.end + 1; k < Math.min(lines.length, group.end + 4) && !name; k++) { const sm = lines[k].match(/(\w+)\s*(?:<[^>]*>)?\s*\(/); if (sm) name = sm[1] }
    const own = m[2] !== undefined ? m[2] : ((group.text.match(/\[\s*Route\(\s*"([^"]*)"\s*\)\s*\]/) || [])[1] ?? '')
    const ctl = owner ? owner.name.replace(/Controller$/, '').toLowerCase() : ''
    const tok = (s) => s.replace(/\[controller\]/gi, ctl).replace(/\[action\]/gi, name.toLowerCase())
    const abs = /^(~\/|\/)/.test(own)
    const ownPath = tok(own.replace(/^~/, ''))
    const prefixes = abs || !owner || !owner.routes.length ? [''] : owner.routes.map(tok)
    const ma = authOf(group.text), ca = owner ? owner.auth : { authorize: false, anon: false }
    let hint
    if (ma.anon) hint = { auth: false, note: '[AllowAnonymous] on action' }
    else if (ma.authorize) hint = { auth: true, role: ma.role, source: '[Authorize] on action' }
    else if (ca.anon) hint = { auth: false, note: '[AllowAnonymous] on class' }
    else if (ca.authorize) hint = { auth: true, role: ca.role, source: '[Authorize] on class' }
    for (const prefix of prefixes)
      push({ kind: 'aspnet-route', method: m[1].toUpperCase(), path: joinPath(ownPath), full_path: joinPath(prefix, ownPath), file: rel, line: li + 1, _gstart: group.start + 1, ...(hint ? { _hint: { ...hint } } : {}) })
    ctx.addStack('dotnet'); ctx.addFramework('aspnet')
  }
  // ----- minimal APIs
  const groups = new Map() // var -> { parent, prefix, auth }
  for (const m of masked.matchAll(/\b(\w+)\s*=\s*(\w+)\s*\.MapGroup\(\s*"([^"]*)"\s*\)/g)) {
    const stmt = masked.slice(m.index, chainEnd(masked, m.index))
    groups.set(m[1], { parent: m[2], prefix: m[3], auth: /\.RequireAuthorization\(/.test(stmt) })
  }
  for (const m of masked.matchAll(/\b(\w+)\s*\.RequireAuthorization\(/g)) if (groups.has(m[1])) groups.get(m[1]).auth = true
  const groupInfo = (v, seen = new Set()) => {
    const g = groups.get(v)
    if (!g || seen.has(v)) return { parts: [], auth: false }
    seen.add(v)
    const up = groupInfo(g.parent, seen)
    return { parts: [...up.parts, g.prefix], auth: up.auth || g.auth }
  }
  const minimal = (idx, verb, p, parts, groupAuth) => {
    const stmt = masked.slice(idx, chainEnd(masked, idx))
    let hint
    if (/\.AllowAnonymous\(|\[\s*AllowAnonymous\b/.test(stmt)) hint = { auth: false, note: 'AllowAnonymous on endpoint' }
    else if (/\.RequireAuthorization\(|\[\s*Authorize\b/.test(stmt)) hint = { auth: true, source: 'RequireAuthorization on endpoint' }
    else if (groupAuth) hint = { auth: true, source: 'RequireAuthorization on MapGroup' }
    push({ kind: 'aspnet-route', method: verb.toUpperCase(), path: joinPath(p), full_path: joinPath(...parts, p), file: rel, line: lineAt(idx), ...(hint ? { _hint: hint } : {}) })
    ctx.addStack('dotnet'); ctx.addFramework('aspnet')
  }
  for (const m of masked.matchAll(/(?<![\w"'.])(\w+)\s*\.Map(Get|Post|Put|Delete|Patch)\(\s*"([^"]*)"/g)) {
    if (inStr(m.index)) continue
    const gi = groupInfo(m[1])
    minimal(m.index, m[2], m[3], gi.parts, gi.auth)
  }
  for (const m of masked.matchAll(/\.MapGroup\(\s*"([^"]*)"\s*\)(?:\s*\.\w+\([^)]*\))*\s*\.Map(Get|Post|Put|Delete|Patch)\(\s*"([^"]*)"/g)) {
    const stmt = masked.slice(m.index, chainEnd(masked, m.index))
    minimal(m.index, m[2], m[3], [m[1]], /\.RequireAuthorization\(/.test(stmt))
  }
}

// ---------------------------------------------------------------- Ruby: Rails config/routes.rb
const pluralize = (s) => /s$/.test(s) ? s : /[^aeiou]y$/.test(s) ? s.slice(0, -1) + 'ies' : s + 's'
const singularize = (s) => /sses$/.test(s) ? s.slice(0, -2) : /ies$/.test(s) ? s.slice(0, -3) + 'y' : /s$/.test(s) && !/ss$/.test(s) ? s.slice(0, -1) : s
const AUTH_FILTER = /^(authenticate_\w+!?|require_(?!authenticity)\w+|authorize_\w+!?|doorkeeper_authorize!|verify_(?!authenticity_token)\w+)$/

/**
 * Rails routes (config/routes.rb and config/routes/*.rb): verb routes (quoted or symbol form, `to:`/`=>`/`on:`), match ... via:,
 * resources (7 REST actions) and resource (6, singular) with only:/except: read from the same line, namespace/scope prefixes and
 * nested resources (/a/:a_id/b) tracked with do/end depth, member/collection blocks, root. `config.api_only = true` drops new/edit.
 * Auth hints: the mapped controller (app/controllers/<module>/<name>_controller.rb) is read: `before_action :authenticate_*|require_*|
 * authorize_*|verify_*` (also inherited from ApplicationController) gives auth to its actions unless a matching skip_before_action
 * applies to that action (only:/except: honoured; filters with if:/unless: are ignored). A Devise `authenticate :user do` block in
 * routes.rb also gives auth. Limits: resource names are singularised/pluralised naively, shallow/concerns/constraints/mount are not
 * modelled, custom controller base classes other than ApplicationController are not followed.
 */
export function detectRails(ctx) {
  const { rel, text, push, files, read } = ctx
  if (!/(^|\/)config\/routes(\.rb|\/.+\.rb)$/.test(rel)) return
  const base = rel.slice(0, rel.search(/config\/routes/))
  const { masked, inStr } = prepare(text, { line: '#', block: false, sq: 'string' })
  const lines = masked.split('\n')
  const apiOnly = files.some(f => /(^|\/)config\/application\.rb$/.test(f) && /config\.api_only\s*=\s*true/.test(read(f)))
  const fileSet = new Set(files)
  const cache = new Map()
  const optList = (s, key) => { const m = s.match(new RegExp(`(?::${key}\\s*=>|\\b${key}:)\\s*(\\[[^\\]]*\\]|%i\\[[^\\]]*\\]|:\\w+)`)); return m ? symList(m[1]) : null }
  const filterLine = (re, l) => { const m = l.match(re); if (!m) return null; const rest = m[2] || ''; return { names: [...m[1].matchAll(/:(\w+[!?]?)/g)].map(x => x[1]), only: optList(rest, 'only'), except: optList(rest, 'except'), conditional: /\b(if|unless):/.test(rest) } }
  const ctrlData = (file, depth = 0) => {
    if (cache.has(file)) return cache.get(file)
    let d = null
    if (fileSet.has(file)) {
      const src = maskComments(read(file), { line: '#', block: false, sq: 'string' })
      d = { befores: [], skips: [] }
      for (const l of src.split('\n')) {
        const b = filterLine(/^\s*before_(?:action|filter)\s+((?::\w+[!?]?\s*,\s*)*:\w+[!?]?)(.*)$/, l)
        if (b) for (const name of b.names) d.befores.push({ ...b, name })
        const s = filterLine(/^\s*skip_(?:before|around|after)_(?:action|filter)\s+((?::\w+[!?]?\s*,\s*)*:\w+[!?]?)(.*)$/, l)
        if (s) d.skips.push(s)
      }
      const parent = (src.match(/^\s*class\s+[\w:]+\s*<\s*([\w:]+)/m) || [])[1]
      if (parent === 'ApplicationController' && depth === 0 && !file.endsWith('application_controller.rb')) {
        const up = ctrlData(`${base}app/controllers/application_controller.rb`, 1)
        if (up) { d.befores = [...up.befores, ...d.befores]; d.skips = [...up.skips, ...d.skips] }
      }
    }
    cache.set(file, d)
    return d
  }
  const applies = (f, act) => (!f.only || f.only.includes(act)) && (!f.except || !f.except.includes(act))
  const ctrlAuth = (controller, action) => {
    if (!controller || !action) return null
    const file = `${base}app/controllers/${controller}_controller.rb`
    const d = ctrlData(file)
    if (!d) return null
    const active = d.befores.filter(b => !b.conditional && AUTH_FILTER.test(b.name) && applies(b, action))
    const live = active.find(b => !d.skips.some(s => s.names.includes(b.name) && applies(s, action)))
    if (live) return { auth: true, source: `before_action :${live.name} in ${file}` }
    if (active.length) return { auth: false, note: `skip_before_action :${active[0].name} applies to ${action} in ${file}` }
    return { auth: null }
  }
  const addSeg = (prefix, seg) => seg ? prefix + '/' + String(seg).replace(/^\/+|\/+$/g, '') : prefix
  const modJoin = (a, b) => [a, b].filter(Boolean).join('/')
  const strOpt = (s, key) => (s.match(new RegExp(`\\b${key}:\\s*(?::|['"])([\\w/]+)`)) || [])[1]
  const root = { prefix: '', module: '', res: null, auth: false, controller: null }
  const stack = []
  const cur = () => stack.length ? stack[stack.length - 1] : root
  const emit = (line, method, path, controllerPath, action, frame) => {
    let hint
    if (frame.auth) hint = { auth: true, source: 'routes.rb authenticate block' }
    else { const a = ctrlAuth(controllerPath, action); if (a && a.auth === true) hint = a; else if (a && a.auth === false) hint = a }
    const p = joinPath(path)
    push({ kind: 'rails-route', method, path: p, full_path: p, view: controllerPath ? `${controllerPath}#${action}` : undefined, file: rel, line, _single: true, ...(hint ? { _hint: hint } : {}) })
    ctx.addStack('ruby'); ctx.addFramework('rails')
  }
  for (let i = 0; i < lines.length; i++) {
    const t = lines[i].trim()
    if (!t) continue
    if (/^end\b/.test(t)) { stack.pop(); continue }
    const opener = /\bdo(\s*\|[^|]*\|)?\s*$/.test(t)
    const blockKw = !opener && /^(if|unless|case|begin|while|until)\b/.test(t)
    const c = cur()
    let frame = null, m
    if ((m = t.match(/^(namespace|scope)\b\s*\(?\s*(.*)$/))) {
      const rest = m[2]
      let path = '', mod = ''
      const first = rest.match(/^(?:['"]([^'"]*)['"]|:(\w+))/)
      if (first) { path = first[1] ?? first[2] }
      const po = rest.match(/\bpath:\s*['"]([^'"]*)['"]/); if (po) path = po[1]
      if (m[1] === 'namespace') mod = path
      const mo = strOpt(rest, 'module'); if (mo) mod = mo
      frame = { ...c, type: 'scope', prefix: addSeg(c.prefix, path), module: modJoin(c.module, mod), controller: strOpt(rest, 'controller') || c.controller }
    } else if ((m = t.match(/^(resources|resource)\s+((?::\w+\s*,\s*)*:\w+)(.*)$/))) {
      const singular = m[1] === 'resource'
      const rest = m[3]
      const only = optList(rest, 'only'), except = optList(rest, 'except')
      const pathOpt = (rest.match(/\bpath:\s*(?:['"]([^'"]*)['"]|:(\w+))/) || [])
      const ctrlOpt = strOpt(rest, 'controller'), modOpt = strOpt(rest, 'module')
      let firstRes = null
      for (const name of [...m[2].matchAll(/:(\w+)/g)].map(x => x[1])) {
        const seg = pathOpt[1] ?? pathOpt[2] ?? name
        const controller = modJoin(modJoin(c.module, modOpt), ctrlOpt || (singular ? pluralize(name) : name))
        const collection = addSeg(c.prefix, seg)
        const member = singular ? collection : collection + '/:id'
        const nested = singular ? collection : `${collection}/:${singularize(name)}_id`
        const res = { name, controller, collection, member, nested }
        firstRes = firstRes || res
        let acts = singular
          ? [['new', 'GET', collection + '/new'], ['edit', 'GET', collection + '/edit'], ['show', 'GET', collection], ['update', 'PATCH|PUT', collection], ['destroy', 'DELETE', collection], ['create', 'POST', collection]]
          : [['index', 'GET', collection], ['create', 'POST', collection], ['new', 'GET', collection + '/new'], ['edit', 'GET', member + '/edit'], ['show', 'GET', member], ['update', 'PATCH|PUT', member], ['destroy', 'DELETE', member]]
        if (only) acts = acts.filter(a => only.includes(a[0]))
        if (except) acts = acts.filter(a => !except.includes(a[0]))
        if (apiOnly) acts = acts.filter(a => a[0] !== 'new' && a[0] !== 'edit')
        for (const [act, method, path] of acts) emit(i + 1, method, path, controller, act, c)
      }
      if (firstRes) frame = { ...c, type: 'resource', prefix: firstRes.nested, res: firstRes }
    } else if ((m = t.match(/^(member|collection)\s+do\b/))) {
      frame = c.res ? { ...c, type: m[1], prefix: m[1] === 'member' ? c.res.member : c.res.collection } : { ...c }
    } else if ((m = t.match(/^root\s+(?::?to\s*(?:=>|:)\s*)?['"]([^'"]+)['"]/))) {
      const [ctl, act] = m[1].split('#')
      emit(i + 1, 'GET', c.prefix || '/', ctl && act ? modJoin(c.module, ctl) : null, act, c)
    } else if ((m = t.match(/^match\s+['"]([^'"]+)['"](.*)$/))) {
      const rest = m[2]
      const via = rest.match(/\bvia:\s*(?::all|:(\w+)|\[([^\]]*)\])/)
      const methods = via && (via[1] || via[2]) ? symList(via[1] || via[2]).map(x => x.toUpperCase()).join('|') : 'ANY'
      const to = rest.match(/(?:\bto:|=>)\s*['"]([\w/]+)#(\w+)['"]/)
      emit(i + 1, methods, joinPath(c.prefix, m[1].replace(/^\//, '')), to ? modJoin(c.module, to[1]) : null, to && to[2], c)
    } else if ((m = t.match(/^(get|post|put|patch|delete)\b\s*\(?\s*(?:['"]([^'"]*)['"]|:(\w+))(.*)$/))) {
      const rest = m[4], sym = m[3]
      const on = (rest.match(/\bon:\s*:?(\w+)/) || [])[1]
      const to = rest.match(/(?:\bto:|=>)\s*['"]([\w/]+)#(\w+)['"]/)
      const baseP = on === 'member' && c.res ? c.res.member : on === 'collection' && c.res ? c.res.collection : c.prefix
      const raw = (m[2] ?? sym).replace(/^\//, '')
      let ctl = null, act = null
      if (to) { ctl = modJoin(c.module, to[1]); act = to[2] }
      else {
        const co = strOpt(rest, 'controller'), ao = strOpt(rest, 'action')
        ctl = co ? modJoin(c.module, co) : c.controller ? modJoin(c.module, c.controller) : (sym || on || ['member', 'collection'].includes(c.type)) && c.res ? c.res.controller : null
        act = ao || (sym ? sym : raw.split('/').pop())
      }
      emit(i + 1, m[1].toUpperCase(), joinPath(baseP, raw), ctl, act, c)
    } else if (opener && /^authenticate\b/.test(t)) {
      frame = { ...c, type: 'auth', auth: true }
    }
    if (opener) stack.push(frame || { ...c })
    else if (blockKw) stack.push({ ...c })
  }
}

// ---------------------------------------------------------------- Rust: axum / actix-web / rocket
const RUST_EXTRACTOR = /(?:\w+|\))\s*:\s*(?:Extension<\s*)?(?:Auth\w*|\w*Claims|CurrentUser|\w*Principal|\w*Authenticated\w*)\b/
const RUST_AUTHISH = /auth|jwt|bearer|session|login|guard/i
const RUST_VERBS = 'get|post|put|delete|patch|head|options'

/** Top-level `name(args)` calls of a string, e.g. `get(h).post(h2)` -> [{name:'get', args:'h'}, ...] (last `::` segment of name). */
function topLevelCalls(s) {
  const out = []
  let depth = 0
  for (let k = 0; k < s.length; k++) {
    const c = s[k]
    if (c === '"') { k++; while (k < s.length && s[k] !== '"') { if (s[k] === '\\') k++; k++ } continue }
    if ('([{'.includes(c)) { depth++; continue }
    if (')]}'.includes(c)) { depth--; continue }
    if (depth === 0 && /[A-Za-z_]/.test(c) && !/[\w:]/.test(s[k - 1] || ' ')) {
      const m = /^([\w:]+)\s*\(/.exec(s.slice(k))
      if (m) { const open = k + m[0].length - 1; const close = balanced(s, open); out.push({ name: m[1].split('::').pop(), args: s.slice(open + 1, close < 0 ? undefined : close) }); k = close < 0 ? s.length : close }
      else { const w = /^[\w:]+/.exec(s.slice(k)); k += w[0].length - 1 }
    }
  }
  return out
}

/**
 * Rust: axum `.route("/p", get(h).post(h2))` (one entry per verb), `.nest("/p", ...)` prefix; actix-web `#[get("/p")]` attribute
 * macros (also rocket), `web::resource("/p").route(web::get()...)`, `.route("/p", web::get().to(h))`, with `web::scope("/p")` prefix
 * for routes in the same chain (continuation lines indented deeper than the scope line); rocket/actix attribute routes get no scope
 * prefix because the handler fn is registered elsewhere.
 * Auth hints: an auth-ish `.layer(`/`.route_layer(` covers the axum routes earlier in the same chain; `.wrap(` with an auth-ish name
 * covers the enclosing scope (or the whole file when not inside one); a handler parameter typed AuthUser/Claims/CurrentUser/Principal
 * (found by looking the handler fn up in the same file) gives auth. Extractor names are matched by naming convention only.
 */
export function detectRust(ctx) {
  const { rel, text, push } = ctx
  if (!/#\[(get|post|put|delete|patch|head|options)\(|\.route\(|web::resource\(/.test(text)) return
  const { masked, inStr } = prepare(text)
  const lines = masked.split('\n')
  const { starts, lineAt } = lineTools(masked)
  const indent = (i) => lines[i].length - lines[i].trimStart().length
  const fw = /\baxum\b/.test(masked) ? 'axum' : /actix[_-]web/.test(masked) ? 'actix-web' : /\brocket\b/.test(masked) ? 'rocket' : null
  const sigOf = (name) => { const m = new RegExp(`\\bfn\\s+${esc(name)}\\s*(?:<[^>]*>)?\\s*\\(([\\s\\S]*?)\\)\\s*(?:->|\\{|where)`).exec(masked); return m ? m[1] : null }
  const spans = []
  for (const m of masked.matchAll(/\bweb::scope\(\s*"([^"]*)"\s*\)/g)) {
    const li = lineAt(m.index) - 1
    let e = li
    while (e + 1 < lines.length && /^\s*\./.test(lines[e + 1]) && indent(e + 1) > indent(li)) e++
    spans.push({ start: m.index, end: starts[e + 1] ?? masked.length, prefix: m[1] })
  }
  for (const m of masked.matchAll(/\.nest\(\s*"([^"]*)"\s*,/g)) {
    const open = masked.indexOf('(', m.index), close = balanced(masked, open)
    spans.push({ start: m.index, end: close < 0 ? masked.length : close, prefix: m[1] })
  }
  const prefixAt = (idx) => spans.filter(s => s.start < idx && idx < s.end).sort((a, b) => a.start - b.start).map(s => s.prefix)
  const found = [] // { idx, method, own, handler, kind }
  for (const m of masked.matchAll(new RegExp(`(?<![\\w"'.])#\\[(${RUST_VERBS})\\(\\s*(?:path\\s*=\\s*)?"([^"]+)"`, 'g'))) {
    if (inStr(m.index)) continue
    const fn = masked.slice(m.index, m.index + 800).match(/\bfn\s+(\w+)\s*(?:<[^>]*>)?\s*\(([\s\S]*?)\)\s*(?:->|\{|where)/)
    found.push({ idx: m.index, method: m[1].toUpperCase(), own: m[2], sig: fn ? fn[2] : null, attr: true })
  }
  for (const m of masked.matchAll(/\.route\(\s*"([^"]+)"\s*,/g)) {
    if (inStr(m.index)) continue
    const open = masked.indexOf('(', m.index), close = balanced(masked, open)
    if (close < 0) continue
    const args = masked.slice(m.index + m[0].length, close)
    const am = /^\s*web::(get|post|put|delete|patch|head|options)\(\)(?:[\s\S]*?\.to\(\s*([\w:]+))?/.exec(args)
    if (am) { found.push({ idx: m.index, method: am[1].toUpperCase(), own: m[1], sig: am[2] ? sigOf(am[2].split('::').pop()) : null, actix: true }); continue }
    if (/\bweb::/.test(args)) continue
    for (const c of topLevelCalls(args)) {
      if (!new RegExp(`^(${RUST_VERBS}|any)$`).test(c.name)) continue
      const h = (c.args.match(/^\s*([\w:]+)\s*$/) || [])[1]
      found.push({ idx: m.index, method: c.name === 'any' ? 'ANY' : c.name.toUpperCase(), own: m[1], sig: h ? sigOf(h.split('::').pop()) : null, axum: true })
    }
  }
  for (const m of masked.matchAll(/\bweb::resource\(\s*"([^"]+)"\s*\)/g)) {
    if (inStr(m.index)) continue
    const li = lineAt(m.index) - 1
    let e = li
    while (e + 1 < lines.length && /^\s*\./.test(lines[e + 1]) && indent(e + 1) > indent(li)) e++
    let chain = masked.slice(m.index + m[0].length, starts[e + 1] ?? masked.length)
    const cut = chain.search(/\bweb::(resource|scope)\(/); if (cut >= 0) chain = chain.slice(0, cut)
    const verbs = [...chain.matchAll(new RegExp(`\\.route\\(\\s*web::(${RUST_VERBS})\\(\\)(?:[\\s\\S]*?\\.to\\(\\s*([\\w:]+))?`, 'g'))]
    const sigFor = (h) => (h ? sigOf(h.split('::').pop()) : null)
    if (verbs.length) for (const v of verbs) found.push({ idx: m.index, method: v[1].toUpperCase(), own: m[1], sig: sigFor(v[2]), actix: true })
    else { const to = chain.match(/\.to\(\s*([\w:]+)/); found.push({ idx: m.index, method: 'ANY', own: m[1], sig: sigFor(to && to[1]), actix: true }) }
  }
  if (!found.length) return
  // auth layers
  const layers = []
  for (const m of masked.matchAll(/\.(route_layer|layer|wrap|wrap_fn)\(/g)) {
    const open = m.index + m[0].length - 1, close = balanced(masked, open)
    if (close < 0 || !RUST_AUTHISH.test(masked.slice(open + 1, Math.min(close, open + 200)))) continue
    layers.push({ idx: m.index, kind: m[1], name: masked.slice(open + 1, close).trim().slice(0, 60), line: lineAt(m.index) })
  }
  for (const f of found) {
    let hint
    if (f.sig && RUST_EXTRACTOR.test(f.sig)) hint = { auth: true, source: `handler extractor (${(f.sig.match(RUST_EXTRACTOR) || [''])[0].replace(/\s+/g, ' ')})` }
    if (!hint) for (const l of layers) {
      if (l.kind === 'wrap' || l.kind === 'wrap_fn') {
        const sp = spans.filter(s => s.start < l.idx && l.idx < s.end).sort((a, b) => b.start - a.start)[0]
        if (!sp || (sp.start < f.idx && f.idx < sp.end)) { hint = { auth: true, source: `${l.kind}(${l.name}) at line ${l.line}` }; break }
      } else if (f.axum) {
        let j = l.line - 1
        while (j > 0 && /^\s*\./.test(lines[j])) j--
        let depth = 0, enclosing = -1 // a layer inside `.nest("/x", Router::new()....layer(..))` covers only that inner router
        for (let k = l.idx - 1; k >= 0 && enclosing < 0; k--) { if (masked[k] === ')') depth++; else if (masked[k] === '(') { if (depth === 0) enclosing = k; else depth-- } }
        if (Math.max(starts[j], enclosing) <= f.idx && f.idx < l.idx) { hint = { auth: true, source: `${l.kind}(${l.name}) at line ${l.line}` }; break }
      }
    }
    const parts = f.attr ? [] : prefixAt(f.idx)
    const frame = f.axum ? 'axum' : f.actix ? 'actix-web' : fw
    push({ kind: 'rust-route', method: f.method, path: joinPath(f.own), full_path: joinPath(...parts, f.own), file: rel, line: lineAt(f.idx), ...(hint ? { _hint: hint } : {}) })
    ctx.addStack('rust'); if (frame) ctx.addFramework(frame)
  }
}

// ---------------------------------------------------------------- Go: net/http, chi, gorilla, gin, echo, fiber
const GO_NOT_ROUTER = new Set(['http', 'client', 'cli', 'httpClient', 'resty', 'req', 'cache', 'rdb', 'redis', 'viper', 'session', 'sess', 'store', 'ctx', 'c', 'headers', 'header', 'Header', 'params', 'query'])
/**
 * Go: `HandleFunc/Handle("/p" | "GET /p")` (Go 1.22 method patterns; gorilla `.Methods("GET","POST")` one entry per verb, `.Path("/p")`
 * chains), chi/fiber `r.Get("/p")`, gin/echo `r.GET("/p")` / `.Any`. Paths must start with "/" (so `cache.Get("session:1")` is not a
 * route; GET-style uppercase verbs also accept an empty path inside groups). Prefixes: `g := r.Group("/x")` / gorilla
 * `PathPrefix("/x").Subrouter()` variables (chained), chi `r.Route("/x", func(r chi.Router) {...})` closures.
 * Auth hint: an auth-ish `.Use(...)` (Auth/JWT/Verifier names) earlier in the same block on the same router variable (or one of its
 * parents), or an auth-ish middleware argument to `.Group("/x", mw)`. Route constants, `Mount` and multi-line registrations are missed.
 */
export function detectGo(ctx) {
  const { rel, text, push } = ctx
  if (!/\.(HandleFunc|Handle|Get|Post|Put|Delete|Patch|Head|Options|All|GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|Any|Path)\(/.test(text)) return
  const { masked, inStr } = prepare(text, { sq: 'char', bt: true })
  const { lineAt } = lineTools(masked)
  const AUTHISH = /auth|jwt|requireuser|verifier/i
  const groups = new Map()
  for (const m of masked.matchAll(/\b(\w+)\s*(?::=|=)\s*(\w+)\.Group\(\s*"([^"]*)"([^)]*)\)/g)) groups.set(m[1], { parent: m[2], prefix: m[3], auth: AUTHISH.test(m[4]) })
  for (const m of masked.matchAll(/\b(\w+)\s*(?::=|=)\s*(\w+)\.PathPrefix\(\s*"([^"]*)"\s*\)\s*\.Subrouter\(\)/g)) groups.set(m[1], { parent: m[2], prefix: m[3], auth: false })
  const chainOf = (v) => { const out = []; const seen = new Set(); let x = v; while (x && !seen.has(x)) { seen.add(x); out.push(x); x = groups.has(x) ? groups.get(x).parent : null } return out }
  const partsOf = (v) => chainOf(v).reverse().filter(x => groups.has(x)).map(x => groups.get(x).prefix)
  const blocks = []
  for (const m of masked.matchAll(/\.Route\(\s*"([^"]*)"\s*,\s*func\s*\(/g)) {
    const op = m.index + m[0].length - 1, cp = balanced(masked, op); if (cp < 0) continue
    const ob = masked.indexOf('{', cp); if (ob < 0) continue
    const eb = balanced(masked, ob, '{', '}')
    blocks.push({ start: ob, end: eb < 0 ? masked.length : eb, prefix: m[1] })
  }
  for (const m of masked.matchAll(/\.Group\(\s*func\s*\(/g)) {
    const op = m.index + m[0].length - 1, cp = balanced(masked, op); if (cp < 0) continue
    const ob = masked.indexOf('{', cp); if (ob < 0) continue
    const eb = balanced(masked, ob, '{', '}')
    blocks.push({ start: ob, end: eb < 0 ? masked.length : eb, prefix: '' })
  }
  const blockParts = (idx) => blocks.filter(b => b.start < idx && idx < b.end).sort((a, b) => a.start - b.start).map(b => b.prefix)
  const enclosingEnd = (idx) => {
    let depth = 0
    for (let k = idx - 1; k >= 0; k--) { const c = masked[k]; if (c === '}') depth++; else if (c === '{') { if (depth === 0) { const e = balanced(masked, k, '{', '}'); return e < 0 ? masked.length : e } depth-- } }
    return masked.length
  }
  const guards = []
  for (const m of masked.matchAll(/\b(\w+)\.Use\(\s*([^)]*)/g)) if (AUTHISH.test(m[2].split(',')[0])) guards.push({ recv: m[1], idx: m.index, end: enclosingEnd(m.index), line: lineAt(m.index), arg: m[2].split(',')[0].trim().slice(0, 50) })
  const routes = []
  const methodsOf = (chain) => { const mm = chain.match(/\.Methods\(([^)]*)\)/); return mm ? [...mm[1].matchAll(/"(\w+)"/g)].map(x => x[1].toUpperCase()) : [] }
  for (const m of masked.matchAll(/(?:\b(\w+))?\.(HandleFunc|Handle)\(\s*"(?:(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+)?(\/[^"]*)"/g)) {
    const chain = masked.slice(m.index, chainEnd(masked, m.index, true))
    const ms = m[3] ? [m[3]] : methodsOf(chain)
    routes.push({ idx: m.index, recv: m[1], methods: ms.length ? ms : ['ANY'], path: m[4] })
  }
  for (const m of masked.matchAll(/(?:\b(\w+))?\.Path\(\s*"(\/[^"]*)"\s*\)/g)) {
    const chain = masked.slice(m.index, chainEnd(masked, m.index, true))
    if (!/\.(Methods|Handler|HandlerFunc)\(/.test(chain)) continue
    const ms = methodsOf(chain)
    routes.push({ idx: m.index, recv: m[1], methods: ms.length ? ms : ['ANY'], path: m[2] })
  }
  for (const m of masked.matchAll(/\b(\w+)\.(Get|Post|Put|Delete|Patch|Head|Options|All)\(\s*"(\/[^"]*)"/g)) {
    if (GO_NOT_ROUTER.has(m[1])) continue
    routes.push({ idx: m.index, recv: m[1], methods: [m[2] === 'All' ? 'ANY' : m[2].toUpperCase()], path: m[3] })
  }
  for (const m of masked.matchAll(/\b(\w+)\.(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|Any)\(\s*"(\/[^"]*|)"/g)) {
    if (GO_NOT_ROUTER.has(m[1])) continue
    routes.push({ idx: m.index, recv: m[1], methods: [m[2] === 'Any' ? 'ANY' : m[2]], path: m[3] })
  }
  if (!routes.length) return
  for (const r of routes.filter(x => !inStr(x.idx))) {
    const chain = chainOf(r.recv)
    const g = guards.find(x => x.idx < r.idx && r.idx < x.end && chain.includes(x.recv))
    const ga = chain.find(v => groups.has(v) && groups.get(v).auth)
    let hint
    if (g) hint = { auth: true, source: `${g.recv}.Use(${g.arg}) at line ${g.line}` }
    else if (ga) hint = { auth: true, source: `Group("${groups.get(ga).prefix}") middleware` }
    const parts = [...blockParts(r.idx), ...partsOf(r.recv)]
    for (const method of r.methods)
      push({ kind: 'go-route', method, path: r.path, full_path: joinPath(...parts, r.path), file: rel, line: lineAt(r.idx), ...(hint ? { _hint: { ...hint } } : {}) })
    ctx.addStack('go')
  }
  for (const [re, fw] of [[/go-chi\/chi/, 'chi'], [/gofiber\/fiber/, 'fiber'], [/gin-gonic\/gin/, 'gin'], [/labstack\/echo/, 'echo'], [/gorilla\/mux/, 'gorilla-mux']]) if (re.test(masked)) ctx.addFramework(fw)
}

// ---------------------------------------------------------------- Electron IPC
/**
 * Electron main process: ipcMain.handle|handleOnce|on|once('channel', ...) -> method IPC, path ipc:<channel> (kind electron-ipc). These are
 * reachable from the renderer (a compromised page can invoke every one). Channel constants (`ipcMain.handle(Channels.OPEN, ...)`) become
 * ipc:Channels.OPEN. ipcRenderer calls are not entry points. state_changing stays false: the script cannot tell what a handler does.
 */
export function detectElectronIpc(ctx) {
  const { rel, text, push } = ctx
  if (!/\bipcMain\b/.test(text)) return
  const { masked, inStr } = prepare(text, { sq: 'string', bt: true })
  const { lineAt } = lineTools(masked)
  for (const m of masked.matchAll(/(?<![\w$.])ipcMain\.(handle|handleOnce|on|once)\(\s*(?:(['"`])([^'"`]+)\2|([A-Za-z_$][\w$.[\]]*)\s*,)/g)) {
    if (inStr(m.index)) continue
    const channel = m[3] ?? m[4]
    push({ kind: 'electron-ipc', method: 'IPC', path: `ipc:${channel}`, full_path: `ipc:${channel}`, ipc_api: m[1], file: rel, line: lineAt(m.index) })
    ctx.addFramework('electron')
  }
}
