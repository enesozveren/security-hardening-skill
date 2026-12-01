#!/usr/bin/env node
// Agent SOC · Claude Code hook
// Turns Claude Code hook payloads (stdin JSON) into small SOC events and posts them to the
// local collector. It must never slow down or break the agent: it exits 0 on every path,
// waits at most ~300 ms, and sends only short, redacted summaries — never file contents.
//
// Register it for SessionStart, UserPromptSubmit, PreToolUse, PostToolUse, PostToolUseFailure,
// PermissionRequest, SubagentStart, SubagentStop and Stop
// (see README). Override the collector address with AGENT_SOC_URL.

const URL_BASE = process.env.AGENT_SOC_URL || 'http://127.0.0.1:4317'
const MAX = 140

const SECRET_PATTERNS = [
  /\b(sk|rk)_(live|test)_[0-9a-zA-Z]{8,}/g,
  /\bsk-(proj-|ant-)?[A-Za-z0-9_-]{16,}/g,
  /\bgh[pousr]_[A-Za-z0-9]{20,}/g,
  /\bxox[baprs]-[A-Za-z0-9-]{10,}/g,
  /\bAKIA[0-9A-Z]{16}\b/g,
  /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g,
  /(:\/\/[^:\s/@]+:)[^@\s]+@/g,
  /((?:password|passwd|secret|token|api[_-]?key)\s*[=:]\s*)\S+/gi,
]

function clean(text) {
  if (text == null) return undefined
  let s = String(text).replace(/\s+/g, ' ').trim()
  for (const re of SECRET_PATTERNS) s = s.replace(re, (m, a) => (typeof a === 'string' && m.startsWith(a) ? `${a}•••` : '•••'))
  return s.length > MAX ? `${s.slice(0, MAX - 1)}…` : s
}

function shortPath(p, cwd) {
  if (!p) return undefined
  let s = String(p).replace(/\\/g, '/')
  const base = cwd ? String(cwd).replace(/\\/g, '/') : ''
  if (base && s.toLowerCase().startsWith(base.toLowerCase())) s = s.slice(base.length).replace(/^\//, '')
  return clean(s)
}

const VERIFY = /\b(test|pytest|vitest|jest|mocha|node --test|node --check|py_compile|tsc|eslint|ruff|mypy|lint|phpunit|go test|cargo test|validate-report)\b/i

function toEvent(input) {
  const agent = String(input.agent_id || input.session_id || 'agent')
  const label = clean(input.agent_type || input.subagent_type || (input.agent_id ? 'sub-agent' : 'main'))
  const cwd = input.cwd
  const base = { t: Date.now(), agent, label }
  const name = input.hook_event_name
  const tool = input.tool_name
  const ti = input.tool_input || {}

  if (name === 'SessionStart') return { ...base, kind: 'session_start', detail: clean(`session in ${String(cwd || '').split(/[\\/]/).pop() || 'project'}`) }
  if (name === 'UserPromptSubmit') {
    // background sub-agent results come back to the main agent as a prompt; they are not a person typing
    const text = String(input.prompt || '')
    if (text.trimStart().startsWith('<task-notification>')) return { ...base, kind: 'prompt', detail: 'received a sub-agent result' }
    return { ...base, kind: 'prompt', detail: clean(text) }
  }
  // Failed tool calls arrive as their own event. The error text is not forwarded, only that it failed.
  if (name === 'PostToolUseFailure') {
    const p = ti.file_path || ti.path
    return { ...base, kind: 'fail', target: p ? shortPath(p, cwd) : clean(ti.description || ti.command || ti.pattern || tool), detail: clean(input.is_interrupt ? `${tool} interrupted` : `${tool} failed`) }
  }
  // The agent is blocked until a person approves this tool call.
  if (name === 'PermissionRequest') return { ...base, kind: 'waiting', target: clean(ti.description || ti.command || ti.file_path || tool), detail: clean(`${tool} needs approval`) }
  if (name === 'SubagentStart') return { ...base, kind: 'session_start', detail: clean(`${input.agent_type || 'sub-agent'} started`) }
  if (name === 'Stop' || name === 'SubagentStop') return { ...base, kind: 'done', detail: name === 'SubagentStop' ? 'sub-agent finished' : 'turn finished' }

  if (name === 'PostToolUse') {
    // Only post-tool events that carry new information: a findings.json write lets the collector
    // turn the skill's validated findings into finding events.
    const path = ti.file_path || ti.path
    if ((tool === 'Write' || tool === 'Edit') && path && /findings\.json$/i.test(String(path))) {
      return { ...base, kind: 'edit', target: shortPath(path, cwd), detail: 'findings recorded', findingsFile: String(path) }
    }
    return null
  }
  if (name !== 'PreToolUse') return null

  switch (tool) {
    case 'Read':
      return { ...base, kind: 'read', target: shortPath(ti.file_path, cwd) }
    case 'Grep':
      return { ...base, kind: 'search', target: clean(ti.pattern), detail: shortPath(ti.path || ti.glob, cwd) }
    case 'Glob':
      return { ...base, kind: 'search', target: clean(ti.pattern) }
    case 'Bash':
    case 'PowerShell': {
      const cmd = String(ti.command || '')
      return { ...base, kind: VERIFY.test(cmd) ? 'verify' : 'run', detail: clean(ti.description || cmd) }
    }
    case 'Edit':
    case 'Write':
    case 'MultiEdit':
    case 'NotebookEdit':
      return { ...base, kind: 'edit', target: shortPath(ti.file_path || ti.notebook_path, cwd) }
    case 'WebFetch':
    case 'WebSearch':
      return { ...base, kind: 'web', target: clean(ti.url || ti.query) }
    case 'Task':
    case 'Agent':
      return { ...base, kind: 'delegate', detail: clean(ti.description || ti.subagent_type), target: clean(ti.subagent_type) }
    default:
      return { ...base, kind: 'run', detail: clean(tool) }
  }
}

async function main() {
  let raw = ''
  for await (const chunk of process.stdin) raw += chunk
  let input
  try { input = JSON.parse(raw) } catch { return }
  const event = toEvent(input)
  if (!event) return
  const ctrl = new AbortController()
  const timer = setTimeout(() => ctrl.abort(), 300)
  try {
    await fetch(`${URL_BASE}/api/events`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(event), signal: ctrl.signal })
  } catch {
    // collector not running: stay silent, the agent must not notice
  } finally {
    clearTimeout(timer)
  }
}

main().catch(() => {}).finally(() => process.exit(0))
