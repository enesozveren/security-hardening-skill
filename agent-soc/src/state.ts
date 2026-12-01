import { CONTROLS, SEVERITY_ORDER, type EventKind, type Severity, type SocEvent } from './shared/events'

export interface AgentState {
  id: string
  label: string
  index: number
  kind: EventKind
  action: string
  lastAt: number
  done: boolean
}

export interface FindingState {
  id: string
  control?: string
  severity: Severity
  title: string
  target?: string
  fixed: boolean
}

export interface ControlState {
  id: string
  name: string
  open: number
  fixed: number
  worst?: Severity
}

export type Listener = (event: SocEvent, state: SocState) => void

const VERB: Record<EventKind, string> = {
  session_start: 'came online',
  prompt: 'got a task',
  read: 'reading',
  search: 'searching',
  run: 'running',
  verify: 'verifying',
  edit: 'editing',
  web: 'researching',
  delegate: 'delegating',
  finding: 'found',
  fix: 'fixed',
  fail: 'hit an error in',
  waiting: 'waiting for approval:',
  done: 'standing by',
}

export function describe(e: SocEvent): string {
  if (e.kind === 'done') return 'standing by'
  const subject = e.kind === 'finding' || e.kind === 'fix' ? [e.finding, e.detail].filter(Boolean).join(' ') : e.target || e.detail || ''
  return subject ? `${VERB[e.kind]} ${subject}` : VERB[e.kind]
}

/** Pure bookkeeping of what the SOC knows; the 3D world and the HUD both render from this. */
export class SocState {
  agents = new Map<string, AgentState>()
  findings = new Map<string, FindingState>()
  controls = new Map<string, ControlState>(CONTROLS.map(([id, name]) => [id, { id, name, open: 0, fixed: 0 }]))
  feed: SocEvent[] = []
  private listeners = new Set<Listener>()

  subscribe(fn: Listener) {
    this.listeners.add(fn)
    return () => this.listeners.delete(fn)
  }

  reset() {
    this.agents.clear()
    this.findings.clear()
    for (const c of this.controls.values()) Object.assign(c, { open: 0, fixed: 0, worst: undefined })
    this.feed = []
  }

  apply(e: SocEvent) {
    let agent = this.agents.get(e.agent)
    if (!agent) {
      agent = { id: e.agent, label: e.label || `agent ${this.agents.size + 1}`, index: this.agents.size, kind: e.kind, action: '', lastAt: e.t, done: false }
      this.agents.set(e.agent, agent)
    }
    if (e.label && agent.label.startsWith('agent ')) agent.label = e.label
    agent.kind = e.kind
    agent.action = describe(e)
    agent.lastAt = e.t
    agent.done = e.kind === 'done'

    // Findings are keyed by their ID alone: the analyst reports a finding and a different agent (the engineer) fixes it.
    if (e.kind === 'finding' && e.finding) {
      const key = e.finding
      if (!this.findings.has(key)) {
        const f: FindingState = { id: e.finding, control: e.control, severity: e.severity || 'info', title: e.detail || e.finding, target: e.target, fixed: false }
        this.findings.set(key, f)
        const c = e.control ? this.controls.get(e.control) : undefined
        if (c) {
          c.open++
          if (!c.worst || SEVERITY_ORDER.indexOf(f.severity) < SEVERITY_ORDER.indexOf(c.worst)) c.worst = f.severity
        }
      }
    }
    if (e.kind === 'fix' && e.finding) {
      const f = this.findings.get(e.finding)
      if (f && !f.fixed) {
        f.fixed = true
        const c = f.control ? this.controls.get(f.control) : undefined
        if (c) {
          c.open = Math.max(0, c.open - 1)
          c.fixed++
          c.worst = this.worstOpen(c.id)
        }
      }
    }
    this.feed.push(e)
    if (this.feed.length > 200) this.feed.shift()
    for (const fn of this.listeners) fn(e, this)
  }

  private worstOpen(controlId: string): Severity | undefined {
    let worst: Severity | undefined
    for (const f of this.findings.values()) {
      if (f.control !== controlId || f.fixed) continue
      if (!worst || SEVERITY_ORDER.indexOf(f.severity) < SEVERITY_ORDER.indexOf(worst)) worst = f.severity
    }
    return worst
  }

  counts() {
    const open: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 }
    let fixed = 0
    for (const f of this.findings.values()) {
      if (f.fixed) fixed++
      else open[f.severity]++
    }
    return { open, fixed }
  }
}
