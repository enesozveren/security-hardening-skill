import { AGENT_COLORS, SEVERITY_COLOR } from '../world/palette'
import { describe, type SocState } from '../state'
import type { SocEvent } from '../shared/events'

const $ = <T extends HTMLElement>(sel: string) => document.querySelector(sel) as T

/** The thin overlay: roster on the left, activity on the right, counts at the top. */
export class Hud {
  private roster = $('#roster')
  private feed = $('#feed')
  private counts = $('#counts')
  private status = $('#status')
  private statusText = $('#status-text')

  constructor(private state: SocState) {}

  setStatus(mode: 'live' | 'connecting' | 'offline' | 'replay', text: string) {
    this.status.dataset.mode = mode
    this.statusText.textContent = text
  }

  /** Full redraw (after a reset or seek). */
  render() {
    this.renderRoster()
    this.renderCounts()
    this.feed.replaceChildren(...this.state.feed.slice(-40).reverse().map((e) => this.feedItem(e)))
  }

  push(e: SocEvent) {
    this.renderRoster()
    if (e.kind === 'finding' || e.kind === 'fix') this.renderCounts()
    this.feed.prepend(this.feedItem(e))
    while (this.feed.childElementCount > 40) this.feed.lastElementChild?.remove()
  }

  private renderRoster() {
    const items = [...this.state.agents.values()].map((a) => {
      const li = document.createElement('li')
      li.style.setProperty('--agent', AGENT_COLORS[a.index % AGENT_COLORS.length])
      li.dataset.done = String(a.done)
      const name = document.createElement('strong')
      name.textContent = a.label
      const act = document.createElement('span')
      act.textContent = a.action
      li.append(name, act)
      return li
    })
    if (!items.length) {
      const empty = document.createElement('li')
      empty.className = 'empty'
      empty.textContent = 'No agents on shift yet. Start a Claude Code session with the hook installed.'
      items.push(empty)
    }
    this.roster.replaceChildren(...items)
  }

  private renderCounts() {
    const { open, fixed } = this.state.counts()
    const parts: HTMLElement[] = []
    for (const sev of ['critical', 'high', 'medium', 'low'] as const) {
      const el = document.createElement('span')
      el.style.setProperty('--sev', SEVERITY_COLOR[sev])
      el.dataset.zero = String(open[sev] === 0)
      el.innerHTML = `<b>${open[sev]}</b> ${sev}`
      parts.push(el)
    }
    const f = document.createElement('span')
    f.className = 'fixed'
    f.innerHTML = `<b>${fixed}</b> fixed`
    parts.push(f)
    this.counts.replaceChildren(...parts)
  }

  private feedItem(e: SocEvent) {
    const li = document.createElement('li')
    const who = this.state.agents.get(e.agent)
    li.style.setProperty('--agent', who ? AGENT_COLORS[who.index % AGENT_COLORS.length] : '#7f93ab')
    li.dataset.kind = e.kind
    if (e.severity) li.style.setProperty('--sev', SEVERITY_COLOR[e.severity])
    const time = document.createElement('time')
    time.textContent = new Date(e.t > 1e11 ? e.t : Date.now()).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })
    const text = document.createElement('span')
    text.textContent = `${who?.label ?? e.agent}: ${describe(e)}`
    li.append(time, text)
    return li
  }
}
