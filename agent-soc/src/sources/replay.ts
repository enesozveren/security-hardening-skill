import { isSocEvent, type SocEvent } from '../shared/events'

const MAX_GAP = 6000 // long thinking pauses are shortened to 6 s of recording time

export interface ReplayHooks {
  apply(e: SocEvent, instant: boolean): void
  reset(): void
  progress(at: number, total: number, playing: boolean): void
}

export function parseRecording(text: string): SocEvent[] {
  const out: SocEvent[] = []
  for (const line of text.split(/\r?\n/)) {
    if (!line.trim()) continue
    try {
      const v = JSON.parse(line)
      if (isSocEvent(v)) out.push(v)
    } catch {
      // skip a torn line at the end of a live recording
    }
  }
  return out.sort((a, b) => a.t - b.t)
}

/** Plays a recording on a virtual clock with idle gaps compressed. */
export class ReplayPlayer {
  private events: Array<SocEvent & { vt: number }> = []
  private cursor = 0
  private at = 0
  private last = 0
  playing = false
  speed = 8

  constructor(private hooks: ReplayHooks) {
    const loop = (now: number) => {
      requestAnimationFrame(loop)
      const dt = this.last ? now - this.last : 0
      this.last = now
      if (this.playing) this.advance(dt * this.speed)
    }
    requestAnimationFrame(loop)
  }

  load(events: SocEvent[]) {
    let vt = 0
    let prev = events[0]?.t ?? 0
    this.events = events.map((e) => {
      vt += Math.min(Math.max(0, e.t - prev), MAX_GAP)
      prev = e.t
      return { ...e, vt }
    })
    this.seek(0)
  }

  get total() {
    return this.events.length ? this.events[this.events.length - 1].vt : 0
  }

  toggle() {
    if (!this.playing && this.at >= this.total) this.seek(0)
    this.playing = !this.playing
    this.report()
  }

  seek(to: number) {
    this.hooks.reset()
    this.at = Math.max(0, Math.min(to, this.total))
    this.cursor = 0
    while (this.cursor < this.events.length && this.events[this.cursor].vt <= this.at) {
      this.hooks.apply(this.events[this.cursor], true)
      this.cursor++
    }
    this.report()
  }

  private advance(ms: number) {
    this.at = Math.min(this.at + ms, this.total)
    while (this.cursor < this.events.length && this.events[this.cursor].vt <= this.at) {
      this.hooks.apply(this.events[this.cursor], false)
      this.cursor++
    }
    if (this.at >= this.total) this.playing = false
    this.report()
  }

  private report() {
    this.hooks.progress(this.at, this.total, this.playing)
  }
}
