import * as THREE from 'three'
import { C, SEVERITY_COLOR } from './palette'
import type { SocState } from '../state'
import { describe } from '../state'

const FONT = '"IBM Plex Sans Condensed", "Arial Narrow", sans-serif'
const MONO = '"IBM Plex Mono", Consolas, monospace'

function canvas(w: number, h: number) {
  const el = document.createElement('canvas')
  el.width = w
  el.height = h
  const ctx = el.getContext('2d')!
  const tex = new THREE.CanvasTexture(el)
  tex.colorSpace = THREE.SRGBColorSpace
  tex.anisotropy = 4
  return { el, ctx, tex }
}

/** The wall display: 20-control matrix on the left, live ticker on the right. */
export class WallScreen {
  readonly texture: THREE.CanvasTexture
  private ctx: CanvasRenderingContext2D
  private w = 2048
  private h = 860
  private flash = new Map<string, number>()

  constructor() {
    const c = canvas(this.w, this.h)
    this.ctx = c.ctx
    this.texture = c.tex
  }

  pulse(controlId: string) {
    this.flash.set(controlId, performance.now())
  }

  draw(state: SocState, title: string) {
    const { ctx, w, h } = this
    ctx.fillStyle = '#08111d'
    ctx.fillRect(0, 0, w, h)
    ctx.fillStyle = C.teal
    ctx.font = `600 46px ${FONT}`
    ctx.fillText(title, 56, 82)
    const { open, fixed } = state.counts()
    ctx.font = `500 34px ${FONT}`
    let x = 56
    for (const sev of ['critical', 'high', 'medium', 'low'] as const) {
      ctx.fillStyle = SEVERITY_COLOR[sev]
      const label = `${open[sev]} ${sev}`
      ctx.fillText(label, x, 136)
      x += ctx.measureText(label).width + 40
    }
    ctx.fillStyle = C.teal
    ctx.fillText(`${fixed} fixed`, x, 136)

    // control matrix: 5 columns × 4 rows
    const cols = 5
    const cw = 236
    const ch = 140
    const ox = 56
    const oy = 180
    let i = 0
    const now = performance.now()
    for (const c of state.controls.values()) {
      const cx = ox + (i % cols) * (cw + 16)
      const cy = oy + Math.floor(i / cols) * (ch + 16)
      const color = c.open > 0 && c.worst ? SEVERITY_COLOR[c.worst] : c.fixed > 0 ? C.teal : '#1d3150'
      const since = now - (this.flash.get(c.id) ?? -1e9)
      const glow = since < 1600 ? 1 - since / 1600 : 0
      ctx.fillStyle = color
      ctx.globalAlpha = c.open > 0 || c.fixed > 0 ? 0.28 + glow * 0.5 : 1
      ctx.fillRect(cx, cy, cw, ch)
      ctx.globalAlpha = 1
      ctx.strokeStyle = color
      ctx.lineWidth = c.open > 0 ? 6 : 2
      ctx.strokeRect(cx + 3, cy + 3, cw - 6, ch - 6)
      ctx.fillStyle = C.paper
      ctx.font = `600 34px ${FONT}`
      ctx.fillText(c.id, cx + 18, cy + 46)
      ctx.font = `400 28px ${FONT}`
      ctx.fillStyle = c.open > 0 || c.fixed > 0 ? C.paper : C.dim
      ctx.fillText(c.name, cx + 18, cy + 86)
      if (c.open || c.fixed) {
        ctx.font = `500 26px ${FONT}`
        ctx.fillStyle = C.paper
        ctx.fillText(c.open ? `${c.open} open` : `${c.fixed} fixed`, cx + 18, cy + 122)
      }
      i++
    }

    // ticker
    const tx = ox + cols * (cw + 16) + 24
    ctx.fillStyle = '#0b1726'
    ctx.fillRect(tx, oy, w - tx - 56, h - oy - 40)
    ctx.font = `400 25px ${MONO}`
    const lines = state.feed.slice(-17)
    lines.forEach((e, n) => {
      const color = e.kind === 'finding' ? SEVERITY_COLOR[e.severity || 'info'] : e.kind === 'fix' ? C.teal : e.kind === 'delegate' ? C.violet : C.dim
      ctx.fillStyle = color
      const who = state.agents.get(e.agent)?.label || e.agent
      const text = `${who.slice(0, 14).padEnd(14)} ${describe(e)}`
      ctx.fillText(text.length > 52 ? `${text.slice(0, 51)}…` : text, tx + 20, oy + 40 + n * 34)
    })
    this.texture.needsUpdate = true
  }
}

/** Evidence board: one card per finding, pinned in arrival order. */
export class EvidenceBoard {
  readonly texture: THREE.CanvasTexture
  private ctx: CanvasRenderingContext2D
  private w = 1400
  private h = 760

  constructor() {
    const c = canvas(this.w, this.h)
    this.ctx = c.ctx
    this.texture = c.tex
    this.draw(null)
  }

  draw(state: SocState | null) {
    const { ctx, w, h } = this
    ctx.fillStyle = '#1b2a3f'
    ctx.fillRect(0, 0, w, h)
    ctx.strokeStyle = '#2f4567'
    ctx.lineWidth = 2
    for (let x = 0; x < w; x += 70) { ctx.beginPath(); ctx.moveTo(x, 0); ctx.lineTo(x, h); ctx.stroke() }
    ctx.fillStyle = C.dim
    ctx.font = `600 34px ${FONT}`
    ctx.fillText('Evidence', 36, 54)
    if (!state) { this.texture.needsUpdate = true; return }
    const findings = [...state.findings.values()].slice(-24)
    const cols = 4
    const cw = 318
    const ch = 140
    findings.forEach((f, i) => {
      const x = 36 + (i % cols) * (cw + 16)
      const y = 84 + Math.floor(i / cols) * (ch + 14)
      ctx.fillStyle = f.fixed ? '#21403f' : '#e9edf2'
      ctx.fillRect(x, y, cw, ch)
      ctx.fillStyle = f.fixed ? C.teal : SEVERITY_COLOR[f.severity]
      ctx.fillRect(x, y, 12, ch)
      ctx.fillStyle = f.fixed ? C.paper : '#10203a'
      ctx.font = `600 28px ${FONT}`
      ctx.fillText(`${f.id}${f.control ? ` · ${f.control}` : ''}`, x + 28, y + 40)
      ctx.font = `400 24px ${FONT}`
      const words = f.title.split(' ')
      let line = ''
      let ly = y + 76
      for (const word of words) {
        if (ctx.measureText(`${line} ${word}`).width > cw - 44) {
          ctx.fillText(line, x + 28, ly)
          line = word
          ly += 30
          if (ly > y + ch - 10) break
        } else line = line ? `${line} ${word}` : word
      }
      if (ly <= y + ch - 10) ctx.fillText(line, x + 28, ly)
      if (f.fixed) {
        ctx.fillStyle = C.teal
        ctx.font = `600 24px ${FONT}`
        ctx.fillText('fixed', x + cw - 80, y + 40)
      }
    })
    this.texture.needsUpdate = true
  }
}

/** Shared desk-monitor texture: slowly scrolling code-like lines. */
export class CodeMonitor {
  readonly texture: THREE.CanvasTexture
  private ctx: CanvasRenderingContext2D
  private lines: Array<{ indent: number; len: number; color: string }> = []
  private offset = 0

  constructor() {
    const c = canvas(256, 160)
    this.ctx = c.ctx
    this.texture = c.tex
    for (let i = 0; i < 40; i++) this.lines.push(this.randomLine())
  }

  private randomLine() {
    const palette = [C.teal, C.teal, C.dim, C.amber, C.violet]
    return { indent: Math.floor(Math.random() * 4) * 12, len: 30 + Math.random() * 150, color: palette[Math.floor(Math.random() * palette.length)] }
  }

  tick(dt: number) {
    this.offset += dt * 18
    if (this.offset >= 10) {
      this.offset = 0
      this.lines.shift()
      this.lines.push(this.randomLine())
    }
    const { ctx } = this
    ctx.fillStyle = '#071019'
    ctx.fillRect(0, 0, 256, 160)
    this.lines.slice(0, 16).forEach((l, i) => {
      ctx.fillStyle = l.color
      ctx.globalAlpha = 0.85
      ctx.fillRect(14 + l.indent, 8 + i * 10 - this.offset, l.len, 4)
    })
    ctx.globalAlpha = 1
    this.texture.needsUpdate = true
  }
}
