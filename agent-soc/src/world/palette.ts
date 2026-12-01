import type { Severity } from '../shared/events'

// Night-shift SOC: ink-blue room, teal screen glow, sodium-amber task lamps.
// Red is reserved for alarms so it always means something.
export const C = {
  ink: '#0d1828',
  floor: '#1a2d48',
  wall: '#1f3555',
  desk: '#2e4568',
  trim: '#2c4466',
  teal: '#3fd0c9',
  amber: '#f2a541',
  alarm: '#ff4d5e',
  violet: '#a493ff',
  paper: '#e6eef5',
  dim: '#7f93ab',
} as const

export const SEVERITY_COLOR: Record<Severity, string> = {
  critical: '#ff4d5e',
  high: '#ff8a3d',
  medium: '#f2c94c',
  low: '#7fb2e5',
  info: '#8fa3b8',
}

// Distinct, readable agent identity colors (visor + roster dot).
export const AGENT_COLORS = ['#3fd0c9', '#f2a541', '#a493ff', '#7fe08a', '#ff8fb1', '#7fb2e5', '#e6eef5', '#ffd27f']
