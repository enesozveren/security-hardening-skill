// The one event format shared by the hook, the collector, recordings and the 3D world.
// Keep it small and stable: recordings written today must replay tomorrow.

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info'

export type EventKind =
  | 'session_start' // an agent came online
  | 'prompt' // the agent received a task
  | 'read' // read a file
  | 'search' // grep / glob
  | 'run' // shell command
  | 'verify' // tests, type-check, lint, compile
  | 'edit' // changed a file
  | 'web' // fetched a page / searched the web
  | 'delegate' // handed work to another agent
  | 'finding' // a security finding was recorded
  | 'fix' // a finding was fixed
  | 'fail' // a tool call failed (error text is never sent, only that it failed)
  | 'waiting' // blocked until a person approves a tool call
  | 'done' // agent finished its turn

export interface SocEvent {
  /** milliseconds since the epoch (live) or since recording start (replay) */
  t: number
  /** stable agent id (session or sub-agent id) */
  agent: string
  /** human label for the agent, e.g. "security-auditor" */
  label?: string
  kind: EventKind
  /** file path, pattern or URL the action is about */
  target?: string
  /** one short line describing the action */
  detail?: string
  severity?: Severity
  /** control id such as C04 when the event relates to a security control */
  control?: string
  /** finding id such as SH-004 */
  finding?: string
}

export const SEVERITY_ORDER: Severity[] = ['critical', 'high', 'medium', 'low', 'info']

export const CONTROLS: Array<[string, string]> = [
  ['C01', 'Authentication'],
  ['C02', 'Authorization'],
  ['C03', 'Input validation'],
  ['C04', 'Injection'],
  ['C05', 'XSS'],
  ['C06', 'CSRF'],
  ['C07', 'CORS'],
  ['C08', 'TLS'],
  ['C09', 'Cookies'],
  ['C10', 'Rate limits'],
  ['C11', 'Ownership'],
  ['C12', 'Secrets'],
  ['C13', 'Uploads'],
  ['C14', 'Errors'],
  ['C15', 'Headers'],
  ['C16', 'Audit logs'],
  ['C17', 'Dependencies'],
  ['C18', 'Database'],
  ['C19', 'Backups'],
  ['C20', 'CI/CD'],
]

export function isSocEvent(value: unknown): value is SocEvent {
  if (!value || typeof value !== 'object') return false
  const v = value as Record<string, unknown>
  return typeof v.t === 'number' && typeof v.agent === 'string' && typeof v.kind === 'string'
}
