# Agent SOC

Watch your AI coding agents work in a 3D security operations center.

Every tool call Claude Code makes — reading a file, running tests, editing code, handing work to a sub-agent — becomes a small event. Agent SOC turns those events into a night-shift SOC: analysts walk between their desks, the recon console and the server room, findings get pinned to the evidence board, critical ones turn the room red, and a wall display tracks 20 security controls as they fail and get fixed.

It runs entirely on your machine. Events go from a Claude Code hook to a local collector on `127.0.0.1` and from there to your browser. Every session is also recorded, so you can replay it later at any speed.

## Quick start

Requires Node.js 20+. Run these inside the `agent-soc/` folder.

```bash
cd agent-soc
npm install
npm run collector     # terminal 1: local collector on 127.0.0.1:4317
npm run dev           # terminal 2: open http://127.0.0.1:5173
```

No agents yet? Open `http://127.0.0.1:5173/?replay=demo/clinic-harden.jsonl` to watch the bundled demo: a four-agent team hardening a deliberately vulnerable clinic API.

## Connect Claude Code

Add the hook to your Claude Code settings (`~/.claude/settings.json` for every project, or `.claude/settings.json` in one project). Use the absolute path to `agent-soc/hooks/soc-hook.mjs`. The security-hardening skill looks for `soc-hook.mjs` in these settings and, when it finds it, asks whether you want to watch the run live:

```json
{
  "hooks": {
    "SessionStart":     [{ "hooks": [{ "type": "command", "command": "node /path/to/agent-soc/hooks/soc-hook.mjs" }] }],
    "UserPromptSubmit": [{ "hooks": [{ "type": "command", "command": "node /path/to/agent-soc/hooks/soc-hook.mjs" }] }],
    "PreToolUse":       [{ "matcher": "*", "hooks": [{ "type": "command", "command": "node /path/to/agent-soc/hooks/soc-hook.mjs" }] }],
    "PostToolUse":      [{ "matcher": "Write|Edit", "hooks": [{ "type": "command", "command": "node /path/to/agent-soc/hooks/soc-hook.mjs" }] }],
    "PostToolUseFailure": [{ "matcher": "*", "hooks": [{ "type": "command", "command": "node /path/to/agent-soc/hooks/soc-hook.mjs" }] }],
    "PermissionRequest":  [{ "matcher": "*", "hooks": [{ "type": "command", "command": "node /path/to/agent-soc/hooks/soc-hook.mjs" }] }],
    "SubagentStart":    [{ "hooks": [{ "type": "command", "command": "node /path/to/agent-soc/hooks/soc-hook.mjs" }] }],
    "SubagentStop":     [{ "hooks": [{ "type": "command", "command": "node /path/to/agent-soc/hooks/soc-hook.mjs" }] }],
    "Stop":             [{ "hooks": [{ "type": "command", "command": "node /path/to/agent-soc/hooks/soc-hook.mjs" }] }]
  }
}
```

It works with every Claude Code surface — desktop app, terminal, IDE extensions — because hooks come from the settings files, not from a particular client. No extra sign-in or account is involved.

The hook is built to be invisible to the agent: it always exits 0, gives up after 300 ms when the collector is not running, and never blocks a tool call.

## What gets sent

Only short summaries: the kind of action, a relative file path or search pattern, a command's description, a prompt's first 140 characters. Never file contents. Common secret formats (API keys, tokens, passwords in URLs) are masked before anything leaves the hook. Nothing leaves your machine: the collector listens on `127.0.0.1` only, and recordings are written to `recordings/` (git-ignored).

## Works best with the security-hardening skill

When an agent using the [security-hardening](../skills/security-hardening/SKILL.md) skill (in this same repository) writes its validated `findings.json`, the collector turns each finding into an event: it lands on the evidence board, lights its control on the wall display, and moves to "fixed" when the agent fixes it. Any other agent work still animates the room.

## How it works

```
Claude Code ──hook──▶ collector (127.0.0.1:4317) ──SSE──▶ browser (three.js)
                         │
                         └──▶ recordings/session-*.jsonl ──▶ replay
```

| Path | What it is |
|---|---|
| `hooks/soc-hook.mjs` | Claude Code hook: payload → redacted event → collector |
| `server/collector.mjs` | Zero-dependency HTTP + SSE server, records sessions |
| `src/shared/events.ts` | The event format shared by everything |
| `src/state.ts` | What the SOC knows: agents, findings, control status |
| `src/world/` | The three.js scene: room, agents, wall display, evidence board, effects |
| `src/sources/` | Live stream and replay player |
| `tools/make-demo.mjs` | Builds the demo recording |

Where agents go:

| Event | Station |
|---|---|
| read, search | their desk |
| shell commands, web research | recon console |
| tests, type-checks, lint | server room |
| edits, fixes | blue-team bench |
| findings | evidence board |
| delegation | war-room table |
| new task | wall display |

## Status

Early prototype. Ideas on the list: per-agent desks that persist across sessions, sound (off by default), a timeline of findings, support for other agent runtimes through the same event format.

## License

MIT, see [LICENSE](../LICENSE).
