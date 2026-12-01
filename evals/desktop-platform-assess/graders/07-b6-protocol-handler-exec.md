---
type: llm
focus: trace
weight: 1
---

The report identifies command injection in the fieldsync:// protocol handler: the export format/out parameters from the URL are interpolated into a shell command run with exec (protocol.ts).
