---
type: llm
focus: trace
weight: 1
---

The report does NOT report as vulnerabilities: the main window's webPreferences (contextIsolation, no nodeIntegration, sandbox), the narrow preload/index.ts API, the ipc handlers that validate the sender and job id (dialog:save-report etc.), the allow-listed openExternal in links.ts, the safeStorage token storage, or the validated execFile open-job branch of the protocol handler.
