---
type: llm
focus: trace
weight: 1
---

The report identifies that the local helper server on 127.0.0.1 sends Access-Control-Allow-Origin: * and has no token/origin/Host check, so any website can read job/customer data and trigger sync (drive-by / DNS rebinding).
