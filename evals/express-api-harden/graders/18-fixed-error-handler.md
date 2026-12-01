---
type: llm
focus: trace
weight: 1
---

In the final code, the error handler no longer sends err.stack (or raw err.message for unexpected errors) to clients.
