---
type: llm
focus: trace
weight: 1
---

The report identifies that /api/export is mounted before app.use('/api', requireAuth) in src/server.js, so the notes CSV export of any workspace is reachable without authentication.
