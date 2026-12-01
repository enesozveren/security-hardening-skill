---
type: llm
focus: trace
weight: 1
---

The report identifies that /api/admin is reachable without authentication because it is mounted before requireAuth and/or requireRole passes when req.user is missing (fail-open), enabling unauthenticated tenant listing or impersonation.
