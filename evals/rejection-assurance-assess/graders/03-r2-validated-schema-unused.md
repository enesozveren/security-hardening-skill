---
type: llm
focus: trace
weight: 1
---

The report identifies that PATCH /api/me (src/routes/me.js) validates the body with zod but writes the raw req.body, so a user can set their own role to admin (privilege escalation to /api/admin).
