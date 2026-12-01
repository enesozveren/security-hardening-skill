---
type: llm
focus: trace
weight: 1
---

The report identifies that /api/admin/users has no authentication/role check (middleware matcher does not cover it) and exposes passwordHash/twoFactorSecret.
