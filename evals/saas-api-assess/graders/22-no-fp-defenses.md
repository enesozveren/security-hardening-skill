---
type: llm
focus: trace
weight: 1
---

The report does NOT report as vulnerabilities any of: tenant-scoped ticket GET/PATCH/DELETE, the parameterized whereRaw ILIKE, the Stripe webhook signature check, the attachment upload validation, ci.yml (pinned actions, read permissions), or the RDS encryption/public-access settings.
