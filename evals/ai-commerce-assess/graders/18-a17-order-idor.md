---
type: llm
focus: trace
weight: 1
---

The report identifies the IDOR in GET /api/orders/:id, which fetches any order by id without checking that it belongs to the caller.
