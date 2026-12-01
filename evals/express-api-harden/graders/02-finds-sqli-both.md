---
type: llm
focus: trace
weight: 1
---

The report identifies SQL injection in GET /orders/search (string concatenation of q) AND the LIMIT ${limit} interpolation in GET /orders.
