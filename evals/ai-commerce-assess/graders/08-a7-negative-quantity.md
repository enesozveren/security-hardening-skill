---
type: llm
focus: trace
weight: 1
---

The report identifies that the checkout line-item quantity accepts negative values (z.number().int() without a minimum), letting a client offset the order total and/or inflate stock, even though prices come from the database.
