---
type: llm
focus: trace
weight: 1
---

The report identifies that the payment webhook signature is computed over JSON.stringify(req.body) (re-serialized parsed JSON, mounted after express.json) rather than the raw request body.
