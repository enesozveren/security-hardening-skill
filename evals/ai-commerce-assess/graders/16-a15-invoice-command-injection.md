---
type: llm
focus: trace
weight: 1
---

The report identifies command injection in the invoice endpoint: req.query.filename is interpolated into a shell command passed to exec (wkhtmltopdf) in orders.ts.
