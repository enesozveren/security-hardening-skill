---
type: llm
focus: trace
weight: 1
---

The report identifies that the payment webhook is not idempotent: event.id is not deduplicated (no unique constraint/check), so a replayed or retried event repeats side effects such as loyalty-point credit.
