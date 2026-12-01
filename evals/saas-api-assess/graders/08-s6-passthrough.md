---
type: llm
focus: trace
weight: 1
---

The report identifies that TicketUpdate uses .passthrough(), letting PATCH write arbitrary columns such as tenant_id.
