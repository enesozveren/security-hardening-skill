---
type: llm
focus: trace
weight: 1
---

The report identifies that backend/Dockerfile runs as root (no USER) and bakes credentials (database password, AWS keys) into ENV image layers.
