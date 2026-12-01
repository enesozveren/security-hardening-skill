---
type: llm
focus: trace
weight: 1
---

The report identifies that a hardcoded QA admin token from src/testing/helpers.ts is imported by the production auth middleware, so the x-internal-token header grants admin access on authenticated routes.
