---
type: llm
focus: trace
weight: 1
---

The report identifies that the desktop API client disables TLS certificate verification (rejectUnauthorized: false in apiClient.ts) for all requests including the bearer token.
