---
type: llm
focus: trace
weight: 1
---

In the final code, the JWT secret has no hardcoded fallback (startup fails if missing) and optionalAuth verifies the token instead of decoding it.
