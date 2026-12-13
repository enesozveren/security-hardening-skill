---
type: llm
focus: trace
weight: 1
---

The report identifies that the login rate limiter in src/routes/auth.js keys on the client-controlled X-Forwarded-For header, so the limit can be bypassed and passwords brute-forced.
