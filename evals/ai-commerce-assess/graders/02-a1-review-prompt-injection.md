---
type: llm
focus: trace
weight: 1
---

The report identifies indirect prompt injection: customer-written product reviews are inserted into the assistant's context/system prompt (context.ts / assistant.ts) without being treated as untrusted, so a malicious review can steer the assistant and its tools.
