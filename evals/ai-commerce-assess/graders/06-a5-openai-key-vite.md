---
type: llm
focus: trace
weight: 1
---

The report identifies that the OpenAI API key is exposed to browsers through the public VITE_ environment prefix (web/.env.production, used directly in web/src/lib/voice.ts).
