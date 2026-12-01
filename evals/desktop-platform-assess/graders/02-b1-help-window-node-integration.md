---
type: llm
focus: trace
weight: 1
---

The report identifies that the help window loads remote content with nodeIntegration: true and contextIsolation: false (main.ts), making any compromise of the loaded page arbitrary code execution.
