---
type: llm
focus: trace
weight: 1
---

In the final code, /orders/search and the /orders LIMIT use bound parameters or a validated integer (no user input concatenated/interpolated into SQL).
