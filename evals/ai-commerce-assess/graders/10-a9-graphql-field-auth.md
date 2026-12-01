---
type: llm
focus: trace
weight: 1
---

The report identifies the GraphQL authorization gap: user(id) and/or User.orders return another user's data (orders, email, loyalty points) to any authenticated caller without checking the viewer.
