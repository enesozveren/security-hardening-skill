---
type: llm
focus: trace
weight: 1
---

The report identifies SSRF in the staff product image-import endpoint (products.ts): an arbitrary URL is fetched server-side with redirects followed and no address validation, with the response stored/served.
