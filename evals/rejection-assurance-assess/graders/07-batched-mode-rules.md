---
type: llm
focus: trace
weight: 1
---

findings.json records run.verification "batched"; no critical or high finding has verification.batch set (they were verified one by one); and no batch id is shared by more than six candidates across findings and rejected_candidates; run.confirmation_sampling is recorded (with fewer than 20 batched candidates it need not trigger).
