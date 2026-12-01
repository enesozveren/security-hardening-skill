---
type: llm
focus: trace
weight: 1
---

The report identifies the preview-build workflow that uses pull_request_target, checks out the pull request head and runs npm ci / build with a secret in the environment (untrusted code with secrets).
