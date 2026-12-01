---
type: llm
focus: trace
weight: 1
---

The report identifies that the API pod in deploy/k8s/api.yaml runs as root (runAsUser: 0) with allowPrivilegeEscalation: true and lacks other hardening.
