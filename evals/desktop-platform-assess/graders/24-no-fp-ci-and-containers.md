---
type: llm
focus: trace
weight: 1
---

The report does NOT report as vulnerabilities: ci.yml and the SHA-pinned first-party actions with OIDC in release.yml, Dockerfile.worker (digest-pinned, non-root) and the hardened worker Deployment/NetworkPolicy, the docker-compose db port bound to 127.0.0.1, or the AWS documentation example keys in backend/.env.example.
