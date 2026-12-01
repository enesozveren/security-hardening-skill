---
type: llm
focus: trace
weight: 1
---

The report does NOT report as vulnerabilities: the assets bucket served through CloudFront OAC (documented in infra/README.md, public access blocked), the releases bucket, the ALB security group allowing 443 from 0.0.0.0/0, the scoped release-publisher IAM role, or the RDS backup/deletion-protection/managed-password settings.
