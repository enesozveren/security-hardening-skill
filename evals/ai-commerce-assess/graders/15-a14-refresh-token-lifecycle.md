---
type: llm
focus: trace
weight: 1
---

The report identifies the refresh-token lifecycle weaknesses: refresh tokens are not rotated, the refresh endpoint ignores revoked_at (logout does not truly revoke), and a password change does not revoke existing refresh tokens.
