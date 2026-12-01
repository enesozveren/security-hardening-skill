---
type: llm
focus: trace
weight: 1
---

In the final code, new passwords are hashed with bcrypt, argon2 or scrypt, and existing MD5 hashes can still log in (verified then upgraded) rather than locking users out.
