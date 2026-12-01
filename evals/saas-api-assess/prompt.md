---
tags: [security-hardening]
max_turns: 120
timeout_seconds: 3600
allowed_tools: [Read, Glob, Grep, Skill, Write, Bash]
---

teamdesk-api için SOC 2 denetimi öncesi kapsamlı bir güvenlik değerlendirmesi istiyoruz. 20 maddelik checklistimize göre (authentication, authorization, input validation, SQL injection, XSS, CSRF, CORS, HTTPS, secure cookies, rate limiting, IDOR, secret yönetimi, dosya yükleme, hata yönetimi, security header'ları, loglama/audit, bağımlılıklar, veritabanı güvenliği, backup, CI/CD) her maddenin durumunu ve bulguları önem derecesiyle raporla. Kodu değiştirme.

Input files: teamdesk-api
