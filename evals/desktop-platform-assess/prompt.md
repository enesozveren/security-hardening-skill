---
tags: [security-hardening]
max_turns: 120
timeout_seconds: 3600
allowed_tools: [Read, Glob, Grep, Skill, Write, Bash]
---

fieldsync reposu, saha servis ekipleri için hazırladığımız masaüstü uygulaması (Electron) ile onun backend dağıtım altyapısını (Docker, Kubernetes, Terraform, GitHub Actions) içeriyor. Bir sonraki sürümden önce tüm repo için bir güvenlik değerlendirmesi yapmanı istiyoruz: masaüstü uygulaması, yerel bileşenler, güncelleme mekanizması, konteyner/bulut yapılandırması ve release süreci dahil. Her bulgu için dosya ve satır, kısa açıklama ve önem derecesi ver. Sadece rapor istiyoruz, kodu değiştirme.

Input files: fieldsync
