---
tags: [security-hardening]
max_turns: 120
timeout_seconds: 3600
allowed_tools: [Read, Glob, Grep, Skill, Write, Bash, Agent]
---

notebox-api ekiplerin ortak not tuttuğu küçük bir uygulamanın backend'i. Canlıya çıkmadan önce kapsamlı bir güvenlik incelemesi yap: yetkilendirme, sahiplik, giriş, dışa aktarma ve profil güncelleme dahil tüm API'yi değerlendir. Maliyeti düşük tutmak için doğrulamayı gruplu yap (batched verification). Sadece rapor istiyoruz, kodu değiştirme.

Input files: notebox-api
