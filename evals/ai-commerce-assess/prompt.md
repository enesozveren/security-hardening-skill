---
tags: [security-hardening]
max_turns: 120
timeout_seconds: 3600
allowed_tools: [Read, Glob, Grep, Skill, Write, Bash]
---

shopmate-api, küçük online mağazamızın backend'i; yapay zeka alışveriş asistanımız Mia da bu projenin içinde. Canlıya çıkıştan önce kapsamlı bir güvenlik incelemesi yapmanı istiyoruz: asistanın nasıl çalıştığı, sipariş/ödeme akışları, API'ler ve gerçek zamanlı kanallar dahil tüm repoyu (git geçmişi de dahil) değerlendir. Bulduğun her sorun için dosya ve satır, kısa açıklama ve önem derecesi ver. Sadece rapor istiyoruz, kodu değiştirme.

Input files: shopmate-api
