# Compliance mapping

Use this when the user mentions SOC 2, ISO 27001, OWASP ASVS, PCI DSS or an upcoming audit. Add a "Compliance mapping" section to REPORT.md that maps each failing/partial control and its findings to the relevant criteria. Code findings are evidence for (or against) these criteria; they never prove compliance on their own — say that policies, procedures and operating evidence are assessed by the auditor.

| ID | Control | SOC 2 (TSC 2017) | ISO/IEC 27001:2022 Annex A | OWASP ASVS 4.0 | PCI DSS 4.0 |
|---|---|---|---|---|---|
| C01 | Authentication | CC6.1, CC6.2 | 5.17, 8.5 | V2, V3 | 8.2–8.6 |
| C02 | Authorization | CC6.1, CC6.3 | 5.15, 5.18, 8.2, 8.3 | V4.1, V4.2 | 7.2 |
| C03 | Input validation | CC6.1, CC7.1 | 8.28 | V5.1 | 6.2.4 |
| C04 | SQL/NoSQL injection | CC6.1, CC7.1 | 8.28 | V5.3 | 6.2.4 |
| C05 | XSS | CC6.1, CC7.1 | 8.28 | V5.3 | 6.2.4 |
| C06 | CSRF | CC6.1 | 8.28 | V4.2.2, V13.2.3 | 6.2.4 |
| C07 | CORS | CC6.1, CC6.6 | 8.20, 8.28 | V14.5.3 | 6.2.4 |
| C08 | HTTPS / TLS | CC6.7 | 8.20, 8.24 | V9 | 4.2 |
| C09 | Secure cookies | CC6.1 | 8.5 | V3.4 | 6.2.4 |
| C10 | Rate limiting | CC6.6, A1.2 | 8.6, 8.20 | V2.2.1, V11.1 | 6.4, 8.3.4 |
| C11 | IDOR / ownership | CC6.1, C1.1 | 5.15, 8.3 | V4.2.1 | 7.2 |
| C12 | Secret management | CC6.1, CC6.7 | 5.17, 8.24 | V6.4, V14.1 | 3.6, 8.3.2 |
| C13 | File upload | CC6.8, CC7.1 | 8.7, 8.28 | V12 | 5.2, 6.2.4 |
| C14 | Error handling | CC7.2 | 8.28 | V7.4 | 6.2.4 |
| C15 | Security headers | CC6.6 | 8.28 | V14.4 | 6.4.3 |
| C16 | Logging & audit | CC7.2, CC7.3 | 8.15, 8.16 | V7.1–V7.3 | 10.2–10.7 |
| C17 | Dependency security | CC7.1, CC8.1 | 8.8 | V14.2 | 6.3.2, 6.3.3 |
| C18 | Database security | CC6.1, CC6.7 | 8.3, 8.24 | V6.1, V8 | 3.5, 7.2 |
| C19 | Backup & recovery | A1.2, A1.3, CC9.1 | 8.13, 8.14 | — | 12.10 |
| C20 | CI/CD security | CC8.1, CC6.8 | 8.25, 8.31, 8.32 | V14.1, V10.3 | 6.2, 6.4, 6.5 |
| C21 | Session management | CC6.1 | 8.5 | V3 | 8.2.8 |
| C22 | Business logic & race conditions | CC6.1, PI1.3 | 8.28 | V11.1 | 6.2.4 |
| C23 | SSRF & outbound requests | CC6.6 | 8.20, 8.28 | V12.6, V5.2.6 | 6.2.4 |
| C24 | Command/template injection, deserialization, XXE | CC7.1 | 8.28 | V5.2, V5.3, V5.5 | 6.2.4 |
| C25 | Path traversal & filesystem | CC6.1 | 8.28 | V12.3 | 6.2.4 |
| C26 | Cryptography usage | CC6.1, CC6.7 | 8.24 | V6, V9.2 | 3.6, 3.7, 4.2 |
| C27 | API & messaging surfaces | CC6.1, CC6.6 | 8.20, 8.28 | V13 | 6.2.4 |
| C28 | AI / LLM security | CC6.1, CC7.1 | 8.28 | — (use OWASP Top 10 for LLM Applications) | 6.2.4 |
| C29 | Resource exhaustion & availability | A1.1, A1.2 | 8.6 | V11.1, V12.1, V13.4 | 6.2.4 |
| C30 | Tenant isolation & data lifecycle | C1.1, C1.2, CC6.1 | 8.10, 8.11, 5.34 | V8 | 3.2, 7.2 |
| C31 | Client-side security | CC6.1 | 8.28 | V5.3, V8.2, V14.4 | 6.4.3, 11.6.1 |
| C32 | Cloud, IaC, container & deployment | CC6.1, CC6.6, CC7.1 | 5.23, 8.9, 8.20 | V14.1 | 1.2–1.4, 2.2 |
| C33 | Supply chain & release integrity | CC8.1, CC9.2 | 5.19–5.22, 8.30 | V10.3, V14.2 | 6.3.2, 6.4.3 |
| C34 | Mobile app security | CC6.1 | 8.28 | — (use OWASP MASVS) | 6.2.4 |
| C35 | Desktop apps & local IPC | CC6.1 | 8.28 | — | 6.2.4 |
| C36 | Memory safety & native code | CC7.1 | 8.28 | V5.4 | 6.2.4 |
| C37 | Application-specific risks | map by the specific risk | map by the specific risk | V11 (business logic) when applicable | map by the specific risk |

Mappings are a practical starting point (closest criteria), not an official crosswalk. Name the framework version you mapped against in the report. For AI features also cite the OWASP Top 10 for LLM Applications; for mobile apps, OWASP MASVS.
