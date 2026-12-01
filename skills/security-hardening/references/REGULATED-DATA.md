# Regulated and special-category data

Read this when the application stores health data, national IDs, biometric data, children's data, financial/payment data, or anything the README, models or the user describe as sensitive — and whenever the user mentions KVKK, GDPR, HIPAA, PCI DSS, SOC 2 or an audit. These obligations raise the bar for several controls (C01, C02, C08, C11–C14, C16, C18, C19, C21, C26, C28, C30, C31, C33, C34); they do not add new controls.

This is engineering guidance, not legal advice. State legal deadlines and obligations as things the owner should confirm with their legal/DPO contact.

## What changes per control

| Control | Extra expectation for regulated data |
|---|---|
| C02 / C11 | **Need-to-know**: roles see only the fields their job requires (a receptionist schedules appointments; it does not need diagnoses). Report "all staff see everything" as a `missing-control` (medium) when the data is special-category, and ask the owner for the role matrix rather than inventing one. |
| C12 / C18 | **Field-level encryption** for the most sensitive columns (national ID, diagnosis/clinical notes, payment tokens, MFA secrets) with an authenticated cipher (AES-256-GCM / libsodium) and keys in a secret manager or KMS. If lookups by the value are needed, store a keyed hash (HMAC) next to the ciphertext. Disk/storage encryption is the baseline, not the answer. Implementing field encryption needs a migration and a key-management decision → usually `proposed` + owner action. |
| C16 | **Access audit trail**: who read or changed which record, when, from where — reads included, not just writes. Logs contain identifiers only, never the data itself. Audit records go to an append-only store with a defined retention. **No special-category data in application logs, error reports, analytics or URLs** (query strings end up in proxy and partner logs). Existing logs that already contain such data are an owner action (purge/restrict according to the retention policy). |
| C14 | Error responses and error trackers (Sentry etc.) must not carry record contents; ORM errors often echo bound values (SQLAlchemy `hide_parameters=True`, Prisma error formatting). |
| C13 | Uploaded documents (reports, scans, IDs) are private by default: private storage, authorization on every download, `Content-Disposition: attachment`, no public static directory. |
| C19 | Backups are encrypted, access-restricted, and covered by the retention/erasure policy (an erasure request does not reach backups automatically — document how it is handled). |
| C08 | Every hop carrying the data is TLS with verification, including partner APIs and internal services. |
| C01 / C21 | MFA for staff/admin accounts that can read special-category data. Short idle and absolute session timeouts for shared clinic/office devices; sessions revoked on role change, password reset and staff departure. |
| C26 | Authenticated encryption with keys outside the codebase; no home-made crypto; TLS verification never disabled on hops that carry the data. |
| C28 | Regulated data does not go to an AI provider without a data-processing agreement and a decision by the owner (record it as an owner action); prompts and completions containing it are not logged; retrieval is filtered per user/tenant so one patient's or customer's records never answer another's question. |
| C30 | Tenant/organisation isolation on every query, cache, search index and export; erasure reaches derived copies (search indexes, caches, analytics, AI vector stores); retention periods are enforced by a job, not by intention; seed and test data contain no real personal data. |
| C31 / C34 | No regulated data in browser storage, client logs, crash reports or mobile local storage; screens showing it disable caching where the platform allows. |
| C33 | Third-party SDKs (analytics, chat widgets, error trackers) that see the data are listed for the owner as processors. |
| Data minimization | Generated documents (PDFs, exports) have a retention period; exports include only needed fields; identifiers are not sent to partners unless required (pseudonymize where possible). |

## Incident handling notes for the report
When a confirmed finding could already have exposed regulated data (an unauthenticated endpoint returning records, an IDOR on health data, public uploads), add an owner action to **check for past exploitation** (concrete log queries) and to **assess breach notification** with their legal contact. For reference, both KVKK (Turkey) and GDPR (EU) expect notification to the authority within 72 hours of becoming aware of a breach; HIPAA and sector rules differ. Do not state that a breach occurred — state what to check.

## Out of scope for this skill (say so, do not improvise)
Privacy notices/aydınlatma metni, consent, records of processing / VERBİS, data processing agreements, cross-border transfer mechanisms. Mention them once as owner/legal follow-ups when the data is clearly regulated.
