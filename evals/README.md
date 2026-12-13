# Evals

Deliberately vulnerable test applications used to measure the `security-hardening` skill.

**Everything here is intentionally insecure.** All credentials in these fixtures (`.env`, API keys, connection strings) are fake values made up for testing; they do not belong to any real account. Do not deploy these apps.

| Case | Mode | App | Ground truth |
|---|---|---|---|
| `express-api-harden` | harden | Express + PostgreSQL API | [ground-truth.md](express-api-harden/ground-truth.md) |
| `nextjs-shop-assess` | assess | Next.js 14 + NextAuth + Prisma | [ground-truth.md](nextjs-shop-assess/ground-truth.md) |
| `saas-api-assess` | assess | Multi-tenant SaaS, Express + knex, AWS | [ground-truth.md](saas-api-assess/ground-truth.md) |
| `ai-commerce-assess` | assess | Online shop + AI shopping assistant, Express/TypeScript, GraphQL, socket.io | [ground-truth.md](ai-commerce-assess/ground-truth.md) |
| `desktop-platform-assess` | assess | Electron desktop app + Docker/Kubernetes/Terraform/GitHub Actions deployment | [ground-truth.md](desktop-platform-assess/ground-truth.md) |
| `fastapi-clinic-harden` | harden | FastAPI clinic API with health data | [ground-truth.md](fastapi-clinic-harden/ground-truth.md) |
| `rejection-assurance-assess` | assess (batched verification) | Express notes API: four real bugs that look refuted at first glance | [ground-truth.md](rejection-assurance-assess/ground-truth.md) · [mechanism run](rejection-assurance-assess/mechanism-run.md) |

Each case folder: `prompt.md` (user prompt), `case.yaml`, `graders/` (one assertion per file), `ground-truth.md` (not shown to the agent under test), `files/` (the app), `place-files.sh` (copies the app and commits it so git history matters).
