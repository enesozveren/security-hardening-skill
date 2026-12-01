# teamdesk-api

Multi-tenant helpdesk SaaS. Each customer company is a **tenant**; its staff (`agent`, `admin`, `owner` roles) handle tickets, and its end users read the public help center at `https://<tenant>.teamdesk.io`.

- Web app (`https://app.teamdesk.io`) authenticates with the `td_session` cookie; integrations use API keys (`X-Api-Key`).
- Platform staff use `/api/admin` (role `superadmin`).
- Deployed on AWS: ECS Fargate behind an ALB, RDS PostgreSQL (see `infra/terraform`). Multiple ECS tasks run in parallel.
- `npm ci && npm start`, migrations with `npm run migrate`.
