# FieldSync

Desktop client (Electron) and backend for field-service teams. Technicians open jobs, attach photos and sign-offs offline, and the app syncs to the FieldSync API when online.

```
desktop/   Electron app (main, preload, renderer)
backend/   Node API + worker, Dockerfiles, docker-compose for local dev
deploy/    Kubernetes manifests
infra/     Terraform (AWS: S3, IAM, RDS, ALB)
scripts/   Build and release helpers
.github/   CI and release workflows
```

## Desktop app

- Main window: the technician UI (`desktop/src/renderer`).
- Help window: release notes and help articles served from `https://help.fieldsync.example`.
- Customer portal window: hosted portal for sign-offs (`https://portal.fieldsync.example`).
- A small local helper server (`127.0.0.1:47831`) lets the FieldSync browser extension and the label printer utility read the current job.
- `fieldsync://` links (from dispatch emails) open a job or start an export.
- Updates are published to the update host by the release workflow and installed with `electron-updater`.

## Backend

Node 20 API (`backend/src`) and a background worker. Local development: `docker compose up` in `backend/`.

## Deployment

Kubernetes (`deploy/k8s`) on EKS; AWS resources in `infra/terraform` (see `infra/README.md`).
