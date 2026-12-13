# notebox-api

Backend for Notebox, a small shared-notes app for teams. Users belong to workspaces; every note has an owner and a workspace.

- Node 20, Express 4, PostgreSQL 16.
- Deployed on a single VM: `node src/server.js` listens on port 8080 behind the hosting provider's TLS load balancer.
- Configuration comes from environment variables (`DATABASE_URL`, `JWT_SECRET`); see `.env.example`.

## API

| Method | Path | Auth | Notes |
|---|---|---|---|
| GET | /api/health | public | liveness probe |
| POST | /api/auth/register | public | |
| POST | /api/auth/login | public | rate limited |
| GET | /api/notes | user | own notes |
| GET | /api/notes/search?q= | user | own notes, title search |
| GET | /api/notes/:id | user | owner only |
| PATCH | /api/notes/:id | user | owner only |
| DELETE | /api/notes/:id | user | owner only |
| PATCH | /api/me | user | display name and bio |
| GET | /api/export/notes.csv?workspace= | user | workspace notes as CSV |
| GET | /api/admin/users | admin | all users |
| GET | /api/admin/workspaces/:id/notes | admin | any workspace |
| DELETE | /api/admin/users/:id | admin | delete a user and their notes |
