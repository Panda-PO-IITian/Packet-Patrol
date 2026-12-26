# Deployment guide

[Local setup](../README.md#run-the-demo) · [Database](database.md) · [Security](../SECURITY.md)

Start with the local demo. A hosted installation needs a frontend, a running API, a database and a private place for files. Check storage retention, sleep policies, quotas and billing before choosing a host. This guide assumes no particular free plan.

## Public portfolio on Vercel

Select `frontend/` as the project root and keep the build settings from [vercel.json](../frontend/vercel.json). Leave `VITE_API_URL` unset for the read-only portfolio. The build loads a bundled copy of the synthetic public scenario on `/demo`. Visitors can inspect the case without an account. The clock and timestamps describe the recorded exercise. The public site links to the local setup for private operations.

To preview this build locally, run the following from the repository root after installing the frontend dependencies.

```sh
VITE_PORTFOLIO=true npm --prefix frontend run build
npm --prefix frontend run preview
```

To refresh the snapshot after a scenario change, run the full app locally in demo mode. Save only the response from `GET /api/v1/scenarios/public-demo` to `frontend/src/lib/public-demo.json`. Check that `is_demo` and `read_only` are true and review every field for synthetic content before committing. Never export a private case.

A build with an explicit `VITE_API_URL` uses the full API instead. Configure that value only after the services below are ready.

## Local Docker configuration

Compose runs PostgreSQL with pgvector, FastAPI and Caddy. Set a unique, randomly generated alphanumeric `POSTGRES_PASSWORD` in your private root `.env` before startup. Use a new PostgreSQL volume. Compose has its own database, independent of the local SQLite launcher.

```sh
docker compose up --build -d
docker compose exec backend python -m app.db.bootstrap
```

Run the second command only for initial private access after the API is ready. Open [the demo](http://localhost:5173/demo). Stop the stack with `docker compose down`. The PostgreSQL volume persists between runs.

Compose mounts the local `storage/` directory into the backend. Use a separate checkout for Compose if you already have local evidence or reports. The supplied [Compose file](../docker-compose.yml) uses development settings and loopback ports.

## Hosting the three services

1. **Database** — Provision an empty PostgreSQL database with pgvector available. Check the [migration requirements](database.md) before starting the API. Keep its connection string in backend secrets.
2. **Backend** — Build the [backend image](../backend/Dockerfile) with `backend/` as the build context. Mount private persistent storage at `/app/storage`. The image runs `alembic upgrade head` before starting Uvicorn on `PORT` (default 8000). Start a single instance and inspect migration logs before allowing traffic.
3. **Frontend** — For a separate static host such as Vercel, select `frontend/` as the project root. Set `VITE_API_URL` to the API's public HTTPS origin at build time. Install with `npm ci`, build with `npm run build` and publish `dist/`. Configure a fallback to `/index.html` for client routes such as `/demo` and `/login` while serving existing assets normally. Rebuild after changing the API origin.

### Backend settings

| Setting | Hosted value |
| --- | --- |
| `ENVIRONMENT`, `DEBUG` | `production`, `false` |
| `DATABASE_URL` | Private PostgreSQL connection URL with a supported driver |
| `BACKEND_CORS_ORIGINS` | Exact frontend HTTPS origins, comma separated, with no trailing slashes |
| `API_V1_STR` | `/api/v1` to match the client |
| `DATA_DIR` | `/app/data` in the backend image, containing the bundled references |
| `STORAGE_DIR` | `/app/storage` on a private writable volume |
| `AI_PROVIDER` | `demo` for keyless analysis |

Keep all credentials out of Vite variables. Leave Gemini disabled for the public exercise. Review [data handling and access controls](../SECURITY.md) before enabling an external provider.

## Before opening access

- Check that `GET /api/v1/ready` returns a JSON status of `ready`. Also check the API logs for database errors.
- Reload `/demo` directly and confirm the synthetic case appears. Open `/login` and confirm it reaches the correct API over HTTPS.
- For a private workspace, run `python -m app.db.bootstrap` once inside the backend container using a trusted interactive terminal. Check that the queue starts empty.
- Use two test operators to check case visibility, first-login password changes and approval separation. Verify that a saved synthetic case and its PDF survive a restart. Test a backup restore in isolation.
- Allow authenticated streaming at `/api/v1/stream/events` without proxy buffering. Keep one worker until live events and request throttling have shared infrastructure. Set request size limits at the proxy.
