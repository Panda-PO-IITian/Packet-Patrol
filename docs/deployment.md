# Deployment guide

[Local setup](../README.md#run-the-demo) · [Database](database.md) · [Security](../SECURITY.md)

Start with the local demo. A hosted installation needs a frontend, a running API, a database and a private place for files. Check storage retention, sleep policies, quotas and billing before choosing a host. This guide assumes no particular free plan.

## Vercel training workspace

The hosted simulator uses the original Vite frontend and the [FastAPI entry point](../api/index.py) on the same origin. The public scenario stays separate from saved incidents. This configuration is intended for one small training team and fictional data only.

### Production releases

[PacketPatrol CI](../.github/workflows/ci.yml) releases the current main commit after both test jobs succeed. Keep automatic Git deployments disabled in Vercel to avoid bypassing the checks. Add a team-scoped Vercel token to GitHub Actions as the repository secret `VERCEL_TOKEN`. The workflow skips publishing with a warning if this secret is missing. Run the workflow manually on main after rotating secrets. The [redirect](../vercel.json) retains the original path on the canonical host.

### Existing workspace migration

1. Keep the original private Blob store attached with `BLOB_READ_WRITE_TOKEN`. Back up the latest training snapshot privately and pause edits during cutover. Do not use preview deployments against the production database or store.
2. Connect a dedicated empty PostgreSQL database with pgvector to Production. Use TLS and set `DATABASE_URL` for application traffic and `DATABASE_URL_UNPOOLED` for a direct migration connection. Both must point to the same database.
3. Deploy and check `/api/v1/ready`. The first workspace request upgrades the schema and copies the latest private SQLite snapshot under a PostgreSQL advisory lock. The importer checks schema, row counts and file hashes. It refuses an unrelated populated database. Existing sessions expire. Operators sign in again with their existing credentials.
4. Check `database_engine` for `postgresql`, verify case counts and download a saved report. Reports and uploads use private Blob objects. The old archives remain in place for recovery. A completed import blocks SQLite use if the database URL is later removed. Restore PostgreSQL connectivity instead of reverting to stale data. Keep the migration marker and configure separate database backups.

Until a database URL is attached, the existing simulator uses its private SQLite snapshots. Quotas, upload limits and function timeouts apply. Live events and login throttling are process-local.

### Gemini

Set `GEMINI_API_KEY` as a sensitive Production variable on Vercel and redeploy. The hosted backend selects `gemini-3.1-flash-lite` by default. Override with `GEMINI_MODEL` or set `AI_PROVIDER=demo` to disable external analysis. Never put keys in the frontend, repository or build logs. Use synthetic data only. Authenticated analysis can send incident data to Google. The read-only public demo uses a static scenario. Verify the provider at `/api/v1/ai/status` and confirm a synthetic triage returns Gemini mode without fallback.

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
