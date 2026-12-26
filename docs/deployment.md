# Deployment guide

[Local setup](../README.md#run-the-demo) · [Database](database.md) · [Security](../SECURITY.md)

Start with the local demo. A hosted installation needs a frontend, a running API, a database and a private place for files. Check storage retention, sleep policies, quotas and billing before choosing a host. This guide assumes no particular free plan.

## Vercel training workspace

The hosted simulator uses the original Vite frontend and the [FastAPI entry point](../api/index.py) on the same origin. The public scenario stays separate from saved incidents. This configuration is intended for one small training team and fictional data only.

- Build with `npm --prefix frontend ci` and `npm --prefix frontend run build`. Copy the **contents** of `frontend/dist/` to a clean `public/` directory. Deploy from the repository root with [vercel.json](../vercel.json), the root runtime requirements, the API entry point, and the backend app, reference datasets, Alembic configuration and migrations. Never upload local settings, caches or storage.
- Use a dedicated private Blob store per environment. Only the backend should receive `BLOB_READ_WRITE_TOKEN`. Set the exact HTTPS frontend origin in the entry point if hosting on a different domain.
- The first initialization of an empty store requires server-side `TRAINING_LEAD`, `TRAINING_NAME` and `TRAINING_INITIAL_HASH`. Generate a salted hash privately with the application's `hash_password` helper. The [training initializer](../backend/app/db/training.py) creates one lead with a required password change and eight simulated cases. After the first successful readiness check, disable the initial hash and redeploy. A populated store loads its existing records.
- Each function restores SQLite and associated files into temporary storage. Changes are saved in versioned private snapshots. Conflicting writes can return 503. Refresh before retrying. Only a few recent versions are retained, so use separate backups if needed. Never share the store between projects.
- Function request sizes, timeouts, Blob operations and storage have limits. Keep uploads small. Live events and login throttling are process-local. For larger teams use the PostgreSQL service configuration below, persistent file storage, shared event transport and centralized rate limiting.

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
