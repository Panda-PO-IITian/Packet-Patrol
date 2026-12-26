# Database setup and verification

## Local setup

After installing the Python dependencies, start in the repository root. Use the root `.env.example` as the template for a private `.env`. The SQLite default is `storage/packetpatrol.db`. Skip lead provisioning for a public demo.

| Task | Command |
| --- | --- |
| Prepare a new installation | `python scripts/seed_db.py --fresh` |
| Apply upgrades and add missing reference rows | `python scripts/seed_db.py` |
| Inspect the current revision | `python -m alembic -c backend/alembic.ini current` |
| Create the first lead in a trusted terminal | From `backend/`, run `python -m app.db.bootstrap` |
| Run the API and frontend | `python run.py` |

The current migration is `007_assignment_integrity`. It links assignments to operators and indexes workspace filters. It stops on unresolved assignments so an administrator can review them. The API checks the current migration before loading reference data. All migrations run through Alembic.

## Fresh workspace

Use a new database and a new private storage location for each independent installation. The fresh check rejects unrecognized tables, operator and activity rows, and existing files in the reports and evidence folders. It permits existing reference data. It does not certify the contents of an old database or sanitize it. Never import a historical backup into a public demo.

| Resource | Fresh count |
| --- | ---: |
| Operator accounts and sessions | 0 |
| Incidents, evidence, reports and audit entries | 0 |
| ATT&CK techniques in the supplied v19.2 snapshot | 697 |
| Training sources | 8 |
| Documents | 13 |
| Searchable passages | 20 |
| Simulated infrastructure assets | 4 |
| Mock banking identities | 3 |

The scenario catalog has 19 in-memory templates. The public demo requests one synthetic, read-only scenario. It does not select an incident from the live workspace. The offline search path calculates 384-dimensional features locally for both indexing and queries. The supplied training summaries are illustrative.

Repeated initialization inserts missing reference rows and preserves existing records. A prior deployment with different sample data can have different totals. Initializing a new database is the supported path for this release.

## PostgreSQL

Use a dedicated PostgreSQL database with pgvector available. The first migration enables the vector extension. If the application role cannot install it, have the database administrator enable it in that database first. Use a private `DATABASE_URL` for both setup and the API. The API accepts standard PostgreSQL provider URLs with libpq connection options through psycopg, and explicit `postgresql+asyncpg` URLs for the local Compose setup. SQLite and PostgreSQL use the same versioned schema. The PostgreSQL backend stores vectors as `vector(384)`.

Run migrations once before serving traffic. In a backend-only installation, use `python -m app.db.initialize --fresh` from the backend directory. Include the `data/` subdirectory alongside `app/` and configure `DATA_DIR` to its absolute path if the directory layout changes. Set `STORAGE_DIR` to a private persistent location. PDFs and uploaded evidence are stored separately from database rows. Back up both together.

## Automated checks

CI uses a new SQLite file and a disposable PostgreSQL service. The integration script rejects nonempty databases and requires explicit test flags. It runs setup twice, checks that the public demo writes no records, creates a synthetic lead and case, searches the knowledge base, generates a PDF and checks access after an API restart. The test leaves synthetic database records behind and discards its temporary files. Run this test only on disposable databases.
