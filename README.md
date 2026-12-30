# Packet Patrol

**A banking incident response simulator for security operations teams.**

![Python 3.11–3.12, FastAPI, React, TypeScript, PostgreSQL and SQLite](docs/assets/stack.svg)

At 09:02, a bank service account fails to sign in several times. Five minutes later it succeeds from an unfamiliar address. By 09:14, someone has staged 2,450 customer records. Did any data leave the bank? What evidence would justify suspending the account?

Packet Patrol lets analysts and leads work through those questions together. Analysts can map events to MITRE ATT&CK, inspect evidence and propose a response. A second operator reviews the request before the simulator changes a mock asset. The team can verify the timeline and export a PDF report or STIX data.

**[Open the live demo](https://packet-patrol-soc.vercel.app/demo)** · [Run locally](#run-the-demo) · [Screenshot tour](docs/walkthrough.md) · [Architecture](docs/architecture.md) · [API guide](docs/api.md) · [Deployment](docs/deployment.md)

![Lead dashboard showing six synthetic incidents, severity distribution, review deadlines and pending approvals](docs/screenshots/dashboard.png)

The [hosted simulator](https://packet-patrol-soc.vercel.app/) offers an interactive training case with local-only decisions and a separate [operator sign-in](https://packet-patrol-soc.vercel.app/login). Use synthetic data only. Run a local copy to create your own lead account.

## Choose a starting point

| Experience | What you can try | What gets saved |
| --- | --- | --- |
| Public demo | Trace a single incident from triage and evidence verification through simulated lead review, recovery and a printable report | No changes to the incident queue |
| Scenario workbench | Sign in and rehearse one of 19 scenarios | Rehearsals stay separate from saved cases |
| Operator console | Create an incident, attach evidence, request a decision and generate a report | Case records in the database, evidence and PDFs in private storage |

All banking actions are simulated. The 72-hour review clock is a training aid. Use fictional records throughout.

## Run the demo

Use Python 3.11 or 3.12, Node.js 20 and npm. Start in the repository root. On Windows, run these commands in PowerShell.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
if (!(Test-Path .env)) { Copy-Item .env.example .env }
python -m pip install -r backend/requirements.txt
npm --prefix frontend ci
python scripts/seed_db.py --fresh
python run.py
```

On macOS or Linux, use a shell in the repository root.

```sh
python3 -m venv .venv
source .venv/bin/activate
cp -n .env.example .env
python -m pip install -r backend/requirements.txt
npm --prefix frontend ci
python scripts/seed_db.py --fresh
python run.py
```

Open the [scenario demo](http://127.0.0.1:5173/demo) without a login. Inspect [API documentation](http://127.0.0.1:8000/docs) or [readiness](http://127.0.0.1:8000/api/v1/ready). Press Ctrl+C in the launcher to stop the services. Windows users can also run `start.bat` from the activated environment after setup.

The default demo engine runs without a Gemini key. Store private settings in the root `.env` file. The local configuration creates SQLite data, generated reports and evidence under `storage/`. Keep those files out of version control.

## What the setup creates

The first run applies seven schema migrations, loads the offline reference catalog and creates four simulated infrastructure assets and three fictional bank identities. These identities have no login credentials. The operator directory, incident queue, audit history, evidence and reports start empty.

Use `--fresh` for the first installation. It stops if it detects existing operators, activity or stored evidence and reports. It never resets a database. For ordinary restarts, run `python run.py`. For an upgrade of a managed database, back it up first and run `python scripts/seed_db.py` without the flag. Read [database setup and verification](docs/database.md) before pointing the app at PostgreSQL.

## Create the first lead

Skip this step for the public demo. In a second terminal, activate the same virtual environment. Start in the project root and run the following commands after the database migration.

```sh
cd backend
python -m app.db.bootstrap
cd ..
```

The command prompts for a username, full name, email and personal password. It hides password input and stops if the database already has an operator. Choose a password of 12 to 256 characters. Never pass passwords as command arguments.

Sign in at [the operator console](http://127.0.0.1:5173/login). A lead can create other operators from User Management. Those operators receive a temporary password from the lead and must set a personal password at first sign-in. Share each temporary password privately.

Read [the security and configuration notes](SECURITY.md) before connecting external services. This build targets local testing.

## Repository layout

| Path | Purpose |
| --- | --- |
| `frontend/src/` | React and TypeScript dashboard, scenario workbench and API client |
| `backend/app/` | FastAPI routes, SQLAlchemy models, response workflows and analysis providers |
| `backend/migrations/` | Alembic database revisions |
| `backend/tests/` | Automated tests for accounts, incidents, evidence, reports and scenarios |
| `backend/data/` | Reference snapshots for MITRE ATT&CK and the knowledge base |
| `scripts/` | Database installation entry point |

## Development

See [Contributing](CONTRIBUTING.md) for local checks, [the database guide](docs/database.md) for migration tests and [deployment](docs/deployment.md) for Docker Compose and hosting requirements.

## Team

A five-person team built Packet Patrol for the Microsoft Innovate Hackathon 2026.

### Team members on GitHub

- [Divesh Kumar Dubey](https://github.com/Divesh-Kumar01)
- [Agrim Verma](https://github.com/agrimvermaac)

## Attribution

See the supplied [license file](LICENSE). The [MITRE ATT&CK](https://attack.mitre.org/) reference data and [NIST publications](https://csrc.nist.gov/publications) come from their respective publishers.
