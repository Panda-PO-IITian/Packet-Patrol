# Contributing to Packet Patrol

Follow the [local setup](README.md#run-the-demo) first. Keep changes focused on a single workflow and include a regression test for behavior changes. Use fictional incidents and reserved example addresses in fixtures and screenshots.

## Development checks

Run from the repository root with the virtual environment active. Use a disposable local database and demo mode for tests.

```sh
python -m ruff check backend
python -m pytest backend/tests
npm --prefix frontend run build
```

For schema changes, include an Alembic revision and run the [database checks](docs/database.md) on disposable databases. For UI changes, check the public demo and the affected operator role separately. For API changes, compare the [route index](docs/routes.md) with the running server's [OpenAPI schema](http://127.0.0.1:8000/openapi.json).

Describe the behavior you changed, how you tested it and any migration steps in your pull request. Keep generated reports, local settings and credentials out of commits. Follow [the security notes](SECURITY.md) for private reports.
