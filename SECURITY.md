# Packet Patrol security notes

## Before first use

Use a new database and a private storage directory. Startup seeds simulated banking records, knowledge and reference techniques. It creates no operator accounts. An existing database retains its accounts and passwords. Do not reuse historical SQLite files, backups, PostgreSQL volumes or old session data for a public installation.

The [first-lead command](README.md#create-the-first-lead) is for an administrator with terminal and database access. Run it once from a trusted terminal. Test identities live under `backend/tests/` and are excluded from the backend image.

## Access and sessions

- The public demonstration uses synthetic scenarios. Keep real customer information, credentials and confidential evidence out of the demo.
- Analysts work on incidents they own or are assigned. Leads manage accounts, assignments and approvals. A lead cannot approve their own requested response action.
- A temporary password permits profile retrieval, password change and sign-out. The API requires a personal password for workspace operations.
- Sessions expire after 24 hours. The backend stores token digests. The browser keeps the active token in session storage, accessible to JavaScript within the application origin. Sign out before leaving a shared machine.
- Password changes revoke the operator's other sessions. Disabling an account revokes all its sessions. The event stream checks access before sending data and on its heartbeat.
- The login limiter allows up to eight attempts per username in a minute and 60 per client address. Successful sign-in resets the username counter. Counters are local to a worker and reset on restart.

## Deploying beyond localhost

Set `ENVIRONMENT=production`, `DEBUG=false`, an explicit PostgreSQL `DATABASE_URL` and comma-separated HTTPS origins in `BACKEND_CORS_ORIGINS`. Use origins without a trailing slash. Keep the deployment private until database migrations, private persistent file storage, access controls and backups have been verified on the selected host.

Terminate HTTPS at a trusted proxy. Limit request sizes at the proxy before JSON parsing. The application checks decoded evidence against a 10 MiB limit. Configure trusted proxy addresses and shared rate limiting before adding workers. Live event subscriptions run in one process. Multiple workers require a shared event transport.

Use `AI_PROVIDER=demo` for offline scenarios. With `AI_PROVIDER=gemini`, the backend sends analysis inputs to an external service. Use only approved data. Configure `GEMINI_API_KEY` in backend secrets and verify model availability before enabling live analysis. Never put secrets in frontend variables, commits, screenshots or issue reports.

Keep database files, generated reports and evidence in private storage. A public code repository does not need these files. If a credential was shared, revoke it at the provider and replace it wherever it was configured.

## Reporting problems

Contact the project maintainers privately. Include the affected version, expected behavior and observed behavior using synthetic data. Omit passwords, access tokens, evidence and customer records.
