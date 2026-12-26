# Packet Patrol API

[All operations](routes.md) · [Local setup](../README.md#run-the-demo) · [Interactive API](http://127.0.0.1:8000/docs)

The local API prefix is `http://127.0.0.1:8000/api/v1`. Paths below are relative to that prefix. Use the interactive API to inspect the current request schemas and try each step.

## Explore without signing in

```sh
curl -fsS http://127.0.0.1:8000/api/v1/scenarios/public-demo
```

In PowerShell, use `Invoke-RestMethod http://127.0.0.1:8000/api/v1/scenarios/public-demo`. Look for `severity_score`, `severity_rationale` and `raw_input`. The scenario ID belongs to the demonstration. Creating a saved incident gives you a separate ID.

## Start a private session

1. [Create the first lead](../README.md#create-the-first-lead) if the workspace is empty.
2. Use `POST /auth/login` with JSON fields `username` and `password`. In the interactive API, select **Authorize** and enter the returned `access_token` as the bearer token. Other clients should send the header `Authorization: Bearer <access_token>`.
3. Check `GET /auth/me`. If using a temporary password, complete `POST /auth/change-password` before accessing cases. Keep the token private and finish with `POST /auth/logout`.

## Save an alert

Send this synthetic JSON to `POST /incidents`. The only required field is `raw_input`. You can also supply a JSON object or event array as its value.

```json
{
  "title": "Customer data export after unusual sign-in",
  "incident_type": "CREDENTIAL_COMPROMISE",
  "severity": "CRITICAL",
  "raw_input": "09:02 Repeated failed sign-ins for svc_db_replication. 09:07 Successful login from 198.51.100.45. 09:10 Unusual access to the customer database. 09:14 Export containing 2,450 fictional customer records staged."
}
```

Use the returned `id` as `{incident_id}`. Run the first two calls in order, then inspect the results.

| Method and path | Purpose |
| --- | --- |
| `POST /incidents/{incident_id}/analyze` | Triage the alert |
| `POST /incidents/{incident_id}/investigate` | Investigate the case |
| `GET /incidents/{incident_id}/findings` | Inspect the findings |
| `GET /incidents/{incident_id}/attack-path` | Trace the proposed sequence |
| `GET /incidents/{incident_id}/response-actions` | Find a proposed action and its ID |
| `GET /incidents/{incident_id}/timeline` | Review recorded events |
| `POST /incidents/{incident_id}/verify-chain` | Check timeline integrity |

## Review and export

Append `/request-approval` to `/incidents/{incident_id}/response-actions/{action_id}` and send a POST request. A separate lead reviews the request using POST with the suffix `/approve` or `/reject`. Use two different operator sessions. Only mock resources are affected.

Send `POST /reports` with the saved incident UUID in the JSON field `incident_id`. Fetch the returned `download_url` using the API origin and the same authorization header. That path already includes the API prefix. The PDF response includes `X-Report-SHA256` and `X-Verification-Seal`. For structured exchange, use `GET /incidents/{incident_id}/export/stix`.

## Troubleshooting

| Status | What to check |
| --- | --- |
| 401 | Session expiry or missing authorization header |
| 403 | Role, assignment or required password change |
| 404 | Resource ID and visibility to the current account |
| 413 | Evidence size, including the 10 MiB decoded limit |
| 422 | Payload fields and types in the OpenAPI schema |
| 429 | Pause before attempting another login |
