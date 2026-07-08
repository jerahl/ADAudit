# AD Audit Pro

Native Active Directory event logs scatter audit data across every domain
controller, with cryptic event IDs and no before-and-after context. **AD Audit
Pro** consolidates every change into a single searchable timeline, so you can
answer *"who changed this, when, and what did it look like before?"* in seconds
instead of hours.

## Features

- **Active Directory change auditing** — track changes to users, groups,
  computers, and OUs; see who made each change, when, and from where; compare
  before-and-after values for every modified attribute; monitor group
  membership changes.
- **Logon auditing** — successful and failed logons across all domain
  controllers, account lockouts with the source machine that triggered them,
  logon history per workstation, and interactive / remote desktop / network
  session types.
- **Password changes, resets, and lockouts** — who reset a password, whether it
  was self-service or admin-initiated, failed change attempts, brute-force
  alerts, and password summary reports.
- **Group Policy change auditing** — GPO creation, deletion, and setting-level
  changes with before/after values; link, unlink, and enforcement updates
  across sites, domains, and OUs.
- **Entra ID & Microsoft 365 activity** — Entra user/group changes, role
  assignments, Exchange mailbox permission and forwarding changes, and
  SharePoint permission activity, unified with the on-prem timeline.
- **Real-time alerts** — 8 pre-built rules (privileged group changes,
  brute-force attacks, lockouts, GPO edits, Entra admin role grants, mailbox
  forwarding, mass deletions) plus custom rules with threshold conditions,
  delivered by email the moment they fire.

## Quick start

On **Node.js ≥ 22.13** there is nothing to install — the app uses the built-in
`node:sqlite`:

```bash
npm run seed    # load 90 days of realistic demo data (safe to re-run)
npm start       # serve the app on http://localhost:3000
```

On **Node.js 18 or 20**, run `npm install` first — it pulls in the
`better-sqlite3` fallback driver (same API, used automatically when
`node:sqlite` is unavailable):

```bash
npm install && npm run seed && npm start
```

Open <http://localhost:3000>. To start fresh with new demo data:
`SEED_FORCE=1 npm run seed`.

## Architecture

```
collectors (PowerShell on each DC)             browser
        │  POST /api/events                       │
        ▼                                         ▼
┌──────────────────────────────────────────────────────┐
│ server/index.js   dependency-free HTTP + JSON API    │
│ server/alerts.js  rule engine (fires on ingest)      │
│ server/smtp.js    email delivery for alerts          │
│ server/db.js      SQLite (node:sqlite, WAL)          │
└──────────────────────────────────────────────────────┘
        data/adaudit.db          public/  (SPA, no build step)
```

Every event is one row: `ts, category, action, status, actor, target,
target_type, source, dc, event_id, details(JSON)`. Attribute diffs live in
`details.changes: [{attribute, before, after}]` and render as before/after
tables in the UI.

## Collecting real events

1. Enable auditing via GPO (Advanced Audit Policy Configuration): *Audit
   account management*, *Audit logon events*, *Audit directory service
   changes*.
2. On each domain controller, schedule
   [`collectors/Send-ADAuditEvents.ps1`](collectors/Send-ADAuditEvents.ps1)
   every 1–5 minutes:

   ```powershell
   .\Send-ADAuditEvents.ps1 -ServerUrl "http://adaudit.yourdomain:3000" -ApiKey "<key>"
   ```

   The script maps Windows Security event IDs (4720, 4728, 4625, 4740, …) to
   normalized audit events, keeps a bookmark so nothing is sent twice, and
   batches POSTs to the API. Set the API key under **Settings → Event
   ingestion**.

   Run the collector on **every domain controller** — each one reports
   independently under its own name. Ingestion is idempotent per DC: events
   carry the event log's `record_id`, and the server enforces a unique
   `(dc, record_id)` key, so collector retries or bookmark resets never create
   duplicates. The dashboard's **Data sources** card shows each DC's last
   event and 24-hour volume, so a collector that stops reporting is visible
   immediately, and every event view can be filtered to a single DC.
3. For Entra ID / M365, forward audit records from the Microsoft Graph or the
   unified audit log to the same endpoint with `category: "cloud"`.

### Ingestion API

```bash
curl -X POST http://localhost:3000/api/events \
  -H "Content-Type: application/json" \
  -d '{"category":"change","action":"User Modified","actor":"admin1",
       "target":"jdoe","target_type":"User","source":"WS-101","dc":"DC01",
       "event_id":4738,
       "details":{"changes":[{"attribute":"title","before":"Analyst","after":"Manager"}]}}'
```

Accepts a single event, an array, or `{"events": [...]}` (max 5000 per batch).
Categories: `change`, `logon`, `password`, `gpo`, `cloud`. Alert rules are
evaluated synchronously on ingest.

## API overview

| Endpoint | Description |
|---|---|
| `GET /api/summary` | Dashboard tiles + daily series |
| `GET /api/events` | Search/filter with `category, q, action, actor, target, status, from, to, page, limit` |
| `POST /api/events` | Ingest events (optional `X-Api-Key`) |
| `GET/POST/PUT/DELETE /api/rules` | Alert rule management |
| `GET /api/alerts`, `POST /api/alerts/:id/ack` | Triggered alerts |
| `GET /api/reports/passwords` | Password summary report |
| `GET/PUT /api/settings` | SMTP + ingestion settings |

## Email alerts

Configure SMTP under **Settings** (plain relay on port 25 or implicit TLS on
port 465; `AUTH LOGIN` supported). Each rule can override the default recipient.
Alerts always appear in the in-app **Alerts** view regardless of email
configuration.

## Notes

- All demo data is fictional (`district.local`).
- The database lives in `data/adaudit.db`; delete it to reset everything.
