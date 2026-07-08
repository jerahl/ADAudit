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
- **Authentication & roles** — every page requires a login. Two roles:
  **admin** (manage rules, settings, users, and data) and **auditor**
  (read-only). Passwords are scrypt-hashed; sessions are server-side, stored
  only as hashes, in httpOnly `SameSite=Lax` cookies.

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

Open <http://localhost:3000>. On first run the app prompts you to **create the
administrator account** — after that, everyone signs in. To start fresh with new
demo data: `SEED_FORCE=1 npm run seed`.

## Accounts & access control

- **First run**: the setup screen creates the first admin. Alternatively, create
  accounts from the CLI (the first one defaults to admin):

  ```bash
  npm run useradd -- alice --admin                  # prompts nothing; prints a generated password
  npm run useradd -- bob --role auditor --password 'a-strong-passphrase'
  ```

- **Roles**: **admin** can change rules, settings, users, and purge data;
  **auditor** has read-only access to every view. Admins manage accounts under
  **Users**; anyone can change their own password from the sidebar account menu.
- **Sessions** last 12 hours and can be revoked by deleting the user. A failed-login
  throttle locks an IP after repeated failures.
- **Non-interactive bootstrap** (automation): set `ADAUDIT_ADMIN_USER` and
  `ADAUDIT_ADMIN_PASSWORD`; an admin is created on startup if no users exist.

## Removing demo data

Seeded sample rows are tagged, so you can drop them while keeping anything a
collector has ingested:

- **In the UI**: **Settings → Data management → Remove demo data** (or *Remove
  ALL data* to wipe everything).
- **From the CLI**:

  ```bash
  npm run reset              # remove demo/sample data only, keep real events
  npm run reset -- --all --yes   # wipe ALL events and triggered alerts
  ```

## Architecture

```
collectors (PowerShell on each DC)             browser
        │  POST /api/events                       │
        ▼                                         ▼
┌──────────────────────────────────────────────────────┐
│ server/index.js   HTTP + JSON API, cookie sessions   │
│ server/auth.js    scrypt passwords, sessions, roles  │
│ server/alerts.js  in-memory rule engine (no per-event I/O) │
│ server/rollup.js  daily rollups + retention pruning  │
│ server/smtp.js    email delivery for alerts          │
│ server/db.js      SQLite (node:sqlite / better-sqlite3) │
└──────────────────────────────────────────────────────┘
        data/adaudit.db          public/  (SPA, no build step)
```

Every event is one row: `ts, category, action, status, actor, target,
target_type, source, dc, event_id, details(JSON)`. Attribute diffs live in
`details.changes: [{attribute, before, after}]` and render as before/after
tables in the UI.

## Scaling & performance

Built to handle a large environment (e.g. ~16,000 users and 5,000 desktops,
where full logon auditing produces **millions of events per day**). Three
design choices keep it fast as the events table grows into the hundreds of
millions:

- **Pre-aggregated rollups.** Every dashboard tile, chart, and report summary
  reads from a small per-day rollup table (`events_daily`), maintained
  incrementally on ingest — never by scanning the raw events. Dashboard queries
  stay **sub-2 ms whether the table holds 2 million or 500 million rows**.
- **In-memory alert engine.** Rules and their sliding-window counters live in
  memory, so evaluating an event does **zero database reads** — no per-event
  `COUNT` query. The only write is the (deduplicated, rare) alert itself.
- **Composite `(column, ts)` indexes + capped counts.** Filtered event lookups
  are index range scans; the pager counts only up to 10,000 rather than scanning
  a giant filtered set.

Verified with the bundled benchmark (writes to a throwaway DB):

```bash
npm run loadtest -- 5000000 30     # 5M events across 30 days
```

Representative result (single core): ~11–15k events/sec ingested through the
full path (insert + alert eval + rollup), all dashboard/report queries **under
2 ms at 5 million rows**, ~0.35 GB per million events.

**Retention** keeps the raw table bounded — old events are pruned in the
background while the tiny rollups are kept for long-term charts:

| Env var | Default | Purpose |
|---|---|---|
| `ADAUDIT_RETENTION_DAYS` | `90` | Days of raw events to keep (`0` = forever) |
| `ADAUDIT_ROLLUP_RETENTION_DAYS` | `731` | Days of daily rollups to keep |
| `ADAUDIT_CACHE_KB` | `131072` | SQLite page cache (KB) |

**When to outgrow SQLite.** A single node on SQLite comfortably covers a
district of this size. If you later need *multiple* app servers writing
concurrently, or sustained ingest far beyond a few million events/day, move the
store to PostgreSQL — the schema and queries port directly. Until then, one
process with WAL and these rollups is simpler to run and fast.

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
   ingestion** — collectors authenticate with it via the `X-Api-Key` header, so
   they never need a user account. (With no key set, only a signed-in operator
   can post events.)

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

All endpoints require an authenticated session except `POST /api/events` (API
key or session) and the auth endpoints. Admin-only routes are marked ★.

| Endpoint | Description |
|---|---|
| `POST /api/auth/login` · `logout` · `me` | Session login/logout, current user |
| `POST /api/auth/setup` | Create the first admin (first run only) |
| `GET /api/summary` | Dashboard tiles + daily series |
| `GET /api/events` | Search/filter with `category, q, action, actor, target, status, dc, from, to, page, limit` |
| `POST /api/events` | Ingest events (`X-Api-Key` or session) |
| `DELETE /api/events?scope=demo\|all` ★ | Purge demo or all data |
| `GET /api/rules` · `POST/PUT/DELETE` ★ | Alert rule management |
| `GET /api/alerts` · `POST /api/alerts/:id/ack` ★ | Triggered alerts |
| `GET /api/reports/passwords` | Password summary report |
| `GET /api/settings` · `PUT` ★ | SMTP + ingestion settings |
| `GET/POST/PUT/DELETE /api/users` ★ | Operator account management |

## Email alerts

Configure SMTP under **Settings** (plain relay on port 25 or implicit TLS on
port 465; `AUTH LOGIN` supported). Each rule can override the default recipient.
Alerts always appear in the in-app **Alerts** view regardless of email
configuration.

## Production hardening (Linux)

`deploy/harden.sh` deploys the app as a hardened systemd service. By default it
performs only application-level hardening (nothing that can lock you out of the
box):

```bash
sudo deploy/harden.sh                 # dedicated user, sandboxed service, tight perms, admin bootstrap
sudo deploy/harden.sh --dry-run       # preview every action first
```

It creates a locked `adauditpro` system user, installs the app to
`/opt/adauditpro` (data dir `700`, database `600`), writes a `640` secrets file
with a generated ingest key, installs a sandboxed unit
([`deploy/adauditpro.service`](deploy/adauditpro.service): `ProtectSystem=strict`,
no capabilities, `SystemCallFilter=@system-service`, localhost-only bind), and
bootstraps the admin account.

Host-level changes that could disrupt access are **opt-in**:

```bash
sudo deploy/harden.sh \
  --firewall \                        # ufw: allow only SSH + 80/443
  --ssh \                             # disable SSH root login + password auth (keep a key!)
  --auto-updates \                    # unattended security upgrades
  --nginx adaudit.yourdomain.example  # install the TLS reverse-proxy vhost
```

The app binds to `127.0.0.1` only; terminate TLS at nginx
([`deploy/nginx-adauditpro.conf`](deploy/nginx-adauditpro.conf) — HSTS, CSP,
login rate-limiting). When behind the proxy the service runs with
`ADAUDIT_TRUST_PROXY=1` (real client IPs from `X-Forwarded-For`) and
`ADAUDIT_REQUIRE_HTTPS=1`.

## Notes

- All demo data is fictional (`district.local`).
- The database lives in `data/adaudit.db`; delete it to reset everything
  (accounts and sessions live there too).
