'use strict';
const path = require('node:path');
const fs = require('node:fs');

// SQLite driver: prefer the built-in node:sqlite (Node >= 22.13, zero
// dependencies); fall back to the better-sqlite3 package on older Node.
// Both expose the same synchronous prepare/run/get/all/exec API.
let DatabaseSync;
if (process.env.ADAUDIT_SQLITE !== 'better-sqlite3') {
  try { ({ DatabaseSync } = require('node:sqlite')); } catch { /* older Node */ }
}
if (!DatabaseSync) {
  try {
    DatabaseSync = require('better-sqlite3');
  } catch {
    console.error(
      'AD Audit Pro needs a SQLite driver. Either:\n' +
      '  - run on Node.js >= 22.13 (uses the built-in node:sqlite, nothing to install), or\n' +
      `  - run "npm install" on this Node (${process.version}) to get the better-sqlite3 fallback.`
    );
    process.exit(1);
  }
}

const DATA_DIR = process.env.ADAUDIT_DATA_DIR || path.join(__dirname, '..', 'data');
fs.mkdirSync(DATA_DIR, { recursive: true });
const DB_PATH = process.env.ADAUDIT_DB || path.join(DATA_DIR, 'adaudit.db');

const db = new DatabaseSync(DB_PATH);
// Tuning for high ingest volume (millions of events/day). WAL lets readers and
// the writer proceed concurrently; NORMAL sync is durable enough under WAL and
// far faster; a large page cache + mmap keep hot indexes in memory; busy_timeout
// avoids spurious "database is locked" under contention.
db.exec('PRAGMA journal_mode = WAL');
db.exec('PRAGMA foreign_keys = ON');
db.exec('PRAGMA synchronous = NORMAL');
db.exec('PRAGMA busy_timeout = 10000');
db.exec('PRAGMA temp_store = MEMORY');
db.exec(`PRAGMA cache_size = ${process.env.ADAUDIT_CACHE_KB ? -Math.abs(parseInt(process.env.ADAUDIT_CACHE_KB, 10)) : -131072}`); // ~128 MB
db.exec('PRAGMA mmap_size = 268435456'); // 256 MB
db.exec('PRAGMA wal_autocheckpoint = 2000');

db.exec(`
CREATE TABLE IF NOT EXISTS events (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  ts          TEXT NOT NULL,
  category    TEXT NOT NULL,             -- change | logon | password | gpo | cloud
  action      TEXT NOT NULL,
  status      TEXT NOT NULL DEFAULT 'Success',
  actor       TEXT,
  target      TEXT,
  target_type TEXT,
  source      TEXT,                      -- originating workstation / IP
  dc          TEXT,                      -- DC or cloud service that recorded it
  event_id    INTEGER,
  details     TEXT                       -- JSON blob (attribute diffs, logon type, reasons, ...)
);
CREATE INDEX IF NOT EXISTS idx_events_ts        ON events(ts);
CREATE INDEX IF NOT EXISTS idx_events_cat_ts    ON events(category, ts);

CREATE TABLE IF NOT EXISTS alert_rules (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  name        TEXT NOT NULL,
  description TEXT DEFAULT '',
  severity    TEXT NOT NULL DEFAULT 'warning',   -- info | warning | serious | critical
  enabled     INTEGER NOT NULL DEFAULT 1,
  builtin     INTEGER NOT NULL DEFAULT 0,
  conditions  TEXT NOT NULL,                     -- JSON
  notify_email TEXT DEFAULT '',
  created_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alerts (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  rule_id      INTEGER,
  rule_name    TEXT,
  ts           TEXT NOT NULL,
  severity     TEXT NOT NULL,
  message      TEXT NOT NULL,
  event_ref    INTEGER,
  acknowledged INTEGER NOT NULL DEFAULT 0,
  email_status TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts);

CREATE TABLE IF NOT EXISTS settings (
  key   TEXT PRIMARY KEY,
  value TEXT
);

-- Operator accounts for the web UI. Collectors authenticate separately with
-- the ingest API key, so they never need a user row.
CREATE TABLE IF NOT EXISTS users (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  username      TEXT NOT NULL UNIQUE COLLATE NOCASE,
  password_hash TEXT NOT NULL,
  role          TEXT NOT NULL DEFAULT 'auditor',   -- admin | auditor
  created_at    TEXT NOT NULL,
  last_login    TEXT
);

-- Server-side sessions. Only the SHA-256 of the cookie token is stored, so a
-- database read never yields a usable session.
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  user_id    INTEGER NOT NULL,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  ip         TEXT,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);

-- Pre-aggregated daily counts so dashboards never scan the events table.
-- Maintained incrementally on ingest and retained longer than raw events, so
-- historical charts survive retention pruning. Cardinality stays small
-- (days × categories × actions × status × DCs).
CREATE TABLE IF NOT EXISTS events_daily (
  day      TEXT NOT NULL,
  category TEXT NOT NULL,
  action   TEXT NOT NULL,
  status   TEXT NOT NULL,
  dc       TEXT NOT NULL DEFAULT '',
  n        INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (day, category, action, status, dc)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_daily_action ON events_daily(action, day);

-- Last-seen timestamp per reporting source (collector health), kept even after
-- the source's raw events are pruned.
CREATE TABLE IF NOT EXISTS dc_stats (
  dc      TEXT PRIMARY KEY,
  last_ts TEXT
);
`);

// demo flag: 1 for seeded sample data, 0 for real ingested events. Lets the
// "remove demo data" purge delete only sample rows and keep real collector
// events. Existing rows default to 0.
try { db.exec('ALTER TABLE events ADD COLUMN demo INTEGER NOT NULL DEFAULT 0'); } catch { /* already migrated */ }

// Composite (column, ts) indexes so the common "filter by X within a time
// range, newest first" queries are index-only range scans at any table size.
// The older single-column indexes are dropped — they are strictly covered by
// these and would only slow inserts.
db.exec(`
  DROP INDEX IF EXISTS idx_events_action;
  DROP INDEX IF EXISTS idx_events_target;
  DROP INDEX IF EXISTS idx_events_actor;
  CREATE INDEX IF NOT EXISTS idx_events_action_ts ON events(action, ts);
  CREATE INDEX IF NOT EXISTS idx_events_target_ts ON events(target, ts);
  CREATE INDEX IF NOT EXISTS idx_events_dc_ts     ON events(dc, ts);
`);

// record_id = the Windows event log RecordId on the originating DC. Together
// with dc it dedupes collector re-sends (bookmark loss, retried batches) when
// ingesting from multiple domain controllers. NULLs (cloud events, older
// collectors) are exempt — SQLite treats NULLs as distinct in unique indexes.
try { db.exec('ALTER TABLE events ADD COLUMN record_id INTEGER'); } catch { /* already migrated */ }
db.exec('CREATE UNIQUE INDEX IF NOT EXISTS idx_events_dc_record ON events(dc, record_id)');

function getSetting(key, fallback = '') {
  const row = db.prepare('SELECT value FROM settings WHERE key = ?').get(key);
  return row ? row.value : fallback;
}

function setSetting(key, value) {
  db.prepare(`INSERT INTO settings (key, value) VALUES (?, ?)
              ON CONFLICT(key) DO UPDATE SET value = excluded.value`).run(key, String(value ?? ''));
}

module.exports = { db, getSetting, setSetting, DB_PATH };
