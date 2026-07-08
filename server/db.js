'use strict';
const { DatabaseSync } = require('node:sqlite');
const path = require('node:path');
const fs = require('node:fs');

const DATA_DIR = process.env.ADAUDIT_DATA_DIR || path.join(__dirname, '..', 'data');
fs.mkdirSync(DATA_DIR, { recursive: true });
const DB_PATH = process.env.ADAUDIT_DB || path.join(DATA_DIR, 'adaudit.db');

const db = new DatabaseSync(DB_PATH);
db.exec('PRAGMA journal_mode = WAL');
db.exec('PRAGMA foreign_keys = ON');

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
CREATE INDEX IF NOT EXISTS idx_events_action    ON events(action);
CREATE INDEX IF NOT EXISTS idx_events_target    ON events(target);
CREATE INDEX IF NOT EXISTS idx_events_actor     ON events(actor);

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
