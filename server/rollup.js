'use strict';
// Daily rollups: keep dashboards O(days) instead of O(events) so they stay fast
// with hundreds of millions of raw rows. events_daily holds per-day counts by
// (category, action, status, dc); it is updated incrementally as events are
// ingested and read by the summary/report endpoints.
const { db } = require('./db');

const upsertDaily = db.prepare(`
  INSERT INTO events_daily (day, category, action, status, dc, n) VALUES (?, ?, ?, ?, ?, ?)
  ON CONFLICT(day, category, action, status, dc) DO UPDATE SET n = n + excluded.n`);
const upsertDcStat = db.prepare(`
  INSERT INTO dc_stats (dc, last_ts) VALUES (?, ?)
  ON CONFLICT(dc) DO UPDATE SET last_ts = MAX(last_ts, excluded.last_ts)`);

const dayOf = (ts) => String(ts).slice(0, 10);
const utcDay = (msAgo = 0) => new Date(Date.now() - msAgo).toISOString().slice(0, 10);
const SEP = '\x00'; // NUL — never appears in a category/action/status/dc value

// Apply a batch of just-inserted events to the rollups. MUST be called inside
// the same transaction as the inserts. Aggregates in memory first so each
// distinct (day,cat,action,status,dc) key is one UPSERT regardless of batch size.
function applyRollup(events) {
  const deltas = new Map();
  const dcLast = new Map();
  for (const ev of events) {
    const dc = ev.dc || '';
    const key = [dayOf(ev.ts), ev.category, ev.action, ev.status, dc].join(SEP);
    deltas.set(key, (deltas.get(key) || 0) + 1);
    if (ev.dc) { const cur = dcLast.get(ev.dc); if (!cur || ev.ts > cur) dcLast.set(ev.dc, ev.ts); }
  }
  for (const [key, n] of deltas) {
    const [day, category, action, status, dc] = key.split(SEP);
    upsertDaily.run(day, category, action, status, dc, n);
  }
  for (const [dc, ts] of dcLast) upsertDcStat.run(dc, ts);
}

// Rebuild every rollup from the events table. Used after seeding or a data
// purge — a couple of grouped scans, run rarely.
function rebuildRollups() {
  db.exec('BEGIN');
  try {
    db.exec('DELETE FROM events_daily; DELETE FROM dc_stats;');
    db.prepare(`
      INSERT INTO events_daily (day, category, action, status, dc, n)
      SELECT substr(ts,1,10), category, action, status, COALESCE(dc,''), COUNT(*)
      FROM events GROUP BY 1,2,3,4,5`).run();
    db.prepare(`
      INSERT INTO dc_stats (dc, last_ts)
      SELECT dc, MAX(ts) FROM events WHERE dc IS NOT NULL GROUP BY dc`).run();
    db.exec('COMMIT');
  } catch (e) {
    db.exec('ROLLBACK');
    throw e;
  }
}

// ------------------------------------------------------------- read helpers
const sumSince = (sinceDay, extra = '', ...params) =>
  db.prepare(`SELECT COALESCE(SUM(n),0) AS n FROM events_daily WHERE day >= ?${extra ? ' AND ' + extra : ''}`).get(sinceDay, ...params).n;

function readTiles() {
  const today = utcDay();
  const d7 = utcDay(6 * 86400000); // inclusive 7-day window by calendar day
  return {
    eventsToday: sumSince(today),
    changesToday: sumSince(today, `category IN ('change','gpo','cloud')`),
    failedLogonsToday: sumSince(today, `action = 'Logon Failed'`),
    lockouts7d: sumSince(d7, `action = 'Account Locked Out'`),
    passwordActivity7d: sumSince(d7, `action IN ('Password Reset','Password Changed')`),
  };
}

function readSeries(days) {
  const rows = db.prepare(`
    SELECT day, category, SUM(n) AS n FROM events_daily WHERE day >= ? GROUP BY day, category`).all(utcDay((days - 1) * 86400000));
  const map = {};
  for (let i = days - 1; i >= 0; i--) {
    const day = utcDay(i * 86400000);
    map[day] = { day, change: 0, logon: 0, password: 0, gpo: 0, cloud: 0 };
  }
  for (const r of rows) if (map[r.day]) map[r.day][r.category] = r.n;
  return Object.values(map);
}

function readFailedByDay(days) {
  return db.prepare(`
    SELECT day, SUM(n) AS n FROM events_daily WHERE day >= ? AND action = 'Logon Failed'
    GROUP BY day ORDER BY day ASC`).all(utcDay((days - 1) * 86400000));
}

function readTopActions(days, limit = 8) {
  return db.prepare(`
    SELECT action, SUM(n) AS n,
           (SELECT category FROM events_daily d2 WHERE d2.action = d1.action ORDER BY day DESC LIMIT 1) AS category
    FROM events_daily d1 WHERE day >= ? GROUP BY action ORDER BY n DESC LIMIT ?`).all(utcDay((days - 1) * 86400000), limit);
}

function readSources() {
  // total + today's count from rollups; last_ts from dc_stats. All small scans.
  const totals = db.prepare(`SELECT dc, SUM(n) AS total FROM events_daily WHERE dc <> '' GROUP BY dc`).all();
  const today = utcDay();
  const todayRows = db.prepare(`SELECT dc, SUM(n) AS n FROM events_daily WHERE day = ? AND dc <> '' GROUP BY dc`).all(today);
  const todayMap = Object.fromEntries(todayRows.map((r) => [r.dc, r.n]));
  const lastMap = Object.fromEntries(db.prepare('SELECT dc, last_ts FROM dc_stats').all().map((r) => [r.dc, r.last_ts]));
  return totals.map((r) => ({ dc: r.dc, total: r.total, events24h: todayMap[r.dc] || 0, last_event: lastMap[r.dc] || null }))
    .sort((a, b) => a.dc.localeCompare(b.dc));
}

function readPasswordSummary(days) {
  const since = utcDay((days - 1) * 86400000);
  const one = (extra, ...p) => sumSince(since, extra, ...p);
  return {
    changed: one(`action = 'Password Changed'`),
    reset: one(`action = 'Password Reset'`),
    failed: one(`action = 'Password Change Failed'`),
    unlocked: one(`action = 'Account Unlocked'`),
    lockouts: one(`action = 'Account Locked Out'`),
  };
}

function readPasswordByDay(days) {
  return db.prepare(`
    SELECT day,
      SUM(CASE WHEN action = 'Password Changed' THEN n ELSE 0 END) AS changed,
      SUM(CASE WHEN action = 'Password Reset' THEN n ELSE 0 END) AS reset,
      SUM(CASE WHEN action = 'Account Locked Out' THEN n ELSE 0 END) AS lockouts
    FROM events_daily WHERE day >= ? AND category IN ('password','logon')
    GROUP BY day ORDER BY day ASC`).all(utcDay((days - 1) * 86400000));
}

// ------------------------------------------------------------- retention
// Delete raw events older than retentionDays in bounded chunks (short locks),
// keeping the rollups (which are retained rollupRetentionDays). Also trims old
// acknowledged alerts and expired rollup rows.
function pruneOldData(retentionDays, rollupRetentionDays) {
  const result = { events: 0, alerts: 0, rollups: 0 };
  if (retentionDays > 0) {
    const cutoff = new Date(Date.now() - retentionDays * 86400000).toISOString();
    const pick = db.prepare('SELECT id FROM events WHERE ts < ? ORDER BY id LIMIT 5000');
    const del = db.prepare('DELETE FROM events WHERE id = ?');
    for (;;) {
      const ids = pick.all(cutoff).map((r) => r.id);
      if (!ids.length) break;
      db.exec('BEGIN');
      try { for (const id of ids) del.run(id); db.exec('COMMIT'); }
      catch (e) { db.exec('ROLLBACK'); throw e; }
      result.events += ids.length;
      if (ids.length < 5000) break;
    }
  }
  if (rollupRetentionDays > 0) {
    const rollupCutoff = new Date(Date.now() - rollupRetentionDays * 86400000).toISOString().slice(0, 10);
    result.rollups = db.prepare('DELETE FROM events_daily WHERE day < ?').run(rollupCutoff).changes;
    const alertCutoff = new Date(Date.now() - rollupRetentionDays * 86400000).toISOString();
    result.alerts = db.prepare('DELETE FROM alerts WHERE ts < ? AND acknowledged = 1').run(alertCutoff).changes;
  }
  return result;
}

module.exports = {
  applyRollup, rebuildRollups, pruneOldData,
  readTiles, readSeries, readFailedByDay, readTopActions, readSources,
  readPasswordSummary, readPasswordByDay,
};
