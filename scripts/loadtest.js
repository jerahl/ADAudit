'use strict';
// Load test / benchmark for AD Audit Pro's storage engine.
//
//   node scripts/loadtest.js [totalEvents] [days]
//
// Simulates a large environment by generating realistic audit events and
// pushing them through the SAME code path the API uses (insert + rollup +
// alert evaluation), then measures dashboard/report query latency against the
// resulting table. It writes to a throwaway database so it never touches your
// real data:
//
//   ADAUDIT_DB=/tmp/adaudit-bench.db node scripts/loadtest.js 5000000 30
//
// Defaults: 2,000,000 events spread over 14 days — roughly a mid-size district
// day of full logon auditing, times two weeks.
const path = require('node:path');

// Force a scratch DB unless the caller set one, so we never clobber real data.
if (!process.env.ADAUDIT_DB) {
  process.env.ADAUDIT_DB = path.join(process.env.TMPDIR || '/tmp', `adaudit-bench-${process.pid}.db`);
}
const { db, DB_PATH } = require('../server/db');
const { ensureBuiltinRules, evaluateEvent } = require('../server/alerts');
const rollup = require('../server/rollup');

const TOTAL = parseInt(process.argv[2] || '2000000', 10);
const DAYS = parseInt(process.argv[3] || '14', 10);
const BATCH = 5000;

// Deterministic PRNG (mulberry32 — stays within 32-bit via Math.imul) so runs
// are comparable and record_ids are well-distributed (no false dedup hits).
let rng = 123456789 >>> 0;
const rand = () => {
  rng = (rng + 0x6d2b79f5) | 0;
  let t = Math.imul(rng ^ (rng >>> 15), 1 | rng);
  t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
  return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
};
const pick = (a) => a[Math.floor(rand() * a.length)];
const ri = (a, b) => a + Math.floor(rand() * (b - a + 1));

const DCS = ['DC01', 'DC02', 'DC03', 'DC04', 'DC05'];
const WS = Array.from({ length: 5000 }, (_, i) => `WS-${1000 + i}`);
const USERS = Array.from({ length: 16000 }, (_, i) => `user${i}`);
// Realistic mix: logon-heavy, with a slice of failures and a long tail of
// changes/password/gpo/cloud.
function makeEvent(tsMs) {
  const r = rand();
  const ts = new Date(tsMs).toISOString();
  const u = pick(USERS);
  if (r < 0.80) return { ts, category: 'logon', action: 'Logon Success', status: 'Success', actor: u, target: u, source: pick(WS), dc: pick(DCS), event_id: 4624, record_id: ri(1, 2e9) };
  if (r < 0.90) return { ts, category: 'logon', action: 'Logoff', status: 'Success', actor: u, target: u, source: pick(WS), dc: pick(DCS), event_id: 4634, record_id: ri(1, 2e9) };
  if (r < 0.95) return { ts, category: 'logon', action: 'Logon Failed', status: 'Failure', actor: u, target: u, source: pick(WS), dc: pick(DCS), event_id: 4625, record_id: ri(1, 2e9) };
  if (r < 0.965) return { ts, category: 'password', action: 'Password Changed', status: 'Success', actor: u, target: u, source: pick(WS), dc: pick(DCS), event_id: 4723, record_id: ri(1, 2e9) };
  if (r < 0.975) return { ts, category: 'logon', action: 'Account Locked Out', status: 'Failure', actor: 'SYSTEM', target: u, source: pick(WS), dc: pick(DCS), event_id: 4740, record_id: ri(1, 2e9) };
  if (r < 0.99) return { ts, category: 'change', action: pick(['User Modified', 'Group Member Added', 'Group Member Removed']), status: 'Success', actor: pick(['it.admin', 'hd.jvance']), target: pick(['Faculty', 'Students 2026', u]), source: 'ADMIN-CONSOLE', dc: pick(DCS), event_id: 4738, record_id: ri(1, 2e9) };
  return { ts, category: 'cloud', action: 'Entra User Modified', status: 'Success', actor: 'sync', target: `${u}@district.local`, dc: 'Entra ID' };
}

const insert = db.prepare(`
  INSERT OR IGNORE INTO events (ts, category, action, status, actor, target, target_type, source, dc, event_id, record_id, details)
  VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`);

function ingestBatch(events) {
  const stored = [];
  db.exec('BEGIN');
  try {
    for (const ev of events) {
      const res = insert.run(ev.ts, ev.category, ev.action, ev.status, ev.actor || null, ev.target || null,
        null, ev.source || null, ev.dc || null, ev.event_id || null, ev.record_id || null, null);
      if (res.changes === 0) continue;
      const s = { id: Number(res.lastInsertRowid), ts: ev.ts, category: ev.category, action: ev.action, status: ev.status, actor: ev.actor, target: ev.target, source: ev.source, dc: ev.dc };
      evaluateEvent(s, { quiet: true });
      stored.push(s);
    }
    rollup.applyRollup(stored);
    db.exec('COMMIT');
  } catch (e) { db.exec('ROLLBACK'); throw e; }
  return stored.length;
}

function fmt(n) { return n.toLocaleString(); }
function ms(t) { return `${t.toFixed(1)} ms`; }

async function main() {
  console.log(`Load test: ${fmt(TOTAL)} events over ${DAYS} days → ${DB_PATH}`);
  ensureBuiltinRules();

  const spanMs = DAYS * 86400000;
  const startTs = Date.now() - spanMs;
  const t0 = process.hrtime.bigint();
  let done = 0, lastLog = 0;
  while (done < TOTAL) {
    const n = Math.min(BATCH, TOTAL - done);
    const events = new Array(n);
    for (let i = 0; i < n; i++) events[i] = makeEvent(startTs + Math.floor(((done + i) / TOTAL) * spanMs));
    ingestBatch(events);
    done += n;
    if (done - lastLog >= 200000) { lastLog = done; process.stdout.write(`\r  ingested ${fmt(done)} / ${fmt(TOTAL)}`); }
  }
  const ingestSec = Number(process.hrtime.bigint() - t0) / 1e9;
  process.stdout.write('\n');

  const rows = db.prepare('SELECT COUNT(*) AS n FROM events').get().n;
  const rollupRows = db.prepare('SELECT COUNT(*) AS n FROM events_daily').get().n;
  console.log(`\nIngest:  ${fmt(rows)} rows in ${ingestSec.toFixed(1)} s = ${fmt(Math.round(rows / ingestSec))} events/sec`);
  console.log(`Rollup:  ${fmt(rollupRows)} daily rows (dashboards read these, not the ${fmt(rows)} raw rows)`);

  // Time the read paths the UI hits.
  const time = (label, fn) => {
    const s = process.hrtime.bigint();
    const r = fn();
    const took = Number(process.hrtime.bigint() - s) / 1e6;
    console.log(`  ${label.padEnd(42)} ${ms(took).padStart(12)}`);
    return r;
  };
  console.log('\nQuery latency:');
  time('dashboard tiles (rollup)', () => rollup.readTiles());
  time('dashboard 14-day series (rollup)', () => rollup.readSeries(14));
  time('top actions 7d (rollup)', () => rollup.readTopActions(7));
  time('data sources (rollup)', () => rollup.readSources());
  time('password report summary (rollup)', () => rollup.readPasswordSummary(30));
  const since1d = new Date(Date.now() - 86400000).toISOString();
  time("events: failed logons today, page 1", () =>
    db.prepare(`SELECT * FROM events WHERE action='Logon Failed' AND ts>=? ORDER BY ts DESC LIMIT 50`).all(since1d));
  time('events: filter one account (indexed)', () =>
    db.prepare(`SELECT * FROM events WHERE target=? ORDER BY ts DESC LIMIT 50`).all(pick(USERS)));
  time('events: capped count for pager', () =>
    db.prepare(`SELECT COUNT(*) AS n FROM (SELECT 1 FROM events WHERE category='logon' AND ts>=? LIMIT 10001)`).get(since1d));

  const bytes = db.prepare('SELECT (SELECT page_count FROM pragma_page_count) * (SELECT page_size FROM pragma_page_size) AS b').get().b;
  console.log(`\nDatabase size: ${(bytes / 1e9).toFixed(2)} GB for ${fmt(rows)} events (${(bytes / rows).toFixed(0)} bytes/event)`);
  console.log(`Projected at this rate: ${(bytes / rows * 1e6 / 1e9).toFixed(1)} GB per million events.`);
}

main().then(() => process.exit(0), (e) => { console.error(e); process.exit(1); });
