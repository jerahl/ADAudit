'use strict';
// AD Audit Pro — dependency-free HTTP server + JSON API.
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { db, getSetting, setSetting } = require('./db');
const { evaluateEvent, ensureBuiltinRules } = require('./alerts');
const { sendMail } = require('./smtp');

const PORT = parseInt(process.env.PORT || '3000', 10);
const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const CATEGORIES = ['change', 'logon', 'password', 'gpo', 'cloud'];
const MIME = {
  '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png',
  '.json': 'application/json', '.ico': 'image/x-icon', '.woff2': 'font/woff2',
};

ensureBuiltinRules();

// ------------------------------------------------------------------ helpers
function json(res, code, data) {
  const body = JSON.stringify(data);
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(body);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let data = '';
    req.on('data', (c) => {
      data += c;
      if (data.length > 10 * 1024 * 1024) { reject(new Error('Body too large')); req.destroy(); }
    });
    req.on('end', () => {
      try { resolve(data ? JSON.parse(data) : {}); }
      catch { reject(new Error('Invalid JSON body')); }
    });
    req.on('error', reject);
  });
}

function buildEventFilters(q) {
  const clauses = [];
  const params = [];
  if (q.get('category')) {
    const cats = q.get('category').split(',').filter((c) => CATEGORIES.includes(c));
    if (cats.length) { clauses.push(`category IN (${cats.map(() => '?').join(',')})`); params.push(...cats); }
  }
  for (const [field, col] of [['action', 'action'], ['status', 'status'], ['target_type', 'target_type'], ['dc', 'dc']]) {
    if (q.get(field)) { clauses.push(`${col} = ?`); params.push(q.get(field)); }
  }
  for (const [field, col] of [['actor', 'actor'], ['target', 'target'], ['source', 'source']]) {
    if (q.get(field)) { clauses.push(`${col} LIKE ?`); params.push(`%${q.get(field)}%`); }
  }
  if (q.get('event_id')) { clauses.push('event_id = ?'); params.push(parseInt(q.get('event_id'), 10)); }
  if (q.get('from')) { clauses.push('ts >= ?'); params.push(q.get('from')); }
  if (q.get('to')) { clauses.push('ts <= ?'); params.push(q.get('to')); }
  if (q.get('q')) {
    clauses.push('(actor LIKE ? OR target LIKE ? OR action LIKE ? OR source LIKE ? OR details LIKE ?)');
    const like = `%${q.get('q')}%`;
    params.push(like, like, like, like, like);
  }
  return { where: clauses.length ? 'WHERE ' + clauses.join(' AND ') : '', params };
}

function parseEvent(row) {
  let details = null;
  try { details = row.details ? JSON.parse(row.details) : null; } catch { /* raw */ }
  return { ...row, details };
}

function validateIngest(ev) {
  if (!ev || typeof ev !== 'object') return 'event must be an object';
  if (!CATEGORIES.includes(ev.category)) return `category must be one of: ${CATEGORIES.join(', ')}`;
  if (!ev.action || typeof ev.action !== 'string') return 'action is required';
  if (ev.ts && Number.isNaN(Date.parse(ev.ts))) return 'ts must be an ISO-8601 timestamp';
  if (ev.record_id !== undefined && ev.record_id !== null && !Number.isInteger(ev.record_id)) return 'record_id must be an integer';
  return null;
}

// OR IGNORE + the unique (dc, record_id) index makes ingestion idempotent per
// domain controller: collector retries and bookmark resets don't duplicate.
const insertEvent = db.prepare(`
  INSERT OR IGNORE INTO events (ts, category, action, status, actor, target, target_type, source, dc, event_id, record_id, details)
  VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`);

function ingestOne(ev) {
  const ts = ev.ts ? new Date(ev.ts).toISOString() : new Date().toISOString();
  const res = insertEvent.run(
    ts, ev.category, String(ev.action).slice(0, 120), ev.status === 'Failure' ? 'Failure' : 'Success',
    ev.actor ? String(ev.actor).slice(0, 200) : null,
    ev.target ? String(ev.target).slice(0, 300) : null,
    ev.target_type ? String(ev.target_type).slice(0, 60) : null,
    ev.source ? String(ev.source).slice(0, 120) : null,
    ev.dc ? String(ev.dc).slice(0, 120) : null,
    Number.isInteger(ev.event_id) ? ev.event_id : null,
    Number.isInteger(ev.record_id) ? ev.record_id : null,
    ev.details ? JSON.stringify(ev.details).slice(0, 20000) : null
  );
  if (res.changes === 0) return { duplicate: true, alerts: [] };
  const stored = { ...ev, ts, id: Number(res.lastInsertRowid) };
  const alerts = evaluateEvent(stored);
  return { id: stored.id, alerts };
}

// ------------------------------------------------------------------ routes
const routes = [];
function route(method, pattern, handler) {
  // pattern like '/api/events/:id'
  const keys = [];
  const regex = new RegExp('^' + pattern.replace(/:[^/]+/g, (m) => { keys.push(m.slice(1)); return '([^/]+)'; }) + '$');
  routes.push({ method, regex, keys, handler });
}

// --- summary / dashboard
route('GET', '/api/summary', (req, res, q) => {
  const days = Math.min(parseInt(q.get('days') || '14', 10) || 14, 90);
  const now = Date.now();
  const iso = (msAgo) => new Date(now - msAgo).toISOString();
  const count = (sql, ...p) => db.prepare(sql).get(...p).n;

  const tiles = {
    events24h: count('SELECT COUNT(*) AS n FROM events WHERE ts >= ?', iso(86400000)),
    changes24h: count(`SELECT COUNT(*) AS n FROM events WHERE ts >= ? AND category IN ('change','gpo','cloud')`, iso(86400000)),
    failedLogons24h: count(`SELECT COUNT(*) AS n FROM events WHERE ts >= ? AND action = 'Logon Failed'`, iso(86400000)),
    lockouts7d: count(`SELECT COUNT(*) AS n FROM events WHERE ts >= ? AND action = 'Account Locked Out'`, iso(7 * 86400000)),
    passwordResets7d: count(`SELECT COUNT(*) AS n FROM events WHERE ts >= ? AND action IN ('Password Reset','Password Changed')`, iso(7 * 86400000)),
    openAlerts: count('SELECT COUNT(*) AS n FROM alerts WHERE acknowledged = 0'),
  };

  const sinceDay = new Date(now - (days - 1) * 86400000).toISOString().slice(0, 10);
  const rows = db.prepare(`
    SELECT substr(ts, 1, 10) AS day, category, COUNT(*) AS n
    FROM events WHERE ts >= ? GROUP BY day, category ORDER BY day ASC`).all(sinceDay);
  const seriesMap = {};
  for (let i = days - 1; i >= 0; i--) {
    const day = new Date(now - i * 86400000).toISOString().slice(0, 10);
    seriesMap[day] = { day, change: 0, logon: 0, password: 0, gpo: 0, cloud: 0 };
  }
  for (const r of rows) if (seriesMap[r.day]) seriesMap[r.day][r.category] = r.n;

  const topActions = db.prepare(`
    SELECT action, category, COUNT(*) AS n FROM events WHERE ts >= ?
    GROUP BY action ORDER BY n DESC LIMIT 8`).all(iso(7 * 86400000));
  const topActors = db.prepare(`
    SELECT actor, COUNT(*) AS n FROM events
    WHERE ts >= ? AND category IN ('change','gpo','cloud') AND actor IS NOT NULL
    GROUP BY actor ORDER BY n DESC LIMIT 8`).all(iso(7 * 86400000));
  const recentAlerts = db.prepare('SELECT * FROM alerts ORDER BY ts DESC LIMIT 6').all();
  const failedByDay = db.prepare(`
    SELECT substr(ts, 1, 10) AS day, COUNT(*) AS n FROM events
    WHERE ts >= ? AND action = 'Logon Failed' GROUP BY day ORDER BY day ASC`).all(sinceDay);
  // One row per reporting source (each DC's collector, Entra ID, M365, ...)
  const sources = db.prepare(`
    SELECT dc, COUNT(*) AS total, MAX(ts) AS last_event,
           SUM(CASE WHEN ts >= ? THEN 1 ELSE 0 END) AS events24h
    FROM events WHERE dc IS NOT NULL GROUP BY dc ORDER BY dc`).all(iso(86400000));

  json(res, 200, { tiles, series: Object.values(seriesMap), topActions, topActors, recentAlerts, failedByDay, sources });
});

// --- events
route('GET', '/api/events', (req, res, q) => {
  const limit = Math.min(parseInt(q.get('limit') || '50', 10) || 50, 500);
  const page = Math.max(parseInt(q.get('page') || '1', 10) || 1, 1);
  const { where, params } = buildEventFilters(q);
  const total = db.prepare(`SELECT COUNT(*) AS n FROM events ${where}`).get(...params).n;
  const events = db.prepare(
    `SELECT * FROM events ${where} ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?`
  ).all(...params, limit, (page - 1) * limit).map(parseEvent);
  json(res, 200, { total, page, limit, events });
});

route('GET', '/api/events/:id', (req, res, q, p) => {
  const row = db.prepare('SELECT * FROM events WHERE id = ?').get(parseInt(p.id, 10));
  if (!row) return json(res, 404, { error: 'Event not found' });
  json(res, 200, parseEvent(row));
});

route('POST', '/api/events', async (req, res) => {
  const requiredKey = getSetting('ingest_key') || process.env.INGEST_KEY || '';
  if (requiredKey && req.headers['x-api-key'] !== requiredKey) {
    return json(res, 401, { error: 'Invalid or missing X-Api-Key' });
  }
  const body = await readBody(req);
  const list = Array.isArray(body) ? body : Array.isArray(body.events) ? body.events : [body];
  if (!list.length) return json(res, 400, { error: 'No events provided' });
  if (list.length > 5000) return json(res, 400, { error: 'Batch too large (max 5000)' });
  const results = [];
  for (let i = 0; i < list.length; i++) {
    const err = validateIngest(list[i]);
    if (err) return json(res, 400, { error: `events[${i}]: ${err}` });
  }
  db.exec('BEGIN');
  try {
    for (const ev of list) results.push(ingestOne(ev));
    db.exec('COMMIT');
  } catch (e) {
    db.exec('ROLLBACK');
    throw e;
  }
  const duplicates = results.filter((r) => r.duplicate).length;
  json(res, 201, {
    ingested: results.length - duplicates,
    duplicatesSkipped: duplicates,
    alertsFired: results.reduce((s, r) => s + r.alerts.length, 0),
    results,
  });
});

route('GET', '/api/facets', (req, res, q) => {
  const cat = q.get('category');
  const where = cat ? 'WHERE category = ?' : '';
  const params = cat ? [cat] : [];
  const distinct = (col) =>
    db.prepare(`SELECT DISTINCT ${col} AS v FROM events ${where} ${where ? 'AND' : 'WHERE'} ${col} IS NOT NULL ORDER BY v`).all(...params).map((r) => r.v);
  json(res, 200, { actions: distinct('action'), target_types: distinct('target_type'), dcs: distinct('dc') });
});

// --- alert rules
route('GET', '/api/rules', (req, res) => {
  const rules = db.prepare('SELECT * FROM alert_rules ORDER BY builtin DESC, id ASC').all()
    .map((r) => ({ ...r, conditions: JSON.parse(r.conditions) }));
  json(res, 200, { rules });
});

route('POST', '/api/rules', async (req, res) => {
  const b = await readBody(req);
  if (!b.name) return json(res, 400, { error: 'name is required' });
  const severity = ['info', 'warning', 'serious', 'critical'].includes(b.severity) ? b.severity : 'warning';
  const cond = typeof b.conditions === 'object' && b.conditions ? b.conditions : {};
  const r = db.prepare(
    `INSERT INTO alert_rules (name, description, severity, enabled, builtin, conditions, notify_email, created_at)
     VALUES (?, ?, ?, ?, 0, ?, ?, ?)`
  ).run(String(b.name).slice(0, 120), String(b.description || '').slice(0, 500), severity,
        b.enabled === false ? 0 : 1, JSON.stringify(cond), String(b.notify_email || '').slice(0, 200),
        new Date().toISOString());
  json(res, 201, { id: Number(r.lastInsertRowid) });
});

route('PUT', '/api/rules/:id', async (req, res, q, p) => {
  const rule = db.prepare('SELECT * FROM alert_rules WHERE id = ?').get(parseInt(p.id, 10));
  if (!rule) return json(res, 404, { error: 'Rule not found' });
  const b = await readBody(req);
  const updates = {
    name: b.name !== undefined && !rule.builtin ? String(b.name).slice(0, 120) : rule.name,
    description: b.description !== undefined && !rule.builtin ? String(b.description).slice(0, 500) : rule.description,
    severity: ['info', 'warning', 'serious', 'critical'].includes(b.severity) ? b.severity : rule.severity,
    enabled: b.enabled !== undefined ? (b.enabled ? 1 : 0) : rule.enabled,
    conditions: b.conditions !== undefined && !rule.builtin ? JSON.stringify(b.conditions) : rule.conditions,
    notify_email: b.notify_email !== undefined ? String(b.notify_email).slice(0, 200) : rule.notify_email,
  };
  db.prepare(`UPDATE alert_rules SET name=?, description=?, severity=?, enabled=?, conditions=?, notify_email=? WHERE id=?`)
    .run(updates.name, updates.description, updates.severity, updates.enabled, updates.conditions, updates.notify_email, rule.id);
  json(res, 200, { ok: true });
});

route('DELETE', '/api/rules/:id', (req, res, q, p) => {
  const rule = db.prepare('SELECT * FROM alert_rules WHERE id = ?').get(parseInt(p.id, 10));
  if (!rule) return json(res, 404, { error: 'Rule not found' });
  if (rule.builtin) return json(res, 400, { error: 'Built-in rules cannot be deleted — disable them instead' });
  db.prepare('DELETE FROM alert_rules WHERE id = ?').run(rule.id);
  json(res, 200, { ok: true });
});

// --- triggered alerts
route('GET', '/api/alerts', (req, res, q) => {
  const clauses = [];
  const params = [];
  if (q.get('ack') === '0') clauses.push('acknowledged = 0');
  if (q.get('ack') === '1') clauses.push('acknowledged = 1');
  if (q.get('severity')) { clauses.push('severity = ?'); params.push(q.get('severity')); }
  const where = clauses.length ? 'WHERE ' + clauses.join(' AND ') : '';
  const limit = Math.min(parseInt(q.get('limit') || '100', 10) || 100, 500);
  const alerts = db.prepare(`SELECT * FROM alerts ${where} ORDER BY ts DESC LIMIT ?`).all(...params, limit);
  const openCount = db.prepare('SELECT COUNT(*) AS n FROM alerts WHERE acknowledged = 0').get().n;
  json(res, 200, { alerts, openCount });
});

route('POST', '/api/alerts/:id/ack', (req, res, q, p) => {
  db.prepare('UPDATE alerts SET acknowledged = 1 WHERE id = ?').run(parseInt(p.id, 10));
  json(res, 200, { ok: true });
});

route('POST', '/api/alerts/ack-all', (req, res) => {
  const r = db.prepare('UPDATE alerts SET acknowledged = 1 WHERE acknowledged = 0').run();
  json(res, 200, { acknowledged: r.changes });
});

// --- reports
route('GET', '/api/reports/passwords', (req, res, q) => {
  const days = Math.min(parseInt(q.get('days') || '30', 10) || 30, 365);
  const since = new Date(Date.now() - days * 86400000).toISOString();
  const count = (action, status) => db.prepare(
    `SELECT COUNT(*) AS n FROM events WHERE ts >= ? AND action = ?${status ? ' AND status = ?' : ''}`
  ).get(...(status ? [since, action, status] : [since, action])).n;
  const summary = {
    changed: count('Password Changed'),
    reset: count('Password Reset'),
    failed: count('Password Change Failed'),
    unlocked: count('Account Unlocked'),
    lockouts: count('Account Locked Out'),
  };
  const topResetAdmins = db.prepare(`
    SELECT actor, COUNT(*) AS n FROM events WHERE ts >= ? AND action = 'Password Reset'
    GROUP BY actor ORDER BY n DESC LIMIT 6`).all(since);
  const mostLockedOut = db.prepare(`
    SELECT target, COUNT(*) AS n FROM events WHERE ts >= ? AND action = 'Account Locked Out'
    GROUP BY target ORDER BY n DESC LIMIT 6`).all(since);
  const recentLockouts = db.prepare(`
    SELECT * FROM events WHERE ts >= ? AND action = 'Account Locked Out'
    ORDER BY ts DESC LIMIT 12`).all(since).map(parseEvent);
  const byDay = db.prepare(`
    SELECT substr(ts,1,10) AS day,
      SUM(CASE WHEN action = 'Password Changed' THEN 1 ELSE 0 END) AS changed,
      SUM(CASE WHEN action = 'Password Reset' THEN 1 ELSE 0 END) AS reset,
      SUM(CASE WHEN action = 'Account Locked Out' THEN 1 ELSE 0 END) AS lockouts
    FROM events WHERE ts >= ? AND category IN ('password','logon') GROUP BY day ORDER BY day ASC`).all(since);
  json(res, 200, { days, summary, topResetAdmins, mostLockedOut, recentLockouts, byDay });
});

// --- settings
const SETTING_KEYS = ['smtp_host', 'smtp_port', 'smtp_user', 'smtp_from', 'smtp_secure', 'alert_email', 'ingest_key'];
route('GET', '/api/settings', (req, res) => {
  const out = {};
  for (const k of SETTING_KEYS) out[k] = getSetting(k);
  out.smtp_pass_set = !!getSetting('smtp_pass');
  json(res, 200, out);
});

route('PUT', '/api/settings', async (req, res) => {
  const b = await readBody(req);
  for (const k of SETTING_KEYS) if (b[k] !== undefined) setSetting(k, b[k]);
  if (b.smtp_pass !== undefined && b.smtp_pass !== '') setSetting('smtp_pass', b.smtp_pass);
  json(res, 200, { ok: true });
});

route('POST', '/api/settings/test-email', async (req, res) => {
  const to = getSetting('alert_email');
  if (!to) return json(res, 400, { error: 'Set a default alert email first' });
  try {
    await sendMail({ to, subject: '[AD Audit Pro] Test email', body: 'SMTP delivery is working.\n\n— AD Audit Pro' });
    json(res, 200, { ok: true, message: `Test email sent to ${to}` });
  } catch (e) {
    json(res, 502, { error: `SMTP delivery failed: ${e.message}` });
  }
});

// ------------------------------------------------------------------ server
function serveStatic(req, res, pathname) {
  let file = pathname === '/' ? '/index.html' : pathname;
  file = path.normalize(file).replace(/^(\.\.[/\\])+/, '');
  const full = path.join(PUBLIC_DIR, file);
  if (!full.startsWith(PUBLIC_DIR)) { res.writeHead(403); return res.end(); }
  fs.readFile(full, (err, data) => {
    if (err) {
      // SPA fallback for hash-less deep links
      if (!path.extname(file)) {
        return fs.readFile(path.join(PUBLIC_DIR, 'index.html'), (e2, index) => {
          if (e2) { res.writeHead(404); return res.end('Not found'); }
          res.writeHead(200, { 'Content-Type': MIME['.html'] });
          res.end(index);
        });
      }
      res.writeHead(404); return res.end('Not found');
    }
    res.writeHead(200, { 'Content-Type': MIME[path.extname(full)] || 'application/octet-stream' });
    res.end(data);
  });
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  try {
    for (const r of routes) {
      if (r.method !== req.method) continue;
      const m = url.pathname.match(r.regex);
      if (!m) continue;
      const params = {};
      r.keys.forEach((k, i) => { params[k] = decodeURIComponent(m[i + 1]); });
      await r.handler(req, res, url.searchParams, params);
      return;
    }
    if (req.method === 'GET' && !url.pathname.startsWith('/api/')) return serveStatic(req, res, url.pathname);
    json(res, 404, { error: 'Not found' });
  } catch (e) {
    if (!res.headersSent) json(res, e.message === 'Invalid JSON body' || e.message === 'Body too large' ? 400 : 500, { error: e.message });
  }
});

server.listen(PORT, () => {
  console.log(`AD Audit Pro listening on http://localhost:${PORT}`);
  const n = db.prepare('SELECT COUNT(*) AS n FROM events').get().n;
  if (n === 0) console.log('No events yet — run `npm run seed` for demo data, or point a collector at POST /api/events');
});
