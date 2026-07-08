'use strict';
// AD Audit Pro — HTTP server + JSON API with cookie-session authentication.
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { db, getSetting, setSetting } = require('./db');
const { evaluateEvent, ensureBuiltinRules, invalidateRules, pruneAlertState } = require('./alerts');
const { sendMail } = require('./smtp');
const auth = require('./auth');
const rollup = require('./rollup');

const RETENTION_DAYS = parseInt(process.env.ADAUDIT_RETENTION_DAYS || '90', 10);        // 0 = keep forever
const ROLLUP_RETENTION_DAYS = parseInt(process.env.ADAUDIT_ROLLUP_RETENTION_DAYS || '731', 10);

const PORT = parseInt(process.env.PORT || '3000', 10);
const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const CATEGORIES = ['change', 'logon', 'password', 'gpo', 'cloud'];
const TRUST_PROXY = process.env.ADAUDIT_TRUST_PROXY === '1' || process.env.ADAUDIT_TRUST_PROXY === 'true';
const REQUIRE_HTTPS = process.env.ADAUDIT_REQUIRE_HTTPS === '1' || process.env.ADAUDIT_REQUIRE_HTTPS === 'true';
const MIME = {
  '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png',
  '.json': 'application/json', '.ico': 'image/x-icon', '.woff2': 'font/woff2',
};

ensureBuiltinRules();

// ---------------------------------------------------------- auth context
function clientIp(req) {
  if (TRUST_PROXY && req.headers['x-forwarded-for']) {
    return req.headers['x-forwarded-for'].split(',')[0].trim();
  }
  return req.socket.remoteAddress || 'unknown';
}

function isSecure(req) {
  if (req.socket.encrypted) return true;
  if (TRUST_PROXY && req.headers['x-forwarded-proto']) {
    return req.headers['x-forwarded-proto'].split(',')[0].trim() === 'https';
  }
  return false;
}

function isJsonRequest(req) {
  return /^application\/json\b/i.test(req.headers['content-type'] || '');
}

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
  const action = String(ev.action).slice(0, 120);
  const status = ev.status === 'Failure' ? 'Failure' : 'Success';
  const dc = ev.dc ? String(ev.dc).slice(0, 120) : null;
  const res = insertEvent.run(
    ts, ev.category, action, status,
    ev.actor ? String(ev.actor).slice(0, 200) : null,
    ev.target ? String(ev.target).slice(0, 300) : null,
    ev.target_type ? String(ev.target_type).slice(0, 60) : null,
    ev.source ? String(ev.source).slice(0, 120) : null,
    dc,
    Number.isInteger(ev.event_id) ? ev.event_id : null,
    Number.isInteger(ev.record_id) ? ev.record_id : null,
    ev.details ? JSON.stringify(ev.details).slice(0, 20000) : null
  );
  if (res.changes === 0) return { duplicate: true, alerts: [] };
  // Normalized fields, so rollups and alert windows see the stored values.
  const stored = {
    id: Number(res.lastInsertRowid), ts, category: ev.category, action, status,
    actor: ev.actor || null, target: ev.target || null, source: ev.source || null, dc,
  };
  const alerts = evaluateEvent(stored);
  return { id: stored.id, alerts, stored };
}

// ------------------------------------------------------------------ routes
// authLevel: 'user' (any logged-in operator, default), 'admin', or 'public'.
const routes = [];
function route(method, pattern, handler, authLevel = 'user') {
  const keys = [];
  const regex = new RegExp('^' + pattern.replace(/:[^/]+/g, (m) => { keys.push(m.slice(1)); return '([^/]+)'; }) + '$');
  routes.push({ method, regex, keys, handler, authLevel });
}

function setSessionCookie(req, res, token, maxAgeSec) {
  res.setHeader('Set-Cookie', auth.sessionCookie(token, { secure: isSecure(req), maxAgeSec }));
}
function clearSessionCookie(req, res) {
  res.setHeader('Set-Cookie', auth.sessionCookie('', { secure: isSecure(req), maxAgeSec: 0 }));
}

// ------------------------------------------------------------------ auth routes
route('GET', '/api/auth/me', (req, res) => {
  json(res, 200, {
    user: req.user || null,
    needsSetup: auth.countUsers() === 0,
    secure: isSecure(req),
    requireHttps: REQUIRE_HTTPS,
  });
}, 'public');

route('POST', '/api/auth/setup', async (req, res) => {
  if (auth.countUsers() > 0) return json(res, 403, { error: 'Setup already completed' });
  const b = await readBody(req);
  try {
    const user = auth.createUser(b.username, b.password, 'admin');
    const token = auth.createSession(user.id, clientIp(req));
    setSessionCookie(req, res, token, Math.floor(auth.SESSION_TTL_MS / 1000));
    json(res, 201, { user: { id: user.id, username: user.username, role: user.role } });
  } catch (e) {
    json(res, 400, { error: e.message });
  }
}, 'public');

route('POST', '/api/auth/login', async (req, res) => {
  const ip = clientIp(req);
  const wait = auth.loginBlocked(ip);
  if (wait) return json(res, 429, { error: `Too many attempts. Try again in ${Math.ceil(wait / 60)} min.` });
  const b = await readBody(req);
  const user = auth.getUserByUsername(String(b.username || '').trim());
  if (!user || !auth.verifyPassword(String(b.password || ''), user.password_hash)) {
    auth.recordFailure(ip);
    return json(res, 401, { error: 'Invalid username or password' });
  }
  auth.recordSuccess(ip);
  const token = auth.createSession(user.id, ip);
  setSessionCookie(req, res, token, Math.floor(auth.SESSION_TTL_MS / 1000));
  json(res, 200, { user: { id: user.id, username: user.username, role: user.role } });
}, 'public');

route('POST', '/api/auth/logout', (req, res) => {
  auth.destroySession(req.sessionToken);
  clearSessionCookie(req, res);
  json(res, 200, { ok: true });
});

route('POST', '/api/auth/password', async (req, res) => {
  const b = await readBody(req);
  const me = auth.getUserById(req.user.id);
  if (!auth.verifyPassword(String(b.current || ''), me.password_hash)) {
    return json(res, 400, { error: 'Current password is incorrect' });
  }
  try {
    auth.setPassword(me.id, b.password);
    json(res, 200, { ok: true });
  } catch (e) {
    json(res, 400, { error: e.message });
  }
});

// ------------------------------------------------------------------ users (admin)
route('GET', '/api/users', (req, res) => {
  json(res, 200, { users: auth.listUsers() });
}, 'admin');

route('POST', '/api/users', async (req, res) => {
  const b = await readBody(req);
  try {
    const user = auth.createUser(b.username, b.password, b.role);
    json(res, 201, { id: user.id });
  } catch (e) {
    json(res, 400, { error: e.message });
  }
}, 'admin');

route('PUT', '/api/users/:id', async (req, res, q, p) => {
  const target = auth.getUserById(parseInt(p.id, 10));
  if (!target) return json(res, 404, { error: 'User not found' });
  const b = await readBody(req);
  try {
    if (b.role !== undefined && b.role !== target.role) {
      // Don't allow removing the last admin.
      if (target.role === 'admin' && b.role !== 'admin' && auth.countAdmins() <= 1) {
        return json(res, 400, { error: 'Cannot demote the last administrator' });
      }
      auth.setRole(target.id, b.role);
    }
    if (b.password) auth.setPassword(target.id, b.password);
    json(res, 200, { ok: true });
  } catch (e) {
    json(res, 400, { error: e.message });
  }
}, 'admin');

route('DELETE', '/api/users/:id', (req, res, q, p) => {
  const target = auth.getUserById(parseInt(p.id, 10));
  if (!target) return json(res, 404, { error: 'User not found' });
  if (target.id === req.user.id) return json(res, 400, { error: 'You cannot delete your own account' });
  if (target.role === 'admin' && auth.countAdmins() <= 1) {
    return json(res, 400, { error: 'Cannot delete the last administrator' });
  }
  auth.destroyUserSessions(target.id);
  auth.deleteUser(target.id);
  json(res, 200, { ok: true });
}, 'admin');

// --- summary / dashboard — served entirely from rollups (+ small alert/actor
// queries), so it stays fast regardless of how many raw events exist.
route('GET', '/api/summary', (req, res, q) => {
  const days = Math.min(parseInt(q.get('days') || '14', 10) || 14, 90);
  const tiles = rollup.readTiles();
  tiles.openAlerts = db.prepare('SELECT COUNT(*) AS n FROM alerts WHERE acknowledged = 0').get().n;

  // topActors is high-cardinality (not rolled up), but scoped to admin-change
  // categories which are low-volume and indexed by (category, ts).
  const since7 = new Date(Date.now() - 7 * 86400000).toISOString();
  const topActors = db.prepare(`
    SELECT actor, COUNT(*) AS n FROM events
    WHERE ts >= ? AND category IN ('change','gpo','cloud') AND actor IS NOT NULL
    GROUP BY actor ORDER BY n DESC LIMIT 8`).all(since7);
  const recentAlerts = db.prepare('SELECT * FROM alerts ORDER BY ts DESC LIMIT 6').all();

  json(res, 200, {
    tiles,
    series: rollup.readSeries(days),
    topActions: rollup.readTopActions(7),
    topActors,
    recentAlerts,
    failedByDay: rollup.readFailedByDay(days),
    sources: rollup.readSources(),
  });
});

// --- events
const COUNT_CAP = 10000;
route('GET', '/api/events', (req, res, q) => {
  const limit = Math.min(parseInt(q.get('limit') || '50', 10) || 50, 500);
  const page = Math.max(parseInt(q.get('page') || '1', 10) || 1, 1);
  const { where, params } = buildEventFilters(q);
  // Count only up to the cap — counting an unfiltered multi-hundred-million row
  // table would scan the whole thing just to render a pager.
  const counted = db.prepare(
    `SELECT COUNT(*) AS n FROM (SELECT 1 FROM events ${where} LIMIT ${COUNT_CAP + 1})`
  ).get(...params).n;
  const totalCapped = counted > COUNT_CAP;
  const events = db.prepare(
    `SELECT * FROM events ${where} ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?`
  ).all(...params, limit, (page - 1) * limit).map(parseEvent);
  json(res, 200, { total: Math.min(counted, COUNT_CAP), totalCapped, page, limit, events });
});

route('GET', '/api/events/:id', (req, res, q, p) => {
  const row = db.prepare('SELECT * FROM events WHERE id = ?').get(parseInt(p.id, 10));
  if (!row) return json(res, 404, { error: 'Event not found' });
  json(res, 200, parseEvent(row));
});

// Ingestion authenticates with the ingest API key (collectors) OR a logged-in
// session (manual/testing). Marked public so the key path works without a
// cookie; the check is enforced here.
route('POST', '/api/events', async (req, res) => {
  const requiredKey = getSetting('ingest_key') || process.env.INGEST_KEY || '';
  const keyOk = requiredKey ? req.headers['x-api-key'] === requiredKey : false;
  if (!keyOk && !req.user) {
    return json(res, 401, { error: requiredKey ? 'Invalid or missing X-Api-Key' : 'Authentication or X-Api-Key required' });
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
    rollup.applyRollup(results.filter((r) => r.stored).map((r) => r.stored));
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
}, 'public'); // key/session checked inside the handler; must bypass the session gate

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
  invalidateRules();
  json(res, 201, { id: Number(r.lastInsertRowid) });
}, 'admin');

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
  invalidateRules();
  json(res, 200, { ok: true });
}, 'admin');

route('DELETE', '/api/rules/:id', (req, res, q, p) => {
  const rule = db.prepare('SELECT * FROM alert_rules WHERE id = ?').get(parseInt(p.id, 10));
  if (!rule) return json(res, 404, { error: 'Rule not found' });
  if (rule.builtin) return json(res, 400, { error: 'Built-in rules cannot be deleted — disable them instead' });
  db.prepare('DELETE FROM alert_rules WHERE id = ?').run(rule.id);
  invalidateRules();
  json(res, 200, { ok: true });
}, 'admin');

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
}, 'admin');

route('POST', '/api/alerts/ack-all', (req, res) => {
  const r = db.prepare('UPDATE alerts SET acknowledged = 1 WHERE acknowledged = 0').run();
  json(res, 200, { acknowledged: r.changes });
}, 'admin');

// --- reports
route('GET', '/api/reports/passwords', (req, res, q) => {
  const days = Math.min(parseInt(q.get('days') || '30', 10) || 30, 365);
  const since = new Date(Date.now() - days * 86400000).toISOString();
  // Aggregate counts + daily series from rollups; the "who / which account"
  // breakdowns are indexed lookups over the (low-volume) password/lockout rows.
  const summary = rollup.readPasswordSummary(days);
  const byDay = rollup.readPasswordByDay(days);
  const topResetAdmins = db.prepare(`
    SELECT actor, COUNT(*) AS n FROM events WHERE action = 'Password Reset' AND ts >= ?
    GROUP BY actor ORDER BY n DESC LIMIT 6`).all(since);
  const mostLockedOut = db.prepare(`
    SELECT target, COUNT(*) AS n FROM events WHERE action = 'Account Locked Out' AND ts >= ?
    GROUP BY target ORDER BY n DESC LIMIT 6`).all(since);
  const recentLockouts = db.prepare(`
    SELECT * FROM events WHERE action = 'Account Locked Out' AND ts >= ?
    ORDER BY ts DESC LIMIT 12`).all(since).map(parseEvent);
  json(res, 200, { days, summary, topResetAdmins, mostLockedOut, recentLockouts, byDay });
});

// --- settings
const SETTING_KEYS = ['smtp_host', 'smtp_port', 'smtp_user', 'smtp_from', 'smtp_secure', 'alert_email', 'ingest_key'];
route('GET', '/api/settings', (req, res) => {
  const out = {};
  for (const k of SETTING_KEYS) out[k] = getSetting(k);
  out.smtp_pass_set = !!getSetting('smtp_pass');
  out.demoEvents = db.prepare('SELECT COUNT(*) AS n FROM events WHERE demo = 1').get().n;
  out.realEvents = db.prepare('SELECT COUNT(*) AS n FROM events WHERE demo = 0').get().n;
  json(res, 200, out);
});

route('PUT', '/api/settings', async (req, res) => {
  const b = await readBody(req);
  for (const k of SETTING_KEYS) if (b[k] !== undefined) setSetting(k, b[k]);
  if (b.smtp_pass !== undefined && b.smtp_pass !== '') setSetting('smtp_pass', b.smtp_pass);
  json(res, 200, { ok: true });
}, 'admin');

route('POST', '/api/settings/test-email', async (req, res) => {
  const to = getSetting('alert_email');
  if (!to) return json(res, 400, { error: 'Set a default alert email first' });
  try {
    await sendMail({ to, subject: '[AD Audit Pro] Test email', body: 'SMTP delivery is working.\n\n— AD Audit Pro' });
    json(res, 200, { ok: true, message: `Test email sent to ${to}` });
  } catch (e) {
    json(res, 502, { error: `SMTP delivery failed: ${e.message}` });
  }
}, 'admin');

// Purge data. scope=demo (default) removes only seeded sample rows and keeps
// real collector events; scope=all wipes every event and triggered alert.
route('DELETE', '/api/events', (req, res, q) => {
  const scope = q.get('scope') === 'all' ? 'all' : 'demo';
  let removed;
  db.exec('BEGIN');
  try {
    if (scope === 'all') {
      removed = db.prepare('SELECT COUNT(*) AS n FROM events').get().n;
      db.exec('DELETE FROM events; DELETE FROM alerts;');
    } else {
      removed = db.prepare('SELECT COUNT(*) AS n FROM events WHERE demo = 1').get().n;
      // Drop alerts that referenced demo events; keep alerts tied to real data.
      db.prepare('DELETE FROM alerts WHERE event_ref IN (SELECT id FROM events WHERE demo = 1)').run();
      db.prepare('DELETE FROM events WHERE demo = 1').run();
    }
    db.exec('COMMIT');
  } catch (e) {
    db.exec('ROLLBACK');
    throw e;
  }
  rollup.rebuildRollups(); // keep aggregates consistent with the surviving events
  json(res, 200, { scope, removed });
}, 'admin');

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

const MUTATING = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  try {
    // Resolve the session (if any) once per request.
    const cookies = auth.parseCookies(req.headers.cookie);
    req.sessionToken = cookies[auth.COOKIE_NAME] || '';
    req.user = auth.resolveSession(req.sessionToken);

    for (const r of routes) {
      if (r.method !== req.method) continue;
      const m = url.pathname.match(r.regex);
      if (!m) continue;

      // CSRF mitigation: state-changing requests must be JSON. A cross-site
      // form post cannot set application/json without a CORS preflight, which
      // the same-origin policy blocks. Combined with the SameSite=Lax cookie.
      // The ingest route is exempt so header-less key auth from collectors that
      // do set JSON still works; it carries no ambient cookie authority anyway.
      if (MUTATING.has(req.method) && !isJsonRequest(req)) {
        return json(res, 415, { error: 'Content-Type must be application/json' });
      }

      // Enforce auth level.
      if (r.authLevel !== 'public') {
        if (!req.user) return json(res, 401, { error: 'Authentication required' });
        if (r.authLevel === 'admin' && req.user.role !== 'admin') {
          return json(res, 403, { error: 'Administrator access required' });
        }
      }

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

// Optional non-interactive admin bootstrap (used by the systemd/hardening
// setup). Creates the first admin only if no users exist yet.
function bootstrapAdmin() {
  if (auth.countUsers() > 0) return;
  const user = process.env.ADAUDIT_ADMIN_USER;
  const pass = process.env.ADAUDIT_ADMIN_PASSWORD;
  if (user && pass) {
    try {
      auth.createUser(user, pass, 'admin');
      console.log(`Bootstrapped admin account "${user}" from environment.`);
    } catch (e) {
      console.error(`Admin bootstrap failed: ${e.message}`);
    }
  }
}

bootstrapAdmin();
auth.cleanupSessions();
setInterval(() => auth.cleanupSessions(), 60 * 60 * 1000).unref();

// Bounded alert state and lets SQLite refresh query plans as the table grows.
setInterval(() => pruneAlertState(), 10 * 60 * 1000).unref();
setInterval(() => { try { db.exec('PRAGMA optimize'); } catch { /* ignore */ } }, 6 * 60 * 60 * 1000).unref();

// Retention: prune raw events older than RETENTION_DAYS in the background,
// keeping the (much smaller) rollups for historical charts. Runs shortly after
// startup and then every 6 hours.
function runRetention() {
  if (RETENTION_DAYS <= 0) return;
  try {
    const r = rollup.pruneOldData(RETENTION_DAYS, ROLLUP_RETENTION_DAYS);
    if (r.events || r.alerts || r.rollups) {
      console.log(`Retention: pruned ${r.events} events, ${r.alerts} acked alerts, ${r.rollups} rollup rows.`);
    }
  } catch (e) {
    console.error(`Retention prune failed: ${e.message}`);
  }
}
setTimeout(runRetention, 60 * 1000).unref();
setInterval(runRetention, 6 * 60 * 60 * 1000).unref();

server.listen(PORT, () => {
  console.log(`AD Audit Pro listening on http://localhost:${PORT}`);
  console.log(`Retention: ${RETENTION_DAYS > 0 ? RETENTION_DAYS + ' days of raw events, ' + ROLLUP_RETENTION_DAYS + ' days of rollups' : 'disabled (keeping everything)'}.`);
  if (auth.countUsers() === 0) {
    console.log('First run — open the app to create the administrator account, or run `npm run useradd`.');
  }
  const n = db.prepare('SELECT COUNT(*) AS n FROM events').get().n;
  if (n === 0) console.log('No events yet — run `npm run seed` for demo data, or point a collector at POST /api/events');
});
