'use strict';
// Alert engine: evaluates enabled alert rules against each ingested event.
//
// Rule `conditions` JSON shape (all fields optional — empty means "any"):
// {
//   "category":        "logon",
//   "actions":         ["Logon Failed", "Account Locked Out"],
//   "status":          "Failure",
//   "actor_contains":  "admin",
//   "target_contains": "svc-",
//   "target_any":      ["Domain Admins", "Enterprise Admins"],   // any-of substring match
//   "source_contains": "",
//   "threshold":       { "count": 10, "minutes": 5, "group_by": "target" }
// }
// Without `threshold` a rule fires on every matching event. With it, the rule
// fires once the count of matching events sharing the same group_by value
// within the window reaches `count`.
const { db, getSetting } = require('./db');
const { sendMail } = require('./smtp');

const DEDUPE_MS = (parseInt(process.env.ADAUDIT_ALERT_DEDUPE_MIN || '30', 10) || 30) * 60000;
const SEP = '\x00';
const MAX_STATE_KEYS = 500000; // hard cap so alert state can't grow unbounded

function ruleMatches(cond, ev) {
  if (cond.category && cond.category !== ev.category) return false;
  if (Array.isArray(cond.actions) && cond.actions.length && !cond.actions.includes(ev.action)) return false;
  if (cond.status && cond.status !== ev.status) return false;
  const has = (hay, needle) => (hay || '').toLowerCase().includes(String(needle).toLowerCase());
  if (cond.actor_contains && !has(ev.actor, cond.actor_contains)) return false;
  if (cond.target_contains && !has(ev.target, cond.target_contains)) return false;
  if (cond.source_contains && !has(ev.source, cond.source_contains)) return false;
  if (Array.isArray(cond.target_any) && cond.target_any.length &&
      !cond.target_any.some((t) => has(ev.target, t))) return false;
  return true;
}

// The enabled-rules list is cached and parsed once, not re-read from the DB on
// every event (which would be a query per ingested event). Invalidated whenever
// rules change.
let rulesCache = null;
function getRules() {
  if (rulesCache) return rulesCache;
  rulesCache = db.prepare('SELECT * FROM alert_rules WHERE enabled = 1').all().map((r) => {
    let cond = {};
    try { cond = JSON.parse(r.conditions); } catch { /* skip bad rule */ }
    return { ...r, cond };
  });
  return rulesCache;
}
function invalidateRules() { rulesCache = null; }

// In-memory alerting state — no per-event database reads.
//   windows[rule|group] = [event-ts-ms, ...]   sliding window for threshold rules
//   lastFired[rule|subject] = event-ts-ms       dedupe so an alert can't storm
const windows = new Map();
const lastFired = new Map();

function firedRecently(key, tsMs) {
  const prev = lastFired.get(key);
  return prev !== undefined && (tsMs - prev) < DEDUPE_MS;
}

// Sliding-window count for a threshold rule, keyed by the grouped value.
function windowHit(rule, ev, tsMs) {
  const th = rule.cond.threshold;
  const groupBy = ['actor', 'target', 'source'].includes(th.group_by) ? th.group_by : 'target';
  const groupKey = ev[groupBy] || '';
  const key = rule.id + SEP + groupKey;
  const cutoff = tsMs - th.minutes * 60000;
  let arr = windows.get(key);
  if (!arr) { arr = []; windows.set(key, arr); }
  // prune outside the window, then append
  let i = 0; while (i < arr.length && arr[i] < cutoff) i++;
  if (i) arr.splice(0, i);
  arr.push(tsMs);
  const cap = Math.max(th.count * 4, 64);
  if (arr.length > cap) arr.splice(0, arr.length - cap);
  return { count: arr.length, groupBy, key: groupKey, dedupeKey: key };
}

// Drop stale entries so the maps stay bounded. Called on a timer.
function pruneAlertState() {
  const now = Date.now();
  for (const [k, arr] of windows) if (!arr.length || arr[arr.length - 1] < now - 24 * 3600000) windows.delete(k);
  for (const [k, t] of lastFired) if (t < now - DEDUPE_MS) lastFired.delete(k);
  if (windows.size > MAX_STATE_KEYS) windows.clear();
  if (lastFired.size > MAX_STATE_KEYS) lastFired.clear();
}

function buildMessage(rule, cond, ev, windowInfo) {
  if (windowInfo) {
    return `${rule.name}: ${windowInfo.count} matching events for ${windowInfo.groupBy} "${windowInfo.key}" ` +
           `within ${cond.threshold.minutes} min (latest: ${ev.action} on "${ev.target}" from ${ev.source || 'unknown source'})`;
  }
  const bits = [`${ev.action}`];
  if (ev.target) bits.push(`on "${ev.target}"`);
  if (ev.actor) bits.push(`by ${ev.actor}`);
  if (ev.source) bits.push(`from ${ev.source}`);
  return `${rule.name}: ${bits.join(' ')}`;
}

function deliverEmail(alertId, rule, message) {
  const to = rule.notify_email || getSetting('alert_email');
  const host = getSetting('smtp_host');
  if (!to || !host) {
    db.prepare('UPDATE alerts SET email_status = ? WHERE id = ?').run(to ? 'smtp not configured' : '', alertId);
    return;
  }
  sendMail({
    to,
    subject: `[AD Audit Pro] ${rule.severity.toUpperCase()}: ${rule.name}`,
    body: `${message}\n\nSeverity: ${rule.severity}\nRule: ${rule.name}\n\n— AD Audit Pro`,
  }).then(
    () => db.prepare('UPDATE alerts SET email_status = ? WHERE id = ?').run(`sent to ${to}`, alertId),
    (err) => db.prepare('UPDATE alerts SET email_status = ? WHERE id = ?').run(`failed: ${err.message}`, alertId)
  );
}

const insertAlert = db.prepare(
  `INSERT INTO alerts (rule_id, rule_name, ts, severity, message, event_ref) VALUES (?, ?, ?, ?, ?, ?)`);

// Evaluate all enabled rules against one just-inserted event. Pure in-memory
// matching and windowing — the only DB write is the rare alert insert.
// `quiet` skips email delivery (used when backfilling demo data).
function evaluateEvent(ev, { quiet = false } = {}) {
  const tsMs = new Date(ev.ts).getTime();
  const fired = [];
  for (const rule of getRules()) {
    const cond = rule.cond;
    if (!ruleMatches(cond, ev)) continue;

    // Threshold rules fire once per group value within the window; per-event
    // rules fire once per (action, subject) within the dedupe window.
    let windowInfo = null;
    let dedupeKey;
    if (cond.threshold && cond.threshold.count > 1) {
      windowInfo = windowHit(rule, ev, tsMs);
      if (windowInfo.count < cond.threshold.count) continue;
      dedupeKey = windowInfo.dedupeKey;
    } else {
      dedupeKey = rule.id + SEP + ev.action + SEP + (ev.target || ev.actor || '');
    }
    if (firedRecently(dedupeKey, tsMs)) continue;
    lastFired.set(dedupeKey, tsMs);

    const message = buildMessage(rule, cond, ev, windowInfo);
    const res = insertAlert.run(rule.id, rule.name, ev.ts, rule.severity, message, ev.id || null);
    fired.push({ id: Number(res.lastInsertRowid), rule: rule.name, message });
    if (!quiet) deliverEmail(Number(res.lastInsertRowid), rule, message);
  }
  return fired;
}

const BUILTIN_RULES = [
  {
    name: 'Privileged group membership changed',
    description: 'A member was added to or removed from a privileged AD group (Domain Admins, Enterprise Admins, Schema Admins, Administrators, Group Policy Creator Owners).',
    severity: 'critical',
    conditions: {
      category: 'change',
      actions: ['Group Member Added', 'Group Member Removed'],
      target_any: ['Domain Admins', 'Enterprise Admins', 'Schema Admins', 'Administrators', 'Group Policy Creator Owners'],
    },
  },
  {
    name: 'Brute-force password attack',
    description: '10 or more failed logon or password attempts against a single account within 5 minutes.',
    severity: 'critical',
    conditions: {
      actions: ['Logon Failed', 'Password Change Failed'],
      status: 'Failure',
      threshold: { count: 10, minutes: 5, group_by: 'target' },
    },
  },
  {
    name: 'Account lockout',
    description: 'An account was locked out. The alert includes the source machine that triggered the lockout.',
    severity: 'warning',
    conditions: { category: 'logon', actions: ['Account Locked Out'] },
  },
  {
    name: 'GPO deleted or modified',
    description: 'A Group Policy Object was deleted or its settings were modified.',
    severity: 'serious',
    conditions: { category: 'gpo', actions: ['GPO Deleted', 'GPO Modified'] },
  },
  {
    name: 'GPO link changed',
    description: 'A GPO was linked, unlinked, or its enforcement changed on a site, domain, or OU.',
    severity: 'warning',
    conditions: { category: 'gpo', actions: ['GPO Linked', 'GPO Unlinked', 'GPO Enforcement Changed'] },
  },
  {
    name: 'Entra admin role assigned',
    description: 'A privileged Entra ID directory role (e.g. Global Administrator) was assigned.',
    severity: 'critical',
    conditions: {
      category: 'cloud',
      actions: ['Role Assigned'],
      target_any: ['Global Administrator', 'Privileged Role Administrator', 'Exchange Administrator', 'SharePoint Administrator'],
    },
  },
  {
    name: 'Mass object deletion',
    description: '5 or more directory objects deleted by the same account within 10 minutes.',
    severity: 'serious',
    conditions: {
      actions: ['User Deleted', 'Group Deleted', 'Computer Deleted', 'OU Deleted', 'Entra User Deleted'],
      threshold: { count: 5, minutes: 10, group_by: 'actor' },
    },
  },
  {
    name: 'Mailbox forwarding configured',
    description: 'External forwarding was set on a mailbox — a common data-exfiltration technique.',
    severity: 'serious',
    conditions: { category: 'cloud', actions: ['Mailbox Forwarding Set'] },
  },
];

function ensureBuiltinRules() {
  const existing = db.prepare('SELECT name FROM alert_rules WHERE builtin = 1').all().map((r) => r.name);
  const insert = db.prepare(
    `INSERT INTO alert_rules (name, description, severity, enabled, builtin, conditions, created_at)
     VALUES (?, ?, ?, 1, 1, ?, ?)`
  );
  for (const r of BUILTIN_RULES) {
    if (!existing.includes(r.name)) {
      insert.run(r.name, r.description, r.severity, JSON.stringify(r.conditions), new Date().toISOString());
    }
  }
}

module.exports = { evaluateEvent, ensureBuiltinRules, invalidateRules, pruneAlertState };
