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

const DEDUPE_MINUTES = 60; // don't re-fire the same rule+subject within this window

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

// Count events matching the rule within the threshold window, sharing the
// grouped value with this event.
function windowCount(cond, ev) {
  const th = cond.threshold;
  const since = new Date(new Date(ev.ts).getTime() - th.minutes * 60000).toISOString();
  const clauses = ['ts >= ?', 'ts <= ?'];
  const params = [since, ev.ts];
  if (cond.category) { clauses.push('category = ?'); params.push(cond.category); }
  if (Array.isArray(cond.actions) && cond.actions.length) {
    clauses.push(`action IN (${cond.actions.map(() => '?').join(',')})`);
    params.push(...cond.actions);
  }
  if (cond.status) { clauses.push('status = ?'); params.push(cond.status); }
  const groupBy = ['actor', 'target', 'source'].includes(th.group_by) ? th.group_by : 'target';
  clauses.push(`${groupBy} = ?`);
  params.push(ev[groupBy] || '');
  const row = db.prepare(`SELECT COUNT(*) AS n FROM events WHERE ${clauses.join(' AND ')}`).get(...params);
  return { count: row.n, groupBy, key: ev[groupBy] || '' };
}

function recentlyFired(ruleId, subject, ts) {
  const since = new Date(new Date(ts).getTime() - DEDUPE_MINUTES * 60000).toISOString();
  const row = db.prepare(
    `SELECT id FROM alerts WHERE rule_id = ? AND message LIKE ? AND ts >= ? LIMIT 1`
  ).get(ruleId, `%${subject}%`, since);
  return !!row;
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

// Evaluate all enabled rules against one just-inserted event.
// `quiet` skips email delivery (used when backfilling demo data).
function evaluateEvent(ev, { quiet = false } = {}) {
  const rules = db.prepare('SELECT * FROM alert_rules WHERE enabled = 1').all();
  const fired = [];
  for (const rule of rules) {
    let cond;
    try { cond = JSON.parse(rule.conditions); } catch { continue; }
    if (!ruleMatches(cond, ev)) continue;

    // Per-event rules fire on every matching event; threshold rules fire once
    // per rule+subject within the dedupe window.
    let windowInfo = null;
    if (cond.threshold && cond.threshold.count > 1) {
      windowInfo = windowCount(cond, ev);
      if (windowInfo.count < cond.threshold.count) continue;
      if (recentlyFired(rule.id, `"${windowInfo.key}"`, ev.ts)) continue;
    }

    const message = buildMessage(rule, cond, ev, windowInfo);
    const res = db.prepare(
      `INSERT INTO alerts (rule_id, rule_name, ts, severity, message, event_ref) VALUES (?, ?, ?, ?, ?, ?)`
    ).run(rule.id, rule.name, ev.ts, rule.severity, message, ev.id || null);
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

module.exports = { evaluateEvent, ensureBuiltinRules };
