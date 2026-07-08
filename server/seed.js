'use strict';
// Generates realistic demo data: ~90 days of AD / GPO / Entra ID / M365 audit
// events for a fictional school-district domain, then backfills alerts by
// running the real alert engine over the recent window.
//
// Everything here is fictional sample data.
const { db, setSetting } = require('./db');
const { ensureBuiltinRules, evaluateEvent } = require('./alerts');
const { rebuildRollups } = require('./rollup');

const DAYS = parseInt(process.env.SEED_DAYS || '90', 10);
const DOMAIN = 'district.local';
const DCS = ['DC01', 'DC02', 'DC03'];

// ---------------------------------------------------------------- fixtures
const FIRST = ['Amy', 'Brian', 'Carla', 'Derek', 'Elena', 'Frank', 'Grace', 'Hector', 'Irene', 'Jamal',
  'Kara', 'Luis', 'Mona', 'Nate', 'Olivia', 'Pete', 'Quinn', 'Rosa', 'Sam', 'Tina',
  'Umar', 'Vera', 'Will', 'Ximena', 'Yusuf', 'Zoe', 'Alan', 'Beth', 'Carl', 'Dana'];
const LAST = ['Abbott', 'Barnes', 'Cortez', 'Dunn', 'Ellis', 'Foster', 'Griggs', 'Hayes', 'Ibarra', 'Jenkins',
  'Kemp', 'Lawson', 'Meyer', 'Norris', 'Ortega', 'Pruitt', 'Quigley', 'Ramsey', 'Slater', 'Tran',
  'Underwood', 'Vance', 'Whitfield', 'Xiong', 'York', 'Zeller', 'Ayers', 'Boone', 'Chavez', 'Doyle'];

const ADMINS = ['it.admin', 'mnorris.adm', 'klawson.adm'];
const HELPDESK = ['hd.jvance', 'hd.tramsey', 'hd.pboone'];
const SERVICE_ACCOUNTS = ['svc-backup', 'svc-sql', 'svc-print', 'svc-mdm'];

const GROUPS = ['Domain Admins', 'Helpdesk', 'Faculty', 'Staff', 'Students 2026', 'Finance',
  'IT Department', 'Remote Desktop Users', 'Curriculum Team', 'Front Office', 'Transportation',
  'VPN Users', 'Printer Admins', 'Library Staff'];
const PRIV_GROUPS = ['Domain Admins', 'Administrators', 'Group Policy Creator Owners'];

const OUS = ['OU=Staff,DC=district,DC=local', 'OU=Students,DC=district,DC=local',
  'OU=Faculty,DC=district,DC=local', 'OU=Workstations,DC=district,DC=local',
  'OU=Servers,DC=district,DC=local', 'OU=Service Accounts,DC=district,DC=local'];

const GPOS = ['Default Domain Policy', 'Password Policy', 'Screen Lock Policy', 'Drive Mappings - Staff',
  'Chrome Managed Settings', 'Software Deployment - Office', 'WSUS Settings', 'USB Restrictions - Labs',
  'Wallpaper - Student Devices', 'Firewall Baseline'];

const GPO_SETTINGS = [
  ['Computer Configuration/Policies/Security Settings/Account Policies/Maximum password age', '90 days', '60 days'],
  ['Computer Configuration/Policies/Security Settings/Account Policies/Minimum password length', '8 characters', '12 characters'],
  ['Computer Configuration/Policies/Security Settings/Account Lockout Policy/Account lockout threshold', '10 attempts', '5 attempts'],
  ['User Configuration/Policies/Administrative Templates/Control Panel/Personalization/Screen saver timeout', '900 seconds', '600 seconds'],
  ['Computer Configuration/Policies/Administrative Templates/Windows Update/Configure Automatic Updates', 'Not configured', 'Enabled (4 - Auto download and schedule)'],
  ['User Configuration/Preferences/Drive Maps/S:', '\\\\fs01\\staff', '\\\\fs02\\staff'],
  ['Computer Configuration/Policies/Administrative Templates/System/Removable Storage Access/All Removable Storage classes: Deny all access', 'Disabled', 'Enabled'],
];

const ENTRA_ROLES = ['Global Administrator', 'Exchange Administrator', 'SharePoint Administrator',
  'Helpdesk Administrator', 'User Administrator', 'Teams Administrator'];
const SP_SITES = ['/sites/CurriculumHub', '/sites/HR-Internal', '/sites/BoardDocs', '/sites/ITKnowledgeBase'];

const USER_ATTRS = [
  ['title', 'Teacher', 'Lead Teacher'], ['department', 'Elementary', 'Middle School'],
  ['telephoneNumber', 'ext. 4102', 'ext. 4310'], ['physicalDeliveryOfficeName', 'Building A', 'Building C'],
  ['manager', 'CN=Mona Meyer', 'CN=Nate Norris'], ['description', '', 'Long-term substitute'],
  ['scriptPath', 'logon.bat', 'logon-v2.bat'], ['memberOf-note', 'Staff', 'Staff; Curriculum Team'],
];

// ------------------------------------------------------------------ rng
let rngState = 42;
function rand() { // deterministic LCG so reseeding is reproducible
  rngState = (rngState * 1664525 + 1013904223) % 4294967296;
  return rngState / 4294967296;
}
const pick = (arr) => arr[Math.floor(rand() * arr.length)];
const chance = (p) => rand() < p;
const randInt = (a, b) => a + Math.floor(rand() * (b - a + 1));

const users = [];
for (let i = 0; i < 60; i++) {
  const f = FIRST[i % FIRST.length];
  const l = LAST[(i * 7 + 3) % LAST.length];
  users.push({ sam: (f[0] + l).toLowerCase(), name: `${f} ${l}` });
}
const workstations = [];
for (let i = 0; i < 40; i++) workstations.push(`WS-${100 + i * 3}`);
for (let i = 0; i < 12; i++) workstations.push(`LAPTOP-${200 + i * 5}`);

// demo = 1 marks these as sample rows so "remove demo data" can delete only
// seeded events and preserve anything a real collector ingested.
const insertEvent = db.prepare(`
  INSERT INTO events (ts, category, action, status, actor, target, target_type, source, dc, event_id, details, demo)
  VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)`);

function add(ts, category, action, opts = {}) {
  insertEvent.run(
    ts.toISOString(), category, action, opts.status || 'Success',
    opts.actor || null, opts.target || null, opts.targetType || null,
    opts.source || null, opts.dc || pick(DCS), opts.eventId || null,
    opts.details ? JSON.stringify(opts.details) : null
  );
}

function dayTime(day, hourMin = 7, hourMax = 17) {
  const d = new Date();
  d.setUTCDate(d.getUTCDate() - day);
  d.setUTCHours(randInt(hourMin, hourMax), randInt(0, 59), randInt(0, 59), 0);
  if (d > new Date()) d.setTime(Date.now() - randInt(1, 120) * 60000); // keep "today" in the past
  return d;
}

// ------------------------------------------------------------- generators
function seedLogons(day) {
  const n = randInt(60, 110);
  for (let i = 0; i < n; i++) {
    const u = pick(users);
    const ws = pick(workstations);
    const type = pick(['Interactive', 'Interactive', 'Interactive', 'Network', 'Network', 'RemoteInteractive', 'Service']);
    add(dayTime(day, 6, 18), 'logon', 'Logon Success', {
      actor: u.sam, target: u.sam, targetType: 'User', source: ws, eventId: 4624,
      details: { logonType: type, ip: `10.20.${randInt(1, 40)}.${randInt(10, 250)}`, domain: DOMAIN },
    });
    if (chance(0.25)) {
      add(dayTime(day, 6, 18), 'logon', 'Logoff', {
        actor: u.sam, target: u.sam, targetType: 'User', source: ws, eventId: 4634,
        details: { logonType: type },
      });
    }
  }
  // scattered failures (typos)
  for (let i = 0; i < randInt(4, 14); i++) {
    const u = pick(users);
    add(dayTime(day, 6, 18), 'logon', 'Logon Failed', {
      status: 'Failure', actor: u.sam, target: u.sam, targetType: 'User', source: pick(workstations), eventId: 4625,
      details: { logonType: 'Interactive', failureReason: 'Unknown user name or bad password', subStatus: '0xC000006A' },
    });
  }
}

function seedPasswords(day) {
  for (let i = 0; i < randInt(1, 5); i++) {
    const u = pick(users);
    if (chance(0.55)) {
      add(dayTime(day), 'password', 'Password Changed', {
        actor: u.sam, target: u.sam, targetType: 'User', source: pick(workstations), eventId: 4723,
        details: { method: 'Self-service (Ctrl+Alt+Del)' },
      });
    } else {
      add(dayTime(day), 'password', 'Password Reset', {
        actor: pick(HELPDESK), target: u.sam, targetType: 'User', source: 'HELPDESK-01', eventId: 4724,
        details: { method: 'Admin-initiated reset', mustChangeAtNextLogon: true },
      });
    }
  }
  if (chance(0.35)) {
    const u = pick(users);
    add(dayTime(day), 'password', 'Password Change Failed', {
      status: 'Failure', actor: u.sam, target: u.sam, targetType: 'User', source: pick(workstations), eventId: 4723,
      details: { failureReason: 'New password does not meet complexity requirements' },
    });
  }
}

function seedLockout(day, user, ws, attempts) {
  const base = dayTime(day, 8, 15);
  for (let i = 0; i < attempts; i++) {
    add(new Date(base.getTime() + i * randInt(5, 40) * 1000), 'logon', 'Logon Failed', {
      status: 'Failure', actor: user.sam, target: user.sam, targetType: 'User', source: ws, eventId: 4625,
      details: { logonType: 'Network', failureReason: 'Unknown user name or bad password', subStatus: '0xC000006A' },
    });
  }
  const lockTs = new Date(base.getTime() + attempts * 30 * 1000);
  add(lockTs, 'logon', 'Account Locked Out', {
    status: 'Failure', actor: 'SYSTEM', target: user.sam, targetType: 'User', source: ws, eventId: 4740,
    details: { callerComputer: ws, note: 'Lockout threshold reached' },
  });
  if (chance(0.85)) {
    add(new Date(lockTs.getTime() + randInt(3, 40) * 60000), 'password', 'Account Unlocked', {
      actor: pick(HELPDESK), target: user.sam, targetType: 'User', source: 'HELPDESK-01', eventId: 4767,
      details: { method: 'Helpdesk unlock' },
    });
  }
}

function seedChanges(day) {
  for (let i = 0; i < randInt(2, 8); i++) {
    const roll = rand();
    const admin = pick([...ADMINS, ...HELPDESK]);
    const t = dayTime(day);
    if (roll < 0.30) {
      const u = pick(users);
      const attr = pick(USER_ATTRS);
      add(t, 'change', 'User Modified', {
        actor: admin, target: u.sam, targetType: 'User', source: 'ADMIN-CONSOLE', eventId: 4738,
        details: { displayName: u.name, changes: [{ attribute: attr[0], before: attr[1], after: attr[2] }] },
      });
    } else if (roll < 0.50) {
      const g = pick(GROUPS.filter((x) => !PRIV_GROUPS.includes(x)));
      const u = pick(users);
      const added = chance(0.7);
      add(t, 'change', added ? 'Group Member Added' : 'Group Member Removed', {
        actor: admin, target: g, targetType: 'Group', source: 'ADMIN-CONSOLE', eventId: added ? 4728 : 4729,
        details: { member: `${u.sam} (${u.name})`, changes: [{ attribute: 'member', before: added ? '—' : u.sam, after: added ? u.sam : '—' }] },
      });
    } else if (roll < 0.62) {
      const f = pick(FIRST); const l = pick(LAST);
      const sam = (f[0] + l).toLowerCase() + randInt(2, 99);
      add(t, 'change', 'User Created', {
        actor: admin, target: sam, targetType: 'User', source: 'ADMIN-CONSOLE', eventId: 4720,
        details: { displayName: `${f} ${l}`, ou: pick(OUS), changes: [
          { attribute: 'sAMAccountName', before: '—', after: sam },
          { attribute: 'userPrincipalName', before: '—', after: `${sam}@${DOMAIN}` },
          { attribute: 'enabled', before: '—', after: 'true' },
        ] },
      });
    } else if (roll < 0.70) {
      const u = pick(users);
      const disable = chance(0.6);
      add(t, 'change', disable ? 'User Disabled' : 'User Enabled', {
        actor: admin, target: u.sam, targetType: 'User', source: 'ADMIN-CONSOLE', eventId: disable ? 4725 : 4722,
        details: { changes: [{ attribute: 'userAccountControl', before: disable ? 'Enabled' : 'Disabled', after: disable ? 'Disabled' : 'Enabled' }] },
      });
    } else if (roll < 0.80) {
      const ws = `WS-${randInt(400, 600)}`;
      add(t, 'change', 'Computer Created', {
        actor: pick(ADMINS), target: ws, targetType: 'Computer', source: 'MDT-01', eventId: 4741,
        details: { ou: 'OU=Workstations,DC=district,DC=local', changes: [{ attribute: 'dNSHostName', before: '—', after: `${ws.toLowerCase()}.${DOMAIN}` }] },
      });
    } else if (roll < 0.88) {
      const ou = pick(OUS);
      add(t, 'change', 'OU Modified', {
        actor: pick(ADMINS), target: ou, targetType: 'OU', source: 'ADMIN-CONSOLE', eventId: 5136,
        details: { changes: [{ attribute: 'gPLink', before: '(1 linked GPO)', after: '(2 linked GPOs)' }] },
      });
    } else if (roll < 0.95) {
      const g = `Project-${pick(['Falcon', 'Beacon', 'Summit', 'Meridian'])}-${randInt(1, 9)}`;
      add(t, 'change', 'Group Created', {
        actor: admin, target: g, targetType: 'Group', source: 'ADMIN-CONSOLE', eventId: 4731,
        details: { groupScope: 'Global', groupType: 'Security', changes: [{ attribute: 'sAMAccountName', before: '—', after: g }] },
      });
    } else {
      const u = pick(users);
      add(t, 'change', 'User Deleted', {
        actor: pick(ADMINS), target: `${u.sam}-old`, targetType: 'User', source: 'ADMIN-CONSOLE', eventId: 4726,
        details: { displayName: `${u.name} (separated)` },
      });
    }
  }
}

function seedGpo(day) {
  if (!chance(0.4)) return;
  const t = dayTime(day);
  const gpo = pick(GPOS);
  const roll = rand();
  if (roll < 0.55) {
    const s = pick(GPO_SETTINGS);
    add(t, 'gpo', 'GPO Modified', {
      actor: pick(ADMINS), target: gpo, targetType: 'GPO', source: 'ADMIN-CONSOLE', eventId: 5136,
      details: { versionBefore: randInt(3, 20), versionAfter: randInt(21, 40), changes: [{ attribute: s[0], before: s[1], after: s[2] }] },
    });
  } else if (roll < 0.75) {
    const linked = chance(0.6);
    add(t, 'gpo', linked ? 'GPO Linked' : 'GPO Unlinked', {
      actor: pick(ADMINS), target: gpo, targetType: 'GPO', source: 'ADMIN-CONSOLE', eventId: 5136,
      details: { scope: pick(OUS), changes: [{ attribute: 'gPLink', before: linked ? 'Not linked' : `Linked to ${pick(OUS)}`, after: linked ? `Linked to ${pick(OUS)}` : 'Not linked' }] },
    });
  } else if (roll < 0.88) {
    add(t, 'gpo', 'GPO Enforcement Changed', {
      actor: pick(ADMINS), target: gpo, targetType: 'GPO', source: 'ADMIN-CONSOLE', eventId: 5136,
      details: { scope: pick(OUS), changes: [{ attribute: 'enforced', before: 'No', after: 'Yes' }] },
    });
  } else {
    const name = `Pilot - ${pick(['Edge Settings', 'OneDrive KFM', 'Defender ASR', 'Printer Deployment'])}`;
    add(t, 'gpo', 'GPO Created', {
      actor: pick(ADMINS), target: name, targetType: 'GPO', source: 'ADMIN-CONSOLE', eventId: 5137,
      details: { changes: [{ attribute: 'displayName', before: '—', after: name }] },
    });
  }
}

function seedCloud(day) {
  for (let i = 0; i < randInt(1, 6); i++) {
    const t = dayTime(day);
    const roll = rand();
    const admin = pick([...ADMINS.map((a) => `${a}@${DOMAIN}`), `hd.jvance@${DOMAIN}`]);
    if (roll < 0.25) {
      const u = pick(users);
      add(t, 'cloud', 'Entra User Modified', {
        actor: admin, target: `${u.sam}@${DOMAIN}`, targetType: 'Entra User', source: 'Entra ID', dc: 'Entra ID', eventId: null,
        details: { workload: 'AzureActiveDirectory', changes: [{ attribute: pick(['jobTitle', 'department', 'usageLocation', 'officeLocation']), before: 'Elementary', after: 'Middle School' }] },
      });
    } else if (roll < 0.42) {
      const u = pick(users);
      const added = chance(0.7);
      add(t, 'cloud', added ? 'Entra Group Member Added' : 'Entra Group Member Removed', {
        actor: admin, target: pick(['M365-Staff-Licensed', 'Teams-Faculty', 'Intune-Pilot', 'SSPR-Enabled']), targetType: 'Entra Group', source: 'Entra ID', dc: 'Entra ID',
        details: { workload: 'AzureActiveDirectory', member: `${u.sam}@${DOMAIN}` },
      });
    } else if (roll < 0.55) {
      const u = pick(users);
      add(t, 'cloud', 'Entra User Created', {
        actor: 'AAD Connect Sync', target: `${u.sam}${randInt(2, 99)}@${DOMAIN}`, targetType: 'Entra User', source: 'Directory Sync', dc: 'Entra ID',
        details: { workload: 'AzureActiveDirectory', syncedFrom: 'On-premises AD' },
      });
    } else if (roll < 0.72) {
      const u = pick(users);
      add(t, 'cloud', 'SharePoint Permission Changed', {
        actor: admin, target: pick(SP_SITES), targetType: 'SharePoint Site', source: 'SharePoint Online', dc: 'M365',
        details: { workload: 'SharePoint', changes: [{ attribute: `Member access for ${u.sam}@${DOMAIN}`, before: 'Read', after: pick(['Edit', 'Full Control', 'None']) }] },
      });
    } else if (roll < 0.85) {
      const u = pick(users);
      add(t, 'cloud', 'Mailbox Permission Granted', {
        actor: admin, target: `${u.sam}@${DOMAIN}`, targetType: 'Mailbox', source: 'Exchange Online', dc: 'M365',
        details: { workload: 'Exchange', changes: [{ attribute: 'FullAccess', before: '—', after: `granted to ${pick(HELPDESK)}@${DOMAIN}` }] },
      });
    } else if (roll < 0.93) {
      add(t, 'cloud', 'SharePoint Sharing Link Created', {
        actor: `${pick(users).sam}@${DOMAIN}`, target: pick(SP_SITES) + '/Shared Documents/' + pick(['Budget-FY27.xlsx', 'Staff-Handbook.docx', 'Testing-Calendar.xlsx']), targetType: 'SharePoint Item', source: 'SharePoint Online', dc: 'M365',
        details: { workload: 'SharePoint', linkType: pick(['Organization view', 'Specific people', 'Organization edit']) },
      });
    } else {
      add(t, 'cloud', 'Role Assigned', {
        actor: `it.admin@${DOMAIN}`, target: pick(ENTRA_ROLES.slice(3)), targetType: 'Entra Role', source: 'Entra ID', dc: 'Entra ID',
        details: { workload: 'AzureActiveDirectory', member: `${pick(users).sam}@${DOMAIN}` },
      });
    }
  }
}

// Story arcs that make the demo compelling and trigger the built-in alerts.
function seedStoryArcs() {
  // 1) Yesterday: brute-force attack against a service account, then lockout.
  const bf = new Date(); bf.setUTCDate(bf.getUTCDate() - 1); bf.setUTCHours(3, 12, 0, 0);
  for (let i = 0; i < 24; i++) {
    add(new Date(bf.getTime() + i * 11000), 'logon', 'Logon Failed', {
      status: 'Failure', actor: 'svc-backup', target: 'svc-backup', targetType: 'User', source: 'WS-217', dc: 'DC02', eventId: 4625,
      details: { logonType: 'Network', failureReason: 'Unknown user name or bad password', subStatus: '0xC000006A', ip: '10.20.31.44' },
    });
  }
  add(new Date(bf.getTime() + 24 * 11000), 'logon', 'Account Locked Out', {
    status: 'Failure', actor: 'SYSTEM', target: 'svc-backup', targetType: 'User', source: 'WS-217', dc: 'DC02', eventId: 4740,
    details: { callerComputer: 'WS-217', note: 'Lockout threshold reached' },
  });

  // 2) Two days ago: a helpdesk tech was added to Domain Admins, removed 40 min later.
  const pg = new Date(); pg.setUTCDate(pg.getUTCDate() - 2); pg.setUTCHours(14, 5, 0, 0);
  add(pg, 'change', 'Group Member Added', {
    actor: 'mnorris.adm', target: 'Domain Admins', targetType: 'Group', source: 'ADMIN-CONSOLE', dc: 'DC01', eventId: 4728,
    details: { member: 'hd.tramsey (Tessa Ramsey)', changes: [{ attribute: 'member', before: '—', after: 'hd.tramsey' }] },
  });
  add(new Date(pg.getTime() + 40 * 60000), 'change', 'Group Member Removed', {
    actor: 'it.admin', target: 'Domain Admins', targetType: 'Group', source: 'ADMIN-CONSOLE', dc: 'DC01', eventId: 4729,
    details: { member: 'hd.tramsey (Tessa Ramsey)', changes: [{ attribute: 'member', before: 'hd.tramsey', after: '—' }] },
  });

  // 3) This morning: password-policy GPO tightened.
  const gp = new Date(); gp.setUTCHours(8, 41, 0, 0);
  if (gp > new Date()) gp.setUTCDate(gp.getUTCDate() - 1);
  add(gp, 'gpo', 'GPO Modified', {
    actor: 'it.admin', target: 'Password Policy', targetType: 'GPO', source: 'ADMIN-CONSOLE', dc: 'DC01', eventId: 5136,
    details: { versionBefore: 14, versionAfter: 15, changes: [
      { attribute: 'Computer Configuration/Policies/Security Settings/Account Policies/Minimum password length', before: '8 characters', after: '14 characters' },
      { attribute: 'Computer Configuration/Policies/Security Settings/Account Policies/Password must meet complexity requirements', before: 'Enabled', after: 'Enabled' },
    ] },
  });

  // 4) Three days ago: Global Administrator assigned in Entra.
  const ra = new Date(); ra.setUTCDate(ra.getUTCDate() - 3); ra.setUTCHours(16, 22, 0, 0);
  add(ra, 'cloud', 'Role Assigned', {
    actor: `it.admin@${DOMAIN}`, target: 'Global Administrator', targetType: 'Entra Role', source: 'Entra ID', dc: 'Entra ID',
    details: { workload: 'AzureActiveDirectory', member: `mnorris.adm@${DOMAIN}` },
  });

  // 5) Four days ago: mailbox forwarding set (exfil pattern).
  const mf = new Date(); mf.setUTCDate(mf.getUTCDate() - 4); mf.setUTCHours(19, 3, 0, 0);
  add(mf, 'cloud', 'Mailbox Forwarding Set', {
    actor: `gabbott@${DOMAIN}`, target: `gabbott@${DOMAIN}`, targetType: 'Mailbox', source: 'Exchange Online', dc: 'M365',
    details: { workload: 'Exchange', changes: [{ attribute: 'ForwardingSmtpAddress', before: '—', after: 'g.abbott.personal@extmail.example' }] },
  });
}

// -------------------------------------------------------------------- main
function seed() {
  const existing = db.prepare('SELECT COUNT(*) AS n FROM events').get().n;
  if (existing > 0 && !process.env.SEED_FORCE) {
    console.log(`Database already has ${existing} events — skipping seed (set SEED_FORCE=1 to reseed).`);
    ensureBuiltinRules();
    return;
  }
  if (process.env.SEED_FORCE) {
    db.exec('DELETE FROM events; DELETE FROM alerts; DELETE FROM alert_rules;');
  }
  console.log(`Seeding ${DAYS} days of demo audit data...`);
  ensureBuiltinRules();

  db.exec('BEGIN');
  for (let day = DAYS; day >= 0; day--) {
    const weekend = [0, 6].includes((new Date(Date.now() - day * 86400000)).getUTCDay());
    if (!weekend) {
      seedLogons(day);
      seedPasswords(day);
      seedChanges(day);
      seedGpo(day);
      seedCloud(day);
      if (chance(0.3)) seedLockout(day, pick(users), pick(workstations), randInt(5, 9));
    } else if (chance(0.5)) {
      seedLogons(day); // skeleton weekend activity
    }
  }
  seedStoryArcs();
  db.exec('COMMIT');

  // Build the rollups from the seeded events.
  rebuildRollups();

  // Backfill alerts by replaying the real engine over the last 7 days.
  const since = new Date(Date.now() - 7 * 86400000).toISOString();
  const recent = db.prepare('SELECT * FROM events WHERE ts >= ? ORDER BY ts ASC').all(since);
  let fired = 0;
  for (const ev of recent) fired += evaluateEvent(ev, { quiet: true }).length;

  setSetting('seeded_at', new Date().toISOString());
  const total = db.prepare('SELECT COUNT(*) AS n FROM events').get().n;
  console.log(`Seeded ${total} events, ${fired} alerts fired.`);
}

seed();
