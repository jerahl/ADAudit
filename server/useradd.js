'use strict';
// Create or update an operator account from the command line.
//   node server/useradd.js <username> [--role admin|auditor] [--password <pw>]
//   node server/useradd.js <username> --admin            (shorthand for --role admin)
// With no --password, a strong random one is generated and printed once.
const crypto = require('node:crypto');
const auth = require('./auth');

const argv = process.argv.slice(2);
const positional = argv.filter((a) => !a.startsWith('-'));
const username = positional[0];

function flag(name) {
  const i = argv.indexOf(name);
  return i > -1 ? (argv[i + 1] || '') : null;
}

if (!username) {
  console.error('Usage: node server/useradd.js <username> [--role admin|auditor] [--password <pw>]');
  process.exit(1);
}

let role = flag('--role');
if (argv.includes('--admin')) role = 'admin';
if (!role) role = auth.countUsers() === 0 ? 'admin' : 'auditor'; // first account defaults to admin
if (!auth.ROLES.includes(role)) {
  console.error(`Invalid role "${role}". Use one of: ${auth.ROLES.join(', ')}`);
  process.exit(1);
}

let password = flag('--password');
let generated = false;
if (!password) {
  // 18 url-safe chars — comfortably above the 12-char minimum.
  password = crypto.randomBytes(14).toString('base64url').slice(0, 18);
  generated = true;
}

try {
  const existing = auth.getUserByUsername(username);
  if (existing) {
    auth.setPassword(existing.id, password);
    if (role !== existing.role) auth.setRole(existing.id, role);
    console.log(`Updated user "${username}" (role: ${role}).`);
  } else {
    auth.createUser(username, password, role);
    console.log(`Created user "${username}" (role: ${role}).`);
  }
  if (generated) console.log(`Generated password: ${password}\n(store it now — it is not shown again)`);
} catch (e) {
  console.error(`Error: ${e.message}`);
  process.exit(1);
}
