'use strict';
// Authentication: scrypt password hashing, server-side sessions, and a small
// in-memory login rate limiter. No external dependencies.
const crypto = require('node:crypto');
const { db } = require('./db');

const ROLES = ['admin', 'auditor'];
const SESSION_TTL_MS = 12 * 60 * 60 * 1000; // 12 hours
const SCRYPT = { N: 16384, r: 8, p: 1, keylen: 64 };

// ------------------------------------------------------------- passwords
function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(String(password), salt, SCRYPT.keylen, { N: SCRYPT.N, r: SCRYPT.r, p: SCRYPT.p });
  return `scrypt$${SCRYPT.N}$${SCRYPT.r}$${SCRYPT.p}$${salt.toString('hex')}$${hash.toString('hex')}`;
}

function verifyPassword(password, stored) {
  try {
    const [scheme, N, r, p, saltHex, hashHex] = String(stored).split('$');
    if (scheme !== 'scrypt') return false;
    const salt = Buffer.from(saltHex, 'hex');
    const expected = Buffer.from(hashHex, 'hex');
    const actual = crypto.scryptSync(String(password), salt, expected.length,
      { N: parseInt(N, 10), r: parseInt(r, 10), p: parseInt(p, 10) });
    return expected.length === actual.length && crypto.timingSafeEqual(expected, actual);
  } catch {
    return false;
  }
}

function validatePasswordStrength(password) {
  if (typeof password !== 'string' || password.length < 12) {
    return 'Password must be at least 12 characters';
  }
  return null;
}

// ---------------------------------------------------------------- users
function countUsers() {
  return db.prepare('SELECT COUNT(*) AS n FROM users').get().n;
}

function getUserByUsername(username) {
  return db.prepare('SELECT * FROM users WHERE username = ?').get(String(username || ''));
}

function getUserById(id) {
  return db.prepare('SELECT * FROM users WHERE id = ?').get(id);
}

function listUsers() {
  return db.prepare('SELECT id, username, role, created_at, last_login FROM users ORDER BY username COLLATE NOCASE').all();
}

function createUser(username, password, role = 'auditor') {
  username = String(username || '').trim();
  if (!/^[A-Za-z0-9._@-]{2,64}$/.test(username)) {
    throw new Error('Username must be 2–64 chars: letters, digits, and . _ @ -');
  }
  const strengthError = validatePasswordStrength(password);
  if (strengthError) throw new Error(strengthError);
  if (!ROLES.includes(role)) role = 'auditor';
  if (getUserByUsername(username)) throw new Error(`User "${username}" already exists`);
  const r = db.prepare(
    'INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)'
  ).run(username, hashPassword(password), role, new Date().toISOString());
  return getUserById(Number(r.lastInsertRowid));
}

function setPassword(userId, password) {
  const strengthError = validatePasswordStrength(password);
  if (strengthError) throw new Error(strengthError);
  db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(hashPassword(password), userId);
}

function setRole(userId, role) {
  if (!ROLES.includes(role)) throw new Error('Invalid role');
  db.prepare('UPDATE users SET role = ? WHERE id = ?').run(role, userId);
}

function deleteUser(userId) {
  db.prepare('DELETE FROM users WHERE id = ?').run(userId);
}

function countAdmins() {
  return db.prepare("SELECT COUNT(*) AS n FROM users WHERE role = 'admin'").get().n;
}

// ------------------------------------------------------------- sessions
const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');

function createSession(userId, ip) {
  const token = crypto.randomBytes(32).toString('hex');
  const now = Date.now();
  db.prepare('INSERT INTO sessions (token_hash, user_id, created_at, expires_at, ip) VALUES (?, ?, ?, ?, ?)')
    .run(sha256(token), userId, new Date(now).toISOString(), new Date(now + SESSION_TTL_MS).toISOString(), ip || null);
  db.prepare('UPDATE users SET last_login = ? WHERE id = ?').run(new Date(now).toISOString(), userId);
  return token;
}

function resolveSession(token) {
  if (!token) return null;
  const row = db.prepare('SELECT * FROM sessions WHERE token_hash = ?').get(sha256(token));
  if (!row) return null;
  if (new Date(row.expires_at).getTime() < Date.now()) {
    db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(row.token_hash);
    return null;
  }
  const user = getUserById(row.user_id);
  if (!user) return null;
  return { id: user.id, username: user.username, role: user.role };
}

function destroySession(token) {
  if (token) db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(sha256(token));
}

function destroyUserSessions(userId) {
  db.prepare('DELETE FROM sessions WHERE user_id = ?').run(userId);
}

function cleanupSessions() {
  db.prepare('DELETE FROM sessions WHERE expires_at < ?').run(new Date().toISOString());
}

// -------------------------------------------------------- rate limiting
// Per-IP failed-login throttle. Bounded, in-memory; resets on restart.
const attempts = new Map();
const MAX_FAILURES = 8;
const WINDOW_MS = 15 * 60 * 1000;

function loginBlocked(ip) {
  const a = attempts.get(ip);
  if (!a) return 0;
  if (a.lockedUntil && a.lockedUntil > Date.now()) {
    return Math.ceil((a.lockedUntil - Date.now()) / 1000);
  }
  return 0;
}

function recordFailure(ip) {
  const now = Date.now();
  let a = attempts.get(ip);
  if (!a || now - a.first > WINDOW_MS) a = { first: now, count: 0, lockedUntil: 0 };
  a.count++;
  if (a.count >= MAX_FAILURES) a.lockedUntil = now + WINDOW_MS;
  attempts.set(ip, a);
  if (attempts.size > 5000) attempts.clear(); // crude bound against memory growth
}

function recordSuccess(ip) {
  attempts.delete(ip);
}

// ------------------------------------------------------------- cookies
function parseCookies(header) {
  const out = {};
  (header || '').split(';').forEach((pair) => {
    const i = pair.indexOf('=');
    if (i > -1) out[pair.slice(0, i).trim()] = decodeURIComponent(pair.slice(i + 1).trim());
  });
  return out;
}

const COOKIE_NAME = 'adap_session';
function sessionCookie(token, { secure, maxAgeSec }) {
  const parts = [
    `${COOKIE_NAME}=${token}`,
    'Path=/',
    'HttpOnly',
    'SameSite=Lax',
    `Max-Age=${maxAgeSec}`,
  ];
  if (secure) parts.push('Secure');
  return parts.join('; ');
}

module.exports = {
  ROLES, SESSION_TTL_MS, COOKIE_NAME,
  hashPassword, verifyPassword, validatePasswordStrength,
  countUsers, getUserByUsername, getUserById, listUsers, createUser,
  setPassword, setRole, deleteUser, countAdmins,
  createSession, resolveSession, destroySession, destroyUserSessions, cleanupSessions,
  loginBlocked, recordFailure, recordSuccess,
  parseCookies, sessionCookie,
};
