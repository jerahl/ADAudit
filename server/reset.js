'use strict';
// Remove data from the command line.
//   node server/reset.js               remove demo/sample data only (keeps real events)
//   node server/reset.js --all --yes   wipe ALL events and triggered alerts
const { db } = require('./db');

const args = process.argv.slice(2);
const all = args.includes('--all');
const yes = args.includes('--yes') || args.includes('-y');

const demoCount = db.prepare('SELECT COUNT(*) AS n FROM events WHERE demo = 1').get().n;
const realCount = db.prepare('SELECT COUNT(*) AS n FROM events WHERE demo = 0').get().n;

if (all) {
  if (!yes) {
    console.error(
      `Refusing to wipe ALL data without confirmation.\n` +
      `This would delete ${demoCount + realCount} events (${realCount} real, ${demoCount} demo) and all alerts.\n` +
      `Re-run with:  node server/reset.js --all --yes`
    );
    process.exit(1);
  }
  db.exec('BEGIN');
  const n = db.prepare('SELECT COUNT(*) AS n FROM events').get().n;
  db.exec('DELETE FROM events; DELETE FROM alerts;');
  db.exec('COMMIT');
  console.log(`Removed all data: ${n} events and every triggered alert.`);
} else {
  db.exec('BEGIN');
  db.prepare('DELETE FROM alerts WHERE event_ref IN (SELECT id FROM events WHERE demo = 1)').run();
  db.prepare('DELETE FROM events WHERE demo = 1').run();
  db.exec('COMMIT');
  console.log(`Removed ${demoCount} demo events. ${realCount} real events preserved.`);
  if (realCount === 0) console.log('Tip: point a collector at POST /api/events to start ingesting real audit data.');
}
