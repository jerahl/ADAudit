'use strict';
/* AD Audit Pro — single-page frontend (no build step). */

// ------------------------------------------------------------------ helpers
const $ = (sel, el = document) => el.querySelector(sel);
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

async function api(path, opts = {}) {
  const res = await fetch(path, {
    headers: { 'Content-Type': 'application/json' },
    credentials: 'same-origin',
    ...opts,
    body: opts.body ? JSON.stringify(opts.body) : undefined,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    // Session expired or lost mid-session → bounce to the login screen.
    if (res.status === 401 && SESSION.user) { SESSION.user = null; boot(); }
    const err = new Error(data.error || `${res.status} ${res.statusText}`);
    err.status = res.status;
    throw err;
  }
  return data;
}

// Current signed-in operator; null until /api/auth/me resolves.
const SESSION = { user: null };
const isAdmin = () => SESSION.user && SESSION.user.role === 'admin';

const dtFmt = new Intl.DateTimeFormat(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
const dayFmt = new Intl.DateTimeFormat(undefined, { month: 'short', day: 'numeric' });
function fmtTs(ts) { return ts ? dtFmt.format(new Date(ts)) : '—'; }
function relTime(ts) {
  const s = (Date.now() - new Date(ts).getTime()) / 1000;
  if (s < 0) return 'just now';
  if (s < 60) return `${Math.floor(s)}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}
function debounce(fn, ms) { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); }; }
function toast(msg, ok = true) {
  const el = document.createElement('div');
  el.className = 'toast';
  el.textContent = msg;
  if (!ok) el.style.background = 'var(--st-critical)';
  document.body.appendChild(el);
  setTimeout(() => el.remove(), 3200);
}

// ---------------------------------------------------------------- constants
const CATS = {
  change:   { label: 'Directory Changes', color: 'var(--cat-change)' },
  logon:    { label: 'Logons',            color: 'var(--cat-logon)' },
  password: { label: 'Passwords',         color: 'var(--cat-password)' },
  gpo:      { label: 'Group Policy',      color: 'var(--cat-gpo)' },
  cloud:    { label: 'Entra ID & M365',   color: 'var(--cat-cloud)' },
};
const RANGES = [
  ['24h', 'Last 24 hours', 1], ['7d', 'Last 7 days', 7], ['30d', 'Last 30 days', 30],
  ['90d', 'Last 90 days', 90], ['all', 'All time', 0],
];
function rangeFrom(key) {
  const r = RANGES.find((x) => x[0] === key);
  if (!r || !r[2]) return '';
  return new Date(Date.now() - r[2] * 86400000).toISOString();
}

const ICONS = {
  dashboard: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="7" height="9" rx="1.5"/><rect x="14" y="3" width="7" height="5" rx="1.5"/><rect x="14" y="12" width="7" height="9" rx="1.5"/><rect x="3" y="16" width="7" height="5" rx="1.5"/></svg>',
  change: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 3v18M5 8l7-5 7 5M5 16l7 5 7-5"/></svg>',
  logon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M15 3h4a1 1 0 011 1v16a1 1 0 01-1 1h-4M10 17l5-5-5-5M15 12H3"/></svg>',
  password: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="4" y="10" width="16" height="10" rx="2"/><path d="M8 10V7a4 4 0 018 0v3"/></svg>',
  gpo: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 3H6a1 1 0 00-1 1v16a1 1 0 001 1h12a1 1 0 001-1V8l-5-5z"/><path d="M14 3v5h5M9 13h6M9 17h6"/></svg>',
  cloud: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M7 18a4.5 4.5 0 01-.7-8.95 6 6 0 0111.6 1.6A4 4 0 0117 18H7z"/></svg>',
  alerts: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M18 8a6 6 0 00-12 0c0 7-3 9-3 9h18s-3-2-3-9M10.3 21a2 2 0 003.4 0"/></svg>',
  settings: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 00.3 1.9l.1.1a2 2 0 11-2.8 2.8l-.1-.1a1.7 1.7 0 00-1.9-.3 1.7 1.7 0 00-1 1.5V21a2 2 0 11-4 0v-.1a1.7 1.7 0 00-1-1.6 1.7 1.7 0 00-1.9.3l-.1.1a2 2 0 11-2.8-2.8l.1-.1a1.7 1.7 0 00.3-1.9 1.7 1.7 0 00-1.5-1H3a2 2 0 110-4h.1a1.7 1.7 0 001.6-1 1.7 1.7 0 00-.3-1.9l-.1-.1a2 2 0 112.8-2.8l.1.1a1.7 1.7 0 001.9.3h0a1.7 1.7 0 001-1.5V3a2 2 0 114 0v.1a1.7 1.7 0 001 1.5h0a1.7 1.7 0 001.9-.3l.1-.1a2 2 0 112.8 2.8l-.1.1a1.7 1.7 0 00-.3 1.9v0a1.7 1.7 0 001.5 1H21a2 2 0 110 4h-.1a1.7 1.7 0 00-1.5 1z"/></svg>',
};

ICONS.users = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M17 21v-2a4 4 0 00-4-4H5a4 4 0 00-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 00-3-3.87M16 3.13a4 4 0 010 7.75"/></svg>';

// [key, label, icon, adminOnly]
const PAGES = [
  ['dashboard', 'Dashboard', ICONS.dashboard],
  ['changes', 'Change Timeline', ICONS.change],
  ['logons', 'Logon Auditing', ICONS.logon],
  ['passwords', 'Passwords & Lockouts', ICONS.password],
  ['gpo', 'Group Policy', ICONS.gpo],
  ['cloud', 'Entra ID & M365', ICONS.cloud],
  ['alerts', 'Alerts', ICONS.alerts],
  ['users', 'Users', ICONS.users, true],
  ['settings', 'Settings', ICONS.settings, true],
];

// ---------------------------------------------------------------- shell
function renderSidebar(active) {
  const pages = PAGES.filter(([, , , adminOnly]) => !adminOnly || isAdmin());
  const u = SESSION.user || { username: '—', role: '' };
  const initials = u.username.slice(0, 2).toUpperCase();
  $('#sidebar').innerHTML = `
    <div class="brand">
      <div class="brand-mark">AD</div>
      <div><div class="brand-name">AD Audit Pro</div><div class="brand-sub">district.local</div></div>
    </div>
    ${pages.map(([key, label, icon]) => `
      <button class="nav-item ${key === active ? 'active' : ''}" data-page="${key}">
        ${icon}<span>${label}</span>${key === 'alerts' ? '<span class="nav-badge" id="alert-badge" hidden></span>' : ''}
      </button>`).join('')}
    <div class="sidebar-footer">
      <div class="user-box">
        <div class="user-ava">${esc(initials)}</div>
        <div class="user-meta">
          <div class="user-name" title="${esc(u.username)}">${esc(u.username)}</div>
          <div class="user-role">${esc(u.role)}</div>
        </div>
        <button class="icon-btn" id="user-menu-btn" title="Account" aria-label="Account">
          <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="5" r="1.6"/><circle cx="12" cy="12" r="1.6"/><circle cx="12" cy="19" r="1.6"/></svg>
        </button>
      </div>
      <button class="theme-toggle" id="theme-toggle">
        <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M4.9 4.9l1.4 1.4m11.4 11.4l1.4 1.4M2 12h2m16 0h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg>
        <span>Toggle theme</span>
      </button>
    </div>`;
  document.querySelectorAll('.nav-item').forEach((b) =>
    b.addEventListener('click', () => { location.hash = '#/' + b.dataset.page; }));
  $('#theme-toggle').addEventListener('click', () => {
    const cur = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
    document.documentElement.dataset.theme = cur;
    localStorage.setItem('adap-theme', cur);
    render(); // charts re-read palette vars
  });
  $('#user-menu-btn').addEventListener('click', accountMenu);
  refreshAlertBadge();
}

function accountMenu() {
  const wrap = document.createElement('div');
  wrap.className = 'modal-backdrop';
  wrap.innerHTML = `<div class="modal" style="width:420px">
    <h2>Account</h2>
    <p class="card-sub">Signed in as <strong>${esc(SESSION.user.username)}</strong> (${esc(SESSION.user.role)}).</p>
    <div class="form">
      <label>Current password<input id="ac-current" type="password" autocomplete="current-password" /></label>
      <label>New password <span class="hint">at least 12 characters</span><input id="ac-new" type="password" autocomplete="new-password" /></label>
      <label>Confirm new password<input id="ac-confirm" type="password" autocomplete="new-password" /></label>
    </div>
    <div class="actions">
      <button class="btn btn-danger" id="ac-logout">Sign out</button>
      <span class="spacer" style="flex:1"></span>
      <button class="btn" id="ac-cancel">Cancel</button>
      <button class="btn btn-primary" id="ac-save">Change password</button>
    </div>
  </div>`;
  document.body.appendChild(wrap);
  wrap.addEventListener('click', (e) => { if (e.target === wrap) wrap.remove(); });
  $('#ac-cancel', wrap).addEventListener('click', () => wrap.remove());
  $('#ac-logout', wrap).addEventListener('click', async () => {
    await api('/api/auth/logout', { method: 'POST' }).catch(() => {});
    SESSION.user = null; wrap.remove(); boot();
  });
  $('#ac-save', wrap).addEventListener('click', async () => {
    const current = $('#ac-current', wrap).value;
    const password = $('#ac-new', wrap).value;
    if (password !== $('#ac-confirm', wrap).value) return toast('New passwords do not match', false);
    try {
      await api('/api/auth/password', { method: 'POST', body: { current, password } });
      wrap.remove(); toast('Password changed');
    } catch (e) { toast(e.message, false); }
  });
}

async function refreshAlertBadge() {
  if (!SESSION.user) return;
  try {
    const { openCount } = await api('/api/alerts?limit=1');
    const b = $('#alert-badge');
    if (b) { b.hidden = openCount === 0; b.textContent = openCount; }
  } catch { /* ignore */ }
}
setInterval(refreshAlertBadge, 30000);

// ------------------------------------------------------------------ charts
const tooltip = () => $('#viz-tooltip');
function showTooltip(html, x, y) {
  const t = tooltip();
  t.innerHTML = html;
  t.style.display = 'block';
  const r = t.getBoundingClientRect();
  t.style.left = Math.min(x + 14, window.innerWidth - r.width - 12) + 'px';
  t.style.top = Math.min(y + 14, window.innerHeight - r.height - 12) + 'px';
}
function hideTooltip() { tooltip().style.display = 'none'; }

// Stacked bar chart of daily counts per category. 2px surface gaps between
// segments and bars; hover column tooltip; legend rendered below.
function stackedBarChart(el, series, keys, { height = 210, meta = CATS } = {}) {
  const W = 860, H = height, padL = 36, padB = 20, padT = 8;
  const plotW = W - padL - 6, plotH = H - padB - padT;
  const max = Math.max(1, ...series.map((d) => keys.reduce((s, k) => s + (d[k] || 0), 0)));
  const step = plotW / series.length;
  const barW = Math.max(3, Math.min(34, step - 4));
  const yTicks = 3;
  let svg = '';
  for (let i = 1; i <= yTicks; i++) {
    const y = padT + plotH - (plotH * i) / yTicks;
    svg += `<line x1="${padL}" y1="${y}" x2="${W - 6}" y2="${y}" stroke="var(--grid)" stroke-width="1"/>`;
    svg += `<text x="${padL - 6}" y="${y + 3}" text-anchor="end" font-size="10" fill="var(--muted)">${Math.round((max * i) / yTicks)}</text>`;
  }
  svg += `<line x1="${padL}" y1="${padT + plotH}" x2="${W - 6}" y2="${padT + plotH}" stroke="var(--baseline)" stroke-width="1"/>`;

  const labelEvery = Math.ceil(series.length / 9);
  series.forEach((d, i) => {
    const x = padL + i * step + (step - barW) / 2;
    let y = padT + plotH;
    const present = keys.filter((k) => (d[k] || 0) > 0);
    present.forEach((k, idx) => {
      const h = ((d[k] || 0) / max) * plotH;
      const gap = idx < present.length - 1 ? 2 : 0;
      const isTop = idx === present.length - 1;
      const hh = Math.max(1, h - gap);
      y -= h;
      svg += isTop && hh >= 5
        ? `<path d="M${x} ${y + hh} v${-(hh - 3)} q0 -3 3 -3 h${barW - 6} q3 0 3 3 v${hh - 3} z" fill="${meta[k].color}"/>`
        : `<rect x="${x}" y="${y}" width="${barW}" height="${hh}" fill="${meta[k].color}"/>`;
    });
    if (i % labelEvery === 0) {
      svg += `<text x="${padL + i * step + step / 2}" y="${H - 5}" text-anchor="middle" font-size="10" fill="var(--muted)">${dayFmt.format(new Date(d.day + 'T12:00:00Z'))}</text>`;
    }
    svg += `<rect class="hover-col" data-i="${i}" x="${padL + i * step}" y="${padT}" width="${step}" height="${plotH}" fill="transparent"/>`;
  });

  el.innerHTML = `<div class="chart-wrap"><svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Events per day by category">${svg}</svg></div>
    <div class="legend">${keys.map((k) => `<span class="item"><span class="swatch" style="background:${meta[k].color}"></span>${meta[k].label}</span>`).join('')}</div>`;

  el.querySelectorAll('.hover-col').forEach((r) => {
    r.addEventListener('mousemove', (e) => {
      const d = series[+r.dataset.i];
      const total = keys.reduce((s, k) => s + (d[k] || 0), 0);
      showTooltip(`
        <div class="tt-title">${dayFmt.format(new Date(d.day + 'T12:00:00Z'))} — ${total} events</div>
        ${keys.map((k) => `<div class="tt-row"><span class="lbl"><span class="swatch" style="width:8px;height:8px;border-radius:2px;display:inline-block;background:${meta[k].color}"></span>${meta[k].label}</span><span class="val">${d[k] || 0}</span></div>`).join('')}`,
        e.clientX, e.clientY);
    });
    r.addEventListener('mouseleave', hideTooltip);
  });
}

// Single-series bar chart (title names the series; no legend needed).
function barChart(el, rows, { color = 'var(--cat-logon)', label = 'value', height = 150 } = {}) {
  const W = 860, H = height, padL = 30, padB = 18, padT = 6;
  const plotW = W - padL - 6, plotH = H - padB - padT;
  const max = Math.max(1, ...rows.map((r) => r.n));
  const step = plotW / rows.length;
  const barW = Math.max(3, Math.min(30, step - 4));
  let svg = `<line x1="${padL}" y1="${padT + plotH}" x2="${W - 6}" y2="${padT + plotH}" stroke="var(--baseline)"/>`;
  const mid = padT + plotH / 2;
  svg += `<line x1="${padL}" y1="${mid}" x2="${W - 6}" y2="${mid}" stroke="var(--grid)"/>`;
  svg += `<text x="${padL - 5}" y="${mid + 3}" text-anchor="end" font-size="10" fill="var(--muted)">${Math.round(max / 2)}</text>`;
  const labelEvery = Math.ceil(rows.length / 9);
  rows.forEach((r, i) => {
    const h = Math.max(r.n > 0 ? 2 : 0, (r.n / max) * plotH);
    const x = padL + i * step + (step - barW) / 2;
    const y = padT + plotH - h;
    if (h > 0) svg += `<path d="M${x} ${padT + plotH} v${-(Math.max(0, h - 3))} q0 -3 3 -3 h${barW - 6} q3 0 3 3 v${Math.max(0, h - 3)} z" fill="${color}"/>`;
    if (i % labelEvery === 0) svg += `<text x="${padL + i * step + step / 2}" y="${H - 4}" text-anchor="middle" font-size="10" fill="var(--muted)">${dayFmt.format(new Date(r.day + 'T12:00:00Z'))}</text>`;
    svg += `<rect class="hover-col" data-i="${i}" x="${padL + i * step}" y="${padT}" width="${step}" height="${plotH}" fill="transparent"/>`;
  });
  el.innerHTML = `<div class="chart-wrap"><svg viewBox="0 0 ${W} ${H}" role="img" aria-label="${esc(label)} per day">${svg}</svg></div>`;
  el.querySelectorAll('.hover-col').forEach((r) => {
    r.addEventListener('mousemove', (e) => {
      const d = rows[+r.dataset.i];
      showTooltip(`<div class="tt-title">${dayFmt.format(new Date(d.day + 'T12:00:00Z'))}</div><div class="tt-row"><span class="lbl">${esc(label)}</span><span class="val">${d.n}</span></div>`, e.clientX, e.clientY);
    });
    r.addEventListener('mouseleave', hideTooltip);
  });
}

function hbarList(el, rows, { color = 'var(--accent)' } = {}) {
  const max = Math.max(1, ...rows.map((r) => r.n));
  el.innerHTML = rows.length
    ? `<div class="hbar-list">${rows.map((r) => `
        <div class="hbar">
          <span class="name" title="${esc(r.name)}">${esc(r.name)}</span>
          <span class="track"><span class="fill" style="width:${(r.n / max) * 100}%;background:${r.color || color}"></span></span>
          <span class="num">${r.n}</span>
        </div>`).join('')}</div>`
    : '<div class="empty">No data</div>';
}

// ------------------------------------------------------- events table
function catDot(category) {
  const c = CATS[category] || { color: 'var(--muted)' };
  return `<span class="dot" style="background:${c.color}"></span>`;
}

function detailRows(ev) {
  const d = ev.details || {};
  const meta = [
    ['Event ID', ev.event_id ? ev.event_id : '—'],
    ['Category', CATS[ev.category]?.label || ev.category],
    ['Target type', ev.target_type || '—'],
    ['Recorded on', ev.dc || '—'],
    ['Source', ev.source || '—'],
    ['Timestamp', new Date(ev.ts).toLocaleString()],
  ];
  const extras = Object.entries(d).filter(([k]) => k !== 'changes')
    .map(([k, v]) => [k.replace(/([A-Z])/g, ' $1').replace(/^./, (c) => c.toUpperCase()), typeof v === 'object' ? JSON.stringify(v) : String(v)]);
  let html = `<div class="detail-grid">${[...meta, ...extras].map(([k, v]) =>
    `<div><div class="k">${esc(k)}</div><div class="v">${esc(v)}</div></div>`).join('')}</div>`;
  if (Array.isArray(d.changes) && d.changes.length) {
    html += `<table class="diff-tbl"><thead><tr><th style="width:44%">Attribute</th><th>Before</th><th>After</th></tr></thead><tbody>
      ${d.changes.map((c) => `<tr><td class="mono">${esc(c.attribute)}</td><td class="diff-before">${esc(c.before ?? '—')}</td><td class="diff-after">${esc(c.after ?? '—')}</td></tr>`).join('')}
    </tbody></table>`;
  }
  return html;
}

function eventsTable(el, events) {
  if (!events.length) { el.innerHTML = '<div class="empty">No events match these filters.</div>'; return; }
  el.innerHTML = `<table class="tbl">
    <thead><tr><th>Time</th><th>Action</th><th>Actor</th><th>Target</th><th>Source</th><th>DC / Service</th><th>Status</th></tr></thead>
    <tbody>${events.map((ev, i) => `
      <tr class="evt-row" data-i="${i}">
        <td class="ts" title="${esc(new Date(ev.ts).toLocaleString())}">${fmtTs(ev.ts)}<br><span style="color:var(--muted);font-size:11px">${relTime(ev.ts)}</span></td>
        <td><span class="chip">${catDot(ev.category)}${esc(ev.action)}</span></td>
        <td class="mono">${esc(ev.actor || '—')}</td>
        <td class="mono" style="max-width:230px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${esc(ev.target || '')}">${esc(ev.target || '—')}</td>
        <td class="mono">${esc(ev.source || '—')}</td>
        <td class="mono">${esc(ev.dc || '—')}</td>
        <td class="${ev.status === 'Failure' ? 'status-fail' : 'status-ok'}">${esc(ev.status)}</td>
      </tr>`).join('')}
    </tbody></table>`;
  el.querySelectorAll('.evt-row').forEach((row) => {
    row.addEventListener('click', () => {
      const open = row.nextElementSibling?.classList.contains('evt-detail');
      el.querySelectorAll('.evt-detail').forEach((d) => d.remove());
      if (open) return;
      const ev = events[+row.dataset.i];
      const tr = document.createElement('tr');
      tr.className = 'evt-detail';
      tr.innerHTML = `<td colspan="7">${detailRows(ev)}</td>`;
      row.after(tr);
    });
  });
}

// Reusable filterable event browser.
function eventBrowser(container, { category = '', title = '', defaultRange = '7d', quickActions = [] } = {}) {
  const state = { q: '', action: '', status: '', dc: '', range: defaultRange, page: 1 };
  container.innerHTML = `
    <div class="filters">
      <input type="search" placeholder="Search actor, target, action, source..." id="f-q" />
      <select id="f-action"><option value="">All actions</option></select>
      <select id="f-status"><option value="">Any status</option><option>Success</option><option>Failure</option></select>
      <select id="f-dc"><option value="">All DCs / services</option></select>
      <select id="f-range">${RANGES.map(([k, l]) => `<option value="${k}" ${k === defaultRange ? 'selected' : ''}>${l}</option>`).join('')}</select>
      <span class="spacer"></span>
      <span class="count-note" id="f-count"></span>
    </div>
    ${quickActions.length ? `<div class="filters" id="quick-chips">${quickActions.map((a) => `<button class="btn btn-sm" data-action="${esc(a)}">${esc(a)}</button>`).join('')}<button class="btn btn-sm" data-action="">All</button></div>` : ''}
    <div class="card" style="padding:6px 12px"><div id="evt-table"></div></div>
    <div class="pager">
      <button class="btn btn-sm" id="pg-prev">‹ Prev</button>
      <span class="count-note" id="pg-info"></span>
      <button class="btn btn-sm" id="pg-next">Next ›</button>
    </div>`;

  api(`/api/facets${category ? `?category=${category}` : ''}`).then((f) => {
    $('#f-action', container).innerHTML = '<option value="">All actions</option>' +
      f.actions.map((a) => `<option>${esc(a)}</option>`).join('');
    $('#f-dc', container).innerHTML = '<option value="">All DCs / services</option>' +
      f.dcs.map((d) => `<option>${esc(d)}</option>`).join('');
  });

  async function load() {
    const params = new URLSearchParams({ page: state.page, limit: 50 });
    if (category) params.set('category', category);
    if (state.q) params.set('q', state.q);
    if (state.action) params.set('action', state.action);
    if (state.status) params.set('status', state.status);
    if (state.dc) params.set('dc', state.dc);
    const from = rangeFrom(state.range);
    if (from) params.set('from', from);
    const data = await api('/api/events?' + params);
    eventsTable($('#evt-table', container), data.events);
    const pages = Math.max(1, Math.ceil(data.total / data.limit));
    const count = `${data.total.toLocaleString()}${data.totalCapped ? '+' : ''}`;
    $('#f-count', container).textContent = `${count} events${data.totalCapped ? ' — narrow the filters to see an exact count' : ''}`;
    $('#pg-info', container).textContent = `Page ${data.page}${data.totalCapped ? '' : ' of ' + pages}`;
    $('#pg-prev', container).disabled = data.page <= 1;
    $('#pg-next', container).disabled = data.page >= pages;
  }

  $('#f-q', container).addEventListener('input', debounce((e) => { state.q = e.target.value; state.page = 1; load(); }, 300));
  $('#f-action', container).addEventListener('change', (e) => { state.action = e.target.value; state.page = 1; load(); });
  $('#f-status', container).addEventListener('change', (e) => { state.status = e.target.value; state.page = 1; load(); });
  $('#f-dc', container).addEventListener('change', (e) => { state.dc = e.target.value; state.page = 1; load(); });
  $('#f-range', container).addEventListener('change', (e) => { state.range = e.target.value; state.page = 1; load(); });
  $('#pg-prev', container).addEventListener('click', () => { state.page--; load(); });
  $('#pg-next', container).addEventListener('click', () => { state.page++; load(); });
  if (quickActions.length) {
    $('#quick-chips', container).querySelectorAll('button').forEach((b) =>
      b.addEventListener('click', () => {
        state.action = b.dataset.action; state.page = 1;
        $('#f-action', container).value = b.dataset.action;
        load();
      }));
  }
  load();
}

// ------------------------------------------------------------------- pages
function pageHead(title, sub) {
  return `<div class="page-head"><h1>${esc(title)}</h1><p>${esc(sub)}</p></div>`;
}

async function pageDashboard(main) {
  main.innerHTML = pageHead('Dashboard', 'Consolidated audit activity across Active Directory, Group Policy, Entra ID, and Microsoft 365.') + `
    <div class="grid tiles" id="tiles"></div>
    <div class="card"><h3>Audit activity — last 14 days</h3><p class="card-sub">Daily event volume by category</p><div id="main-chart"></div></div>
    <div class="grid two-col mt">
      <div class="card"><h3>Failed logons — last 14 days</h3><p class="card-sub">Failed authentication attempts per day</p><div id="failed-chart"></div></div>
      <div class="card"><h3>Recent alerts</h3><p class="card-sub">Latest triggered alert events</p><div id="recent-alerts"></div></div>
    </div>
    <div class="grid two-col mt">
      <div class="card"><h3>Top actions — last 7 days</h3><p class="card-sub">Most frequent audit event types</p><div id="top-actions"></div></div>
      <div class="card"><h3>Most active administrators — last 7 days</h3><p class="card-sub">By directory, GPO, and cloud changes made</p><div id="top-actors"></div></div>
    </div>
    <div class="card mt"><h3>Data sources</h3><p class="card-sub">Every domain controller and cloud service reporting into this timeline</p><div id="sources"></div></div>`;
  const s = await api('/api/summary?days=14');
  const t = s.tiles;
  $('#tiles').innerHTML = [
    ['Events (today)', t.eventsToday.toLocaleString(), 'all categories', false],
    ['Changes (today)', t.changesToday.toLocaleString(), 'AD · GPO · cloud', false],
    ['Failed logons (today)', t.failedLogonsToday.toLocaleString(), 'event 4625', t.failedLogonsToday > 250],
    ['Lockouts (7d)', t.lockouts7d.toLocaleString(), 'event 4740', t.lockouts7d > 25],
    ['Password activity (7d)', t.passwordActivity7d.toLocaleString(), 'changes + resets', false],
    ['Open alerts', t.openAlerts.toLocaleString(), 'unacknowledged', t.openAlerts > 0],
  ].map(([label, value, sub, bad]) => `
    <div class="card tile"><div class="tile-label">${label}</div>
    <div class="tile-value ${bad ? 'bad' : ''}">${value}</div><div class="tile-sub">${sub}</div></div>`).join('');

  stackedBarChart($('#main-chart'), s.series, Object.keys(CATS));
  const fMap = Object.fromEntries(s.failedByDay.map((r) => [r.day, r.n]));
  barChart($('#failed-chart'), s.series.map((d) => ({ day: d.day, n: fMap[d.day] || 0 })), { color: 'var(--st-critical)', label: 'Failed logons' });

  $('#recent-alerts').innerHTML = s.recentAlerts.length ? s.recentAlerts.map((a) => `
    <div class="alert-row ${a.acknowledged ? 'acked' : ''}">
      <span class="sev sev-${a.severity}">${a.severity}</span>
      <div class="msg"><div>${esc(a.message)}</div><div class="meta">${fmtTs(a.ts)} · ${relTime(a.ts)}</div></div>
    </div>`).join('') : '<div class="empty">No alerts triggered.</div>';

  hbarList($('#top-actions'), s.topActions.map((r) => ({ name: r.action, n: r.n, color: CATS[r.category]?.color })));
  hbarList($('#top-actors'), s.topActors.map((r) => ({ name: r.actor, n: r.n })));

  const health = (last) => {
    const h = (Date.now() - new Date(last).getTime()) / 3600000;
    if (h < 6) return ['Active', 'sev-info'];
    if (h < 48) return ['Idle', 'sev-warning'];
    return ['Stale', 'sev-critical'];
  };
  $('#sources').innerHTML = s.sources.length ? `<table class="tbl"><thead>
    <tr><th>Source</th><th>Status</th><th>Last event</th><th>Events (24h)</th><th>Total events</th></tr></thead>
    <tbody>${s.sources.map((r) => {
      const [label, cls] = health(r.last_event);
      return `<tr>
        <td class="mono">${esc(r.dc)}</td>
        <td><span class="sev ${cls}">${label}</span></td>
        <td class="ts">${fmtTs(r.last_event)} <span style="color:var(--muted)">· ${relTime(r.last_event)}</span></td>
        <td>${r.events24h.toLocaleString()}</td>
        <td>${r.total.toLocaleString()}</td>
      </tr>`;
    }).join('')}</tbody></table>` : '<div class="empty">No sources reporting yet.</div>';
}

function pageChanges(main) {
  main.innerHTML = pageHead('Change Timeline', 'Every change to users, groups, computers, and OUs — who changed it, when, from where, and the before/after values. Click a row for details.') + '<div id="browser"></div>';
  eventBrowser($('#browser'), { category: 'change', quickActions: ['User Created', 'User Deleted', 'User Modified', 'Group Member Added', 'Group Member Removed', 'Computer Created', 'OU Modified'] });
}

function pageLogons(main) {
  main.innerHTML = pageHead('Logon Auditing', 'Successful and failed logons across all domain controllers, with lockouts and their source machines. Click a row for logon type and origin details.') + '<div id="browser"></div>';
  eventBrowser($('#browser'), { category: 'logon', defaultRange: '24h', quickActions: ['Logon Success', 'Logon Failed', 'Account Locked Out', 'Logoff'] });
}

async function pagePasswords(main) {
  main.innerHTML = pageHead('Passwords & Lockouts', 'Password changes, admin resets, failed attempts, and account lockouts with the machine that triggered them.') + `
    <div class="grid tiles" id="pw-tiles"></div>
    <div class="grid two-col">
      <div class="card"><h3>Password activity — last 30 days</h3><p class="card-sub">Self-service changes vs admin resets per day</p><div id="pw-chart"></div></div>
      <div class="card"><h3>Top reset administrators — 30 days</h3><p class="card-sub">Who is performing admin password resets</p><div id="pw-admins"></div>
        <h3 class="mt">Most locked-out accounts — 30 days</h3><div id="pw-locked" class="mt"></div></div>
    </div>
    <div class="card mt"><h3>Recent lockouts</h3><p class="card-sub">Each lockout includes the source machine that triggered it</p><div id="pw-lockouts"></div></div>
    <div class="mt" id="browser"></div>`;
  const r = await api('/api/reports/passwords?days=30');
  $('#pw-tiles').innerHTML = [
    ['Password changes', r.summary.changed, 'self-service, 30d'],
    ['Admin resets', r.summary.reset, 'helpdesk-initiated, 30d'],
    ['Failed change attempts', r.summary.failed, 'complexity / policy, 30d'],
    ['Lockouts', r.summary.lockouts, 'event 4740, 30d'],
    ['Unlocks', r.summary.unlocked, 'event 4767, 30d'],
  ].map(([l, v, sub]) => `<div class="card tile"><div class="tile-label">${l}</div><div class="tile-value">${v}</div><div class="tile-sub">${sub}</div></div>`).join('');

  // two-series stacked daily chart using categorical slots 1-2
  const series = r.byDay.map((d) => ({ day: d.day, changed: d.changed, reset: d.reset }));
  const PWCATS = { changed: { label: 'Self-service changes', color: 'var(--cat-change)' }, reset: { label: 'Admin resets', color: 'var(--cat-logon)' } };
  stackedBarChart($('#pw-chart'), series, ['changed', 'reset'], { height: 180, meta: PWCATS });

  hbarList($('#pw-admins'), r.topResetAdmins.map((x) => ({ name: x.actor || '—', n: x.n })));
  hbarList($('#pw-locked'), r.mostLockedOut.map((x) => ({ name: x.target || '—', n: x.n, color: 'var(--st-critical)' })));
  eventsTable($('#pw-lockouts'), r.recentLockouts);
  eventBrowser($('#browser'), { category: 'password', defaultRange: '30d', quickActions: ['Password Changed', 'Password Reset', 'Password Change Failed', 'Account Unlocked'] });
}

function pageGpo(main) {
  main.innerHTML = pageHead('Group Policy Auditing', 'GPO creation, deletion, setting-level changes, and link/enforcement updates across sites, domains, and OUs.') + '<div id="browser"></div>';
  eventBrowser($('#browser'), { category: 'gpo', defaultRange: '90d', quickActions: ['GPO Created', 'GPO Deleted', 'GPO Modified', 'GPO Linked', 'GPO Unlinked', 'GPO Enforcement Changed'] });
}

function pageCloud(main) {
  main.innerHTML = pageHead('Entra ID & Microsoft 365', 'Cloud directory changes, role assignments, Exchange mailbox changes, and SharePoint permission activity — unified with your on-prem timeline.') + '<div id="browser"></div>';
  eventBrowser($('#browser'), { category: 'cloud', defaultRange: '30d', quickActions: ['Entra User Created', 'Entra Group Member Added', 'Role Assigned', 'Mailbox Permission Granted', 'Mailbox Forwarding Set', 'SharePoint Permission Changed'] });
}

// ------------------------------------------------------------------- alerts
async function pageAlerts(main, tab = 'triggered') {
  main.innerHTML = pageHead('Alerts', 'Real-time alerts for critical events — pre-built rules plus your own, delivered by email the moment they fire.') + `
    <div class="tabs">
      <button class="tab ${tab === 'triggered' ? 'active' : ''}" data-tab="triggered">Triggered</button>
      <button class="tab ${tab === 'rules' ? 'active' : ''}" data-tab="rules">Alert rules</button>
    </div>
    <div id="tab-body"></div>`;
  main.querySelectorAll('.tab').forEach((b) => b.addEventListener('click', () => pageAlerts(main, b.dataset.tab)));
  const body = $('#tab-body');
  if (tab === 'triggered') return renderTriggered(body);
  return renderRules(body);
}

async function renderTriggered(body) {
  const { alerts } = await api('/api/alerts?limit=200');
  const admin = isAdmin();
  body.innerHTML = `
    <div class="filters">
      <span class="count-note">${alerts.filter((a) => !a.acknowledged).length} open · ${alerts.length} total shown</span>
      <span class="spacer"></span>
      ${admin ? '<button class="btn btn-sm" id="ack-all">Acknowledge all</button>' : ''}
    </div>
    <div class="card" id="alert-list"></div>`;
  if (admin) $('#ack-all').addEventListener('click', async () => {
    await api('/api/alerts/ack-all', { method: 'POST' });
    refreshAlertBadge(); renderTriggered(body);
  });
  $('#alert-list').innerHTML = alerts.length ? alerts.map((a) => `
    <div class="alert-row ${a.acknowledged ? 'acked' : ''}">
      <span class="sev sev-${a.severity}">${a.severity}</span>
      <div class="msg">
        <div>${esc(a.message)}</div>
        <div class="meta">${fmtTs(a.ts)} · ${relTime(a.ts)} · rule: ${esc(a.rule_name)}${a.email_status ? ` · email: ${esc(a.email_status)}` : ''}</div>
      </div>
      ${admin && !a.acknowledged ? `<button class="btn btn-sm" data-ack="${a.id}">Acknowledge</button>` : ''}
    </div>`).join('') : '<div class="empty">No alerts have fired.</div>';
  body.querySelectorAll('[data-ack]').forEach((b) => b.addEventListener('click', async () => {
    await api(`/api/alerts/${b.dataset.ack}/ack`, { method: 'POST' });
    refreshAlertBadge(); renderTriggered(body);
  }));
}

function describeConditions(c) {
  const bits = [];
  if (c.category) bits.push(CATS[c.category]?.label || c.category);
  if (c.actions?.length) bits.push(c.actions.join(' / '));
  if (c.status) bits.push(`status ${c.status}`);
  if (c.target_contains) bits.push(`target ~ "${c.target_contains}"`);
  if (c.target_any?.length) bits.push(`target in [${c.target_any.join(', ')}]`);
  if (c.actor_contains) bits.push(`actor ~ "${c.actor_contains}"`);
  if (c.threshold) bits.push(`≥${c.threshold.count} in ${c.threshold.minutes} min per ${c.threshold.group_by}`);
  return bits.join(' · ') || 'matches every event';
}

async function renderRules(body) {
  const { rules } = await api('/api/rules');
  const admin = isAdmin();
  body.innerHTML = `
    <div class="filters">
      <span class="count-note">${rules.length} rules · ${rules.filter((r) => r.enabled).length} enabled</span>
      <span class="spacer"></span>
      ${admin ? '<button class="btn btn-primary btn-sm" id="new-rule">＋ New rule</button>' : ''}
    </div>
    <div class="card" style="padding:6px 12px"><table class="tbl"><thead>
      <tr><th style="width:46px">On</th><th>Rule</th><th>Conditions</th><th>Severity</th><th>Email</th><th></th></tr></thead>
      <tbody>${rules.map((r) => `
        <tr>
          <td><label class="toggle"><input type="checkbox" data-toggle="${r.id}" ${r.enabled ? 'checked' : ''} ${admin ? '' : 'disabled'}><span class="slider"></span></label></td>
          <td><strong>${esc(r.name)}</strong>${r.builtin ? ' <span class="chip" style="font-size:10.5px">built-in</span>' : ''}<br>
              <span style="color:var(--muted);font-size:12px">${esc(r.description)}</span></td>
          <td style="font-size:12px;color:var(--ink-2)">${esc(describeConditions(r.conditions))}</td>
          <td><span class="sev sev-${r.severity}">${r.severity}</span></td>
          <td class="mono" style="font-size:11.5px">${esc(r.notify_email || 'default')}</td>
          <td>${admin && !r.builtin ? `<button class="btn btn-sm btn-danger" data-del="${r.id}">Delete</button>` : ''}</td>
        </tr>`).join('')}
      </tbody></table></div>`;
  if (!admin) return; // auditors get a read-only view
  body.querySelectorAll('[data-toggle]').forEach((t) => t.addEventListener('change', async () => {
    await api(`/api/rules/${t.dataset.toggle}`, { method: 'PUT', body: { enabled: t.checked } });
    toast(t.checked ? 'Rule enabled' : 'Rule disabled');
  }));
  body.querySelectorAll('[data-del]').forEach((b) => b.addEventListener('click', async () => {
    if (!confirm('Delete this alert rule?')) return;
    await api(`/api/rules/${b.dataset.del}`, { method: 'DELETE' });
    renderRules(body);
  }));
  $('#new-rule').addEventListener('click', () => ruleModal(() => renderRules(body)));
}

function ruleModal(onSaved) {
  const wrap = document.createElement('div');
  wrap.className = 'modal-backdrop';
  wrap.innerHTML = `<div class="modal">
    <h2>New alert rule</h2>
    <div class="form">
      <label>Name<input id="r-name" placeholder="e.g. Finance group membership changed" /></label>
      <label>Description<input id="r-desc" placeholder="Optional" /></label>
      <div class="row3">
        <label>Severity<select id="r-sev"><option>info</option><option selected>warning</option><option>serious</option><option>critical</option></select></label>
        <label>Category<select id="r-cat"><option value="">Any</option>${Object.entries(CATS).map(([k, v]) => `<option value="${k}">${v.label}</option>`).join('')}</select></label>
        <label>Status<select id="r-status"><option value="">Any</option><option>Success</option><option>Failure</option></select></label>
      </div>
      <label>Actions <span class="hint">comma-separated, exact match — leave empty for any (e.g. Group Member Added, Group Member Removed)</span>
        <input id="r-actions" /></label>
      <div class="row2">
        <label>Target contains<input id="r-target" placeholder="e.g. Finance" /></label>
        <label>Actor contains<input id="r-actor" placeholder="e.g. svc-" /></label>
      </div>
      <label>Threshold <span class="hint">optional — fire only when N matching events occur within a window</span></label>
      <div class="row3" style="margin-top:-8px">
        <label>Count<input id="r-count" type="number" min="2" placeholder="e.g. 10" /></label>
        <label>Window (minutes)<input id="r-mins" type="number" min="1" placeholder="e.g. 5" /></label>
        <label>Group by<select id="r-group"><option>target</option><option>actor</option><option>source</option></select></label>
      </div>
      <label>Notify email <span class="hint">leave empty to use the default alert email from Settings</span><input id="r-email" type="email" /></label>
    </div>
    <div class="actions">
      <button class="btn" id="r-cancel">Cancel</button>
      <button class="btn btn-primary" id="r-save">Create rule</button>
    </div>
  </div>`;
  document.body.appendChild(wrap);
  wrap.addEventListener('click', (e) => { if (e.target === wrap) wrap.remove(); });
  $('#r-cancel', wrap).addEventListener('click', () => wrap.remove());
  $('#r-save', wrap).addEventListener('click', async () => {
    const name = $('#r-name', wrap).value.trim();
    if (!name) return toast('Rule name is required', false);
    const conditions = {};
    if ($('#r-cat', wrap).value) conditions.category = $('#r-cat', wrap).value;
    const actions = $('#r-actions', wrap).value.split(',').map((s) => s.trim()).filter(Boolean);
    if (actions.length) conditions.actions = actions;
    if ($('#r-status', wrap).value) conditions.status = $('#r-status', wrap).value;
    if ($('#r-target', wrap).value.trim()) conditions.target_contains = $('#r-target', wrap).value.trim();
    if ($('#r-actor', wrap).value.trim()) conditions.actor_contains = $('#r-actor', wrap).value.trim();
    const count = parseInt($('#r-count', wrap).value, 10);
    const mins = parseInt($('#r-mins', wrap).value, 10);
    if (count > 1 && mins > 0) conditions.threshold = { count, minutes: mins, group_by: $('#r-group', wrap).value };
    try {
      await api('/api/rules', { method: 'POST', body: {
        name, description: $('#r-desc', wrap).value.trim(), severity: $('#r-sev', wrap).value,
        conditions, notify_email: $('#r-email', wrap).value.trim(),
      } });
      wrap.remove(); toast('Alert rule created'); onSaved();
    } catch (e) { toast(e.message, false); }
  });
}

// ----------------------------------------------------------------- settings
async function pageSettings(main) {
  const s = await api('/api/settings');
  main.innerHTML = pageHead('Settings', 'Email delivery for alerts, and API access for event collectors.') + `
    <div class="card"><h3>Alert email delivery</h3><p class="card-sub">Alerts are delivered to the default address the moment they fire. Rules can override the recipient.</p>
      <div class="form">
        <label>Default alert email<input id="s-email" type="email" value="${esc(s.alert_email)}" placeholder="itsecurity@yourdomain.example" /></label>
        <div class="row2">
          <label>SMTP host<input id="s-host" value="${esc(s.smtp_host)}" placeholder="smtp-relay.yourdomain.example" /></label>
          <label>SMTP port<input id="s-port" type="number" value="${esc(s.smtp_port || '25')}" /></label>
        </div>
        <div class="row2">
          <label>SMTP username <span class="hint">optional</span><input id="s-user" value="${esc(s.smtp_user)}" /></label>
          <label>SMTP password <span class="hint">${s.smtp_pass_set ? 'saved — leave blank to keep' : 'optional'}</span><input id="s-pass" type="password" /></label>
        </div>
        <div class="row2">
          <label>From address<input id="s-from" value="${esc(s.smtp_from)}" placeholder="adauditpro@yourdomain.example" /></label>
          <label>Implicit TLS (port 465)<select id="s-secure"><option value="false" ${s.smtp_secure !== 'true' ? 'selected' : ''}>No (plain relay, port 25)</option><option value="true" ${s.smtp_secure === 'true' ? 'selected' : ''}>Yes (TLS, port 465)</option></select></label>
        </div>
        <div style="display:flex;gap:10px">
          <button class="btn btn-primary" id="s-save">Save settings</button>
          <button class="btn" id="s-test">Send test email</button>
        </div>
      </div>
    </div>
    <div class="card mt"><h3>Event ingestion</h3><p class="card-sub">Collectors push events to this server, authenticating with an API key.</p>
      <div class="form">
        <label>Ingest API key <span class="hint">collectors send this as the X-Api-Key header. If empty, only a signed-in operator can post events — set a key so headless collectors can authenticate.</span>
          <input id="s-key" value="${esc(s.ingest_key)}" placeholder="generate any long random string" /></label>
      </div>
      <p class="card-sub mt">Push events with a simple POST — see <code class="inline">collectors/Send-ADAuditEvents.ps1</code> for a ready-made Windows collector:</p>
      <pre class="code">curl -X POST http://localhost:3000/api/events \\
  -H "Content-Type: application/json" ${s.ingest_key ? '-H "X-Api-Key: •••" ' : ''}\\
  -d '{"category":"change","action":"User Modified","actor":"admin1","target":"jdoe",
       "source":"WS-101","dc":"DC01","event_id":4738,
       "details":{"changes":[{"attribute":"title","before":"Analyst","after":"Manager"}]}}'</pre>
    </div>
    <div class="card mt"><h3>Data management</h3><p class="card-sub">The database holds
      <strong>${s.demoEvents.toLocaleString()}</strong> demo events and
      <strong>${s.realEvents.toLocaleString()}</strong> real events.</p>
      <div style="display:flex;gap:10px;flex-wrap:wrap">
        <button class="btn" id="s-purge-demo" ${s.demoEvents === 0 ? 'disabled' : ''}>Remove demo data</button>
        <button class="btn btn-danger" id="s-purge-all">Remove ALL data</button>
      </div>
      <p class="card-sub mt">“Remove demo data” deletes only the seeded sample events and keeps everything a collector has ingested. “Remove ALL data” wipes every event and triggered alert — use it to hand a clean system to production.</p>
    </div>`;
  $('#s-purge-demo').addEventListener('click', async () => {
    if (!confirm(`Remove ${s.demoEvents.toLocaleString()} demo events? Real collector data is kept.`)) return;
    try { const r = await api('/api/events?scope=demo', { method: 'DELETE' }); toast(`Removed ${r.removed.toLocaleString()} demo events`); pageSettings(main); }
    catch (e) { toast(e.message, false); }
  });
  $('#s-purge-all').addEventListener('click', async () => {
    if (!confirm('Remove ALL events and alerts? This cannot be undone.')) return;
    if (!confirm('Really wipe everything? Type OK on the next prompt.') || prompt('Type DELETE to confirm wiping all data:') !== 'DELETE') return;
    try { const r = await api('/api/events?scope=all', { method: 'DELETE' }); toast(`Removed ${r.removed.toLocaleString()} events`); pageSettings(main); }
    catch (e) { toast(e.message, false); }
  });
  $('#s-save').addEventListener('click', async () => {
    const body = {
      alert_email: $('#s-email').value.trim(), smtp_host: $('#s-host').value.trim(),
      smtp_port: $('#s-port').value.trim(), smtp_user: $('#s-user').value.trim(),
      smtp_from: $('#s-from').value.trim(), smtp_secure: $('#s-secure').value,
      ingest_key: $('#s-key').value.trim(),
    };
    if ($('#s-pass').value) body.smtp_pass = $('#s-pass').value;
    try { await api('/api/settings', { method: 'PUT', body }); toast('Settings saved'); }
    catch (e) { toast(e.message, false); }
  });
  $('#s-test').addEventListener('click', async () => {
    try { const r = await api('/api/settings/test-email', { method: 'POST' }); toast(r.message); }
    catch (e) { toast(e.message, false); }
  });
}

// ------------------------------------------------------------------- users
async function pageUsers(main) {
  const { users } = await api('/api/users');
  main.innerHTML = pageHead('Users', 'Operator accounts for the web console. Admins manage rules, settings, and data; auditors have read-only access.') + `
    <div class="filters">
      <span class="count-note">${users.length} account${users.length === 1 ? '' : 's'}</span>
      <span class="spacer"></span>
      <button class="btn btn-primary btn-sm" id="new-user">＋ New user</button>
    </div>
    <div class="card" style="padding:6px 12px"><table class="tbl"><thead>
      <tr><th>Username</th><th>Role</th><th>Created</th><th>Last login</th><th></th></tr></thead>
      <tbody>${users.map((u) => `
        <tr>
          <td class="mono"><strong>${esc(u.username)}</strong>${u.id === SESSION.user.id ? ' <span class="chip" style="font-size:10.5px">you</span>' : ''}</td>
          <td>
            <select data-role="${u.id}" class="inline-select">
              <option value="admin" ${u.role === 'admin' ? 'selected' : ''}>admin</option>
              <option value="auditor" ${u.role === 'auditor' ? 'selected' : ''}>auditor</option>
            </select>
          </td>
          <td class="ts">${fmtTs(u.created_at)}</td>
          <td class="ts">${u.last_login ? fmtTs(u.last_login) + ' · ' + relTime(u.last_login) : '—'}</td>
          <td style="white-space:nowrap">
            <button class="btn btn-sm" data-pw="${u.id}" data-name="${esc(u.username)}">Reset password</button>
            <button class="btn btn-sm btn-danger" data-del="${u.id}" ${u.id === SESSION.user.id ? 'disabled' : ''}>Delete</button>
          </td>
        </tr>`).join('')}
      </tbody></table></div>`;

  main.querySelectorAll('[data-role]').forEach((sel) => sel.addEventListener('change', async () => {
    try { await api(`/api/users/${sel.dataset.role}`, { method: 'PUT', body: { role: sel.value } }); toast('Role updated'); }
    catch (e) { toast(e.message, false); pageUsers(main); }
  }));
  main.querySelectorAll('[data-del]').forEach((b) => b.addEventListener('click', async () => {
    if (!confirm('Delete this user? Their active sessions are revoked immediately.')) return;
    try { await api(`/api/users/${b.dataset.del}`, { method: 'DELETE' }); toast('User deleted'); pageUsers(main); }
    catch (e) { toast(e.message, false); }
  }));
  main.querySelectorAll('[data-pw]').forEach((b) => b.addEventListener('click', () => resetPwModal(b.dataset.pw, b.dataset.name, () => pageUsers(main))));
  $('#new-user').addEventListener('click', () => newUserModal(() => pageUsers(main)));
}

function newUserModal(onSaved) {
  const wrap = document.createElement('div');
  wrap.className = 'modal-backdrop';
  wrap.innerHTML = `<div class="modal" style="width:440px">
    <h2>New user</h2>
    <div class="form">
      <label>Username <span class="hint">letters, digits, and . _ @ -</span><input id="u-name" autocomplete="off" /></label>
      <label>Role<select id="u-role"><option value="auditor">auditor — read-only</option><option value="admin">admin — full access</option></select></label>
      <label>Password <span class="hint">at least 12 characters</span><input id="u-pass" type="password" autocomplete="new-password" /></label>
    </div>
    <div class="actions">
      <button class="btn" id="u-cancel">Cancel</button>
      <button class="btn btn-primary" id="u-save">Create user</button>
    </div>
  </div>`;
  document.body.appendChild(wrap);
  wrap.addEventListener('click', (e) => { if (e.target === wrap) wrap.remove(); });
  $('#u-cancel', wrap).addEventListener('click', () => wrap.remove());
  $('#u-save', wrap).addEventListener('click', async () => {
    try {
      await api('/api/users', { method: 'POST', body: {
        username: $('#u-name', wrap).value.trim(), role: $('#u-role', wrap).value, password: $('#u-pass', wrap).value,
      } });
      wrap.remove(); toast('User created'); onSaved();
    } catch (e) { toast(e.message, false); }
  });
}

function resetPwModal(id, name, onSaved) {
  const wrap = document.createElement('div');
  wrap.className = 'modal-backdrop';
  wrap.innerHTML = `<div class="modal" style="width:420px">
    <h2>Reset password</h2>
    <p class="card-sub">Set a new password for <strong>${esc(name)}</strong>.</p>
    <div class="form"><label>New password <span class="hint">at least 12 characters</span><input id="rp-pass" type="password" autocomplete="new-password" /></label></div>
    <div class="actions">
      <button class="btn" id="rp-cancel">Cancel</button>
      <button class="btn btn-primary" id="rp-save">Set password</button>
    </div>
  </div>`;
  document.body.appendChild(wrap);
  wrap.addEventListener('click', (e) => { if (e.target === wrap) wrap.remove(); });
  $('#rp-cancel', wrap).addEventListener('click', () => wrap.remove());
  $('#rp-save', wrap).addEventListener('click', async () => {
    try {
      await api(`/api/users/${id}`, { method: 'PUT', body: { password: $('#rp-pass', wrap).value } });
      wrap.remove(); toast('Password reset'); onSaved();
    } catch (e) { toast(e.message, false); }
  });
}

// ------------------------------------------------------------------ router
const ROUTES = {
  dashboard: pageDashboard, changes: pageChanges, logons: pageLogons,
  passwords: pagePasswords, gpo: pageGpo, cloud: pageCloud,
  alerts: pageAlerts, users: pageUsers, settings: pageSettings,
};
const ADMIN_PAGES = new Set(['users', 'settings']);

function render() {
  let page = (location.hash.replace(/^#\//, '') || 'dashboard').split('?')[0];
  if (!ROUTES[page]) page = 'dashboard';
  if (ADMIN_PAGES.has(page) && !isAdmin()) page = 'dashboard'; // auditors can't reach admin pages
  const fn = ROUTES[page];
  renderSidebar(page);
  hideTooltip();
  const main = $('#main');
  main.innerHTML = '<div class="empty">Loading…</div>';
  Promise.resolve(fn(main)).catch((e) => {
    main.innerHTML = pageHead('Something went wrong', e.message);
  });
}

// ------------------------------------------------------------------- auth UI
function authScreen(inner) {
  $('#sidebar').style.display = 'none';
  const main = $('#main');
  main.style.maxWidth = 'none';
  main.innerHTML = `<div class="auth-wrap"><div class="auth-card">
    <div class="auth-brand"><div class="brand-mark">AD</div><div><div class="brand-name">AD Audit Pro</div><div class="brand-sub">Active Directory change auditing</div></div></div>
    ${inner}
  </div></div>`;
  return main;
}

function loginScreen(msg) {
  authScreen(`
    <h2>Sign in</h2>
    ${msg ? `<div class="auth-msg">${esc(msg)}</div>` : ''}
    <form class="form" id="login-form" autocomplete="on">
      <label>Username<input id="li-user" autocomplete="username" autofocus /></label>
      <label>Password<input id="li-pass" type="password" autocomplete="current-password" /></label>
      <button class="btn btn-primary" type="submit" style="margin-top:4px">Sign in</button>
    </form>`);
  $('#login-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const r = await api('/api/auth/login', { method: 'POST', body: { username: $('#li-user').value.trim(), password: $('#li-pass').value } });
      SESSION.user = r.user; enterApp();
    } catch (err) { loginScreen(err.message); }
  });
}

function setupScreen(msg) {
  authScreen(`
    <h2>Create administrator account</h2>
    <p class="card-sub">This is the first run. Create the administrator account that will manage AD Audit Pro.</p>
    ${msg ? `<div class="auth-msg">${esc(msg)}</div>` : ''}
    <form class="form" id="setup-form" autocomplete="on">
      <label>Username<input id="su-user" autocomplete="username" autofocus /></label>
      <label>Password <span class="hint">at least 12 characters</span><input id="su-pass" type="password" autocomplete="new-password" /></label>
      <label>Confirm password<input id="su-confirm" type="password" autocomplete="new-password" /></label>
      <button class="btn btn-primary" type="submit" style="margin-top:4px">Create account & sign in</button>
    </form>`);
  $('#setup-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    if ($('#su-pass').value !== $('#su-confirm').value) return setupScreen('Passwords do not match');
    try {
      const r = await api('/api/auth/setup', { method: 'POST', body: { username: $('#su-user').value.trim(), password: $('#su-pass').value } });
      SESSION.user = r.user; enterApp();
    } catch (err) { setupScreen(err.message); }
  });
}

function enterApp() {
  $('#sidebar').style.display = '';
  render();
}

// Entry point: decide between setup, login, and the app.
async function boot() {
  try {
    const me = await api('/api/auth/me');
    if (me.requireHttps && !me.secure && location.hostname !== 'localhost' && location.hostname !== '127.0.0.1') {
      return authScreen('<h2>HTTPS required</h2><p class="card-sub">This server is configured to require HTTPS. Reconnect over a secure (https://) URL.</p>');
    }
    SESSION.user = me.user;
    if (me.needsSetup) return setupScreen();
    if (!me.user) return loginScreen();
    enterApp();
  } catch (e) {
    authScreen(`<h2>Cannot reach server</h2><p class="card-sub">${esc(e.message)}</p>`);
  }
}

window.addEventListener('hashchange', () => { if (SESSION.user) render(); });
boot();
