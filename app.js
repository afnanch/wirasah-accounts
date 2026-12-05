/* WIRASAH Accounts — offline-first encrypted PWA */
'use strict';

/* ================= Crypto ================= */
const PBKDF2_ITER = 200000;
let _key = null;          // CryptoKey while unlocked
let _salt = null;         // Uint8Array of current key salt

const b64 = {
  enc: (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))),
  dec: (s) => Uint8Array.from(atob(s), c => c.charCodeAt(0))
};

async function deriveKey(pass, salt) {
  const enc = new TextEncoder();
  const base = await crypto.subtle.importKey('raw', enc.encode(pass), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: PBKDF2_ITER, hash: 'SHA-256' },
    base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']
  );
}

async function decryptWithPass(blob, pass) {
  const salt = b64.dec(blob.salt);
  const tries = pass === pass.trim() ? [pass] : [pass, pass.trim()];
  let lastErr;
  for (const p of tries) {
    try { const key = await deriveKey(p, salt); const data = await decryptBlob(key, blob); return { key, salt, data }; }
    catch (e) { lastErr = e; }
  }
  throw lastErr;
}

async function encryptObj(key, obj) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(JSON.stringify(obj)));
  return { v: 1, salt: b64.enc(_salt), iv: b64.enc(iv), ct: b64.enc(ct) };
}

async function decryptBlob(key, blob) {
  const buf = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64.dec(blob.iv) }, key, b64.dec(blob.ct));
  return JSON.parse(new TextDecoder().decode(buf));
}

/* ================= State ================= */
const LS_DATA = 'wirasah.data';
let S = null; // decrypted state

function defaultState() {
  return { entries: [], payables: [], receivables: [], partners: [], meta: { created: new Date().toISOString() } };
}

async function saveState(noSync) {
  const blob = await encryptObj(_key, S);
  localStorage.setItem(LS_DATA, JSON.stringify(blob));
  if (!noSync && typeof scheduleSync === 'function') scheduleSync();
}

/* ================= Helpers ================= */
const inr = (n) => {
  const v = Math.round((Number(n) + Number.EPSILON) * 100) / 100;
  const s = new Intl.NumberFormat('en-IN', { minimumFractionDigits: 0, maximumFractionDigits: 2 }).format(v);
  return '₹' + s;
};
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const MONTHS = ['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'];
const fmtDate = (d) => {
  if (!d) return '—';
  const [y, m, dd] = d.split('-');
  return `${Number(dd)} ${MONTHS[Number(m) - 1]} ${y}`;
};
const fmtDateShort = (d) => {
  if (!d) return '—';
  const [y, m, dd] = d.split('-');
  return `${Number(dd)} ${MONTHS[Number(m) - 1]} ${y.slice(2)}`;
};
const today = () => new Date().toLocaleDateString('en-CA'); // YYYY-MM-DD local
const toast = (msg) => {
  const t = document.getElementById('toast');
  t.textContent = msg; t.hidden = false;
  clearTimeout(t._h); t._h = setTimeout(() => t.hidden = true, 2200);
};
const nextVch = () => {
  let max = 0;
  for (const e of S.entries) { const m = /^V(\d+)$/.exec(e.vch || ''); if (m) max = Math.max(max, +m[1]); }
  return 'V' + String(max + 1).padStart(3, '0');
};
const nextInv = () => {
  let max = 0;
  for (const r of S.receivables) { const m = /^INV-(\d+)$/.exec(r.inv || ''); if (m) max = Math.max(max, +m[1]); }
  return 'INV-' + String(max + 1).padStart(3, '0');
};
const uid = () => Date.now().toString(36) + Math.random().toString(36).slice(2, 7);

const CATEGORIES = ['Materials', 'Travel', 'Fees & Legal', 'Miscellaneous', 'Personal', 'Investment', 'Sales', 'Reimbursement', 'Other'];
const PAY_CATS = ['Materials', 'Travel', 'Fees & Legal', 'Miscellaneous', 'Personal', 'Reimbursement', 'Other'];
const RCP_CATS = ['Investment', 'Sales', 'Other'];

/* partner helpers */
const partnerNames = () => {
  const names = new Set(S.partners.map(p => p.name));
  for (const e of S.entries) { if (e.paidBy) names.add(e.paidBy); if (e.fund) names.add(e.fund); }
  names.delete('Janfin fund');
  return [...names];
};

/* ================= Derived data ================= */
function entriesSorted() {
  return [...S.entries].sort((a, b) => (a.date || '0000') < (b.date || '0000') ? -1 : (a.date || '0000') > (b.date || '0000') ? 1 : (a.vch || '').localeCompare(b.vch || ''));
}
function cashBookRows() { // Janfin fund only
  const rows = entriesSorted().filter(e => e.fund === 'Janfin');
  let bal = 0;
  return rows.map(e => {
    const r = e.type === 'receipt' ? e.amount : 0;
    const p = e.type === 'payment' ? e.amount : 0;
    bal = Math.round((bal + r - p) * 100) / 100;
    return { ...e, receipt: r, payment: p, balance: bal };
  });
}
const cashInHand = () => { const r = cashBookRows(); return r.length ? r[r.length - 1].balance : 0; };
const fundsReceived = () => S.entries.filter(e => e.fund === 'Janfin' && e.type === 'receipt').reduce((s, e) => s + e.amount, 0);
const fundExpenses = () => S.entries.filter(e => e.fund === 'Janfin' && e.type === 'payment').reduce((s, e) => s + e.amount, 0);
const allPayments = () => S.entries.filter(e => e.type === 'payment');
const opExpenses = () => allPayments().filter(e => e.category !== 'Personal').reduce((s, e) => s + e.amount, 0);
const drawings = () => allPayments().filter(e => e.category === 'Personal').reduce((s, e) => s + e.amount, 0);
const apOutstanding = () => S.payables.reduce((s, p) => s + (p.amount - p.paid), 0);
const arOutstanding = () => S.receivables.reduce((s, r) => s + (r.amount - (r.received || []).reduce((x, y) => x + y.amount, 0)), 0);

function partnerRows() {
  const map = {};
  const get = (n) => map[n] || (map[n] = { name: n, committed: '', share: '', capital: 0, drawings: 0, onBehalf: 0, note: '' });
  for (const p of S.partners) { const r = get(p.name); r.committed = p.committed || ''; r.share = p.share || ''; r.note = p.note || ''; }
  for (const e of S.entries) {
    if (e.type === 'receipt' && e.fund && e.fund !== 'Janfin') { /* own-money receipt, rare */ }
    if (e.type === 'receipt' && e.category === 'Investment') {
      get(e.fund === 'Janfin' ? 'Janfin' : e.fund).capital += e.amount;
    }
    if (e.type === 'payment' && e.category === 'Personal') {
      get(e.paidBy || 'Afnan').drawings += e.amount;
    }
    if (e.type === 'payment' && e.fund && e.fund !== 'Janfin') {
      get(e.fund).onBehalf += e.amount;
    }
  }
  for (const p of S.payables) if (p.paid > 0 && p.to) { /* reimbursements reduce onBehalf */ }
  return Object.values(map);
}

/* ================= Views ================= */
const ICONS = {
  home: '<svg viewBox="0 0 24 24"><path d="M3 11l9-8 9 8v9a1 1 0 0 1-1 1h-5v-6h-6v6H4a1 1 0 0 1-1-1z"/></svg>',
  analytics: '<svg viewBox="0 0 24 24"><path d="M4 20V10M10 20V4M16 20v-8M22 20H2"/></svg>',
  accounts: '<svg viewBox="0 0 24 24"><rect x="3" y="5" width="18" height="14" rx="3"/><path d="M3 10h18M7 15h4"/></svg>',
  partners: '<svg viewBox="0 0 24 24"><circle cx="9" cy="8" r="3.2"/><path d="M3 20c0-3.3 2.7-6 6-6s6 2.7 6 6"/><circle cx="17" cy="9" r="2.4"/><path d="M16 14.2c2.9 0 5 2.2 5 5.2"/></svg>',
  profile: '<svg viewBox="0 0 24 24"><circle cx="12" cy="8" r="4"/><path d="M4 21c0-4.4 3.6-8 8-8s8 3.6 8 8"/></svg>',
  back: '<svg viewBox="0 0 24 24"><path d="M15 5l-7 7 7 7"/></svg>',
  search: '<svg viewBox="0 0 24 24"><circle cx="11" cy="11" r="6.5"/><path d="M16 16l5 5"/></svg>',
  chev: '<svg viewBox="0 0 24 24"><path d="M9 5l7 7-7 7"/></svg>',
  pay: '<svg viewBox="0 0 24 24"><path d="M5 19L19 5M9 5h10v10"/></svg>',
  recv: '<svg viewBox="0 0 24 24"><path d="M19 5L5 19M15 19H5V9"/></svg>',
  bills: '<svg viewBox="0 0 24 24"><path d="M6 3h12v18l-3-2-3 2-3-2-3 2zM9 8h6M9 12h6"/></svg>',
  more: '<svg viewBox="0 0 24 24"><circle cx="5" cy="12" r="1.6"/><circle cx="12" cy="12" r="1.6"/><circle cx="19" cy="12" r="1.6"/></svg>',
  eye: '<svg viewBox="0 0 24 24"><path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/></svg>',
  xls: '<svg viewBox="0 0 24 24"><path d="M6 3h9l4 4v14H6zM14 3v5h5M9 13l5 5M14 13l-5 5"/></svg>',
  lockic: '<svg viewBox="0 0 24 24"><rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/></svg>',
  down: '<svg viewBox="0 0 24 24"><path d="M12 4v11M7 11l5 5 5-5M5 20h14"/></svg>',
  up: '<svg viewBox="0 0 24 24"><path d="M12 16V5M7 9l5-5 5 5M5 20h14"/></svg>',
  key: '<svg viewBox="0 0 24 24"><circle cx="8" cy="15" r="4"/><path d="M11 12l9-9M16 7l3 3"/></svg>'
};
const CAT_COLORS = { Materials: '#e8803a', Travel: '#3b82c4', 'Fees & Legal': '#7c5cd6', Miscellaneous: '#d9a21b', Personal: '#d65a8a', Investment: '#1f9d6a', Sales: '#18a999', Reimbursement: '#6b7a90', Other: '#8a8f98' };
const catColor = (c) => CAT_COLORS[c] || '#8a8f98';
const tile = (c) => `<span class="tile" style="background:${catColor(c)}1f;color:${catColor(c)}">${esc((c || '?').trim().charAt(0).toUpperCase())}</span>`;

const TAB_IDS = ['home', 'analytics', 'accounts', 'partners', 'profile'];
const TAB_LABEL = { home: 'Home', analytics: 'Analytics', accounts: 'Accounts', partners: 'Partners', profile: 'Profile' };
const ALIAS = { dashboard: 'home', cashbook: 'transactions', journal: 'transactions', reports: 'analytics', settings: 'profile', payable: 'accounts', receivable: 'accounts' };
let currentView = 'home';
let hideBal = false;
let accTab = 'payable';
let trFilter = 'all';
let trQuery = '';
let anPeriod = 'month';

function renderNav() {
  const active = ['transactions'].includes(currentView) ? 'home' : currentView;
  document.getElementById('tabbar').innerHTML = TAB_IDS.map(id =>
    `<button class="nav-item ${id === active ? 'active' : ''}" data-view="${id}">${ICONS[id === 'home' ? 'home' : id]}<span>${TAB_LABEL[id]}</span></button>`).join('');
}

function go(view, opt) {
  if (view === 'payable' || view === 'receivable') accTab = view;
  view = ALIAS[view] || view;
  if (!RENDER[view]) view = 'home';
  currentView = view;
  renderNav();
  const el = document.getElementById('view');
  el.innerHTML = '';
  RENDER[view](el);
  document.getElementById('fab').hidden = !['home', 'transactions', 'accounts'].includes(view);
  window.scrollTo(0, 0);
}

const RENDER = {};
const greet = () => { const h = new Date().getHours(); return h < 12 ? 'Good morning' : h < 17 ? 'Good afternoon' : 'Good evening'; };
const shortInr = (n) => n >= 100000 ? '₹' + (n / 100000).toFixed(1) + 'L' : n >= 1000 ? '₹' + (n / 1000).toFixed(n >= 10000 ? 0 : 1) + 'k' : '₹' + Math.round(n);
const dayLabel = (d) => {
  if (!d) return 'Undated';
  if (d === today()) return 'Today';
  const y = new Date(); y.setDate(y.getDate() - 1);
  if (d === y.toLocaleDateString('en-CA')) return 'Yesterday';
  return fmtDate(d);
};
const txRow = (e, withActions) => `<div class="txw">
  <div class="tx" data-tx="${e.id}">
    ${tile(e.category)}
    <div class="tx-mid"><div class="tx-title">${esc(e.particulars)}</div><div class="tx-sub">${esc(e.category)} · ${esc(e.vch)}${e.paidBy ? ' · ' + esc(e.paidBy) : ''}</div></div>
    <div class="tx-right"><div class="tx-amt ${e.type === 'receipt' ? 'in' : 'out'}">${e.type === 'receipt' ? '+' : '−'}${inr(e.amount)}</div><div class="tx-sub">${esc(fmtDateShort(e.date))}</div></div>
  </div>
  ${withActions ? `<div class="tx-actions" data-actions="${e.id}" hidden><button class="mini-btn" data-edit="${e.id}">Edit</button><button class="mini-btn danger" data-del="${e.id}">Delete</button></div>` : ''}</div>`;

function bindTxActions(el) {
  el.querySelectorAll('[data-tx]').forEach(r => r.onclick = () => {
    const a = el.querySelector(`[data-actions="${r.dataset.tx}"]`);
    if (a) a.hidden = !a.hidden;
  });
  el.querySelectorAll('[data-edit]').forEach(b => b.onclick = () => openEntryModal(b.dataset.edit));
  el.querySelectorAll('[data-del]').forEach(b => b.onclick = () => {
    const e = S.entries.find(x => x.id === b.dataset.del);
    confirmBox(`Delete entry ${esc(e.vch)} — ${esc(e.particulars)} (${inr(e.amount)})?`, async () => {
      S.entries = S.entries.filter(x => x.id !== e.id);
      await saveState(); go(currentView); toast('Entry deleted');
    });
  });
}

/* ---- Home ---- */
RENDER.home = (el) => {
  const recent = entriesSorted().slice(-5).reverse();
  el.innerHTML = `
    <div class="screen-head"><div><div class="hello">${greet()},</div><div class="hello-name">Afnan</div></div><div class="avatar">A</div></div>
    <div class="hero">
      <div class="hero-top"><span>Cash in hand (Janfin fund)</span><button class="eye" id="eye" aria-label="Show or hide balance">${ICONS.eye}</button></div>
      <div class="hero-amt num">${hideBal ? '₹ ••••••' : inr(cashInHand())}</div>
      <div class="hero-pill">${hideBal ? '••••' : `+${inr(fundsReceived())} received · −${inr(fundExpenses())} spent`}</div>
      <div class="hero-brand">WIRASAH</div>
    </div>
    <div class="quick">
      <button data-q="pay"><span class="qi">${ICONS.pay}</span>Pay</button>
      <button data-q="recv"><span class="qi">${ICONS.recv}</span>Receive</button>
      <button data-q="bills"><span class="qi">${ICONS.bills}</span>Bills</button>
      <button data-q="more"><span class="qi">${ICONS.more}</span>More</button>
    </div>
    <div class="sec-head"><div class="sec-title">Recent Transactions</div><button class="link" id="see-all">See All ${ICONS.chev}</button></div>
    <div class="card list">${recent.map(e => txRow(e)).join('') || '<div class="empty">No entries yet. Tap + to add the first one.</div>'}</div>
    <div class="mini-cards">
      <div class="card mini"><div class="c-label">To pay</div><div class="c-val num">${inr(apOutstanding())}</div></div>
      <div class="card mini"><div class="c-label">To receive</div><div class="c-val num">${inr(arOutstanding())}</div></div>
    </div>`;
  document.getElementById('eye').onclick = () => { hideBal = !hideBal; go('home'); };
  document.getElementById('see-all').onclick = () => go('transactions');
  el.querySelectorAll('[data-q]').forEach(b => b.onclick = () => {
    const q = b.dataset.q;
    if (q === 'pay') { openEntryModal(null); setEntryType('payment'); }
    else if (q === 'recv') { openEntryModal(null); setEntryType('receipt'); }
    else if (q === 'bills') { accTab = 'payable'; go('accounts'); }
    else go('profile');
  });
};

/* ---- Transactions ---- */
RENDER.transactions = (el) => {
  let rows = entriesSorted().slice().reverse();
  if (trFilter === 'income') rows = rows.filter(e => e.type === 'receipt');
  if (trFilter === 'expenses') rows = rows.filter(e => e.type === 'payment');
  const q = trQuery.trim().toLowerCase();
  if (q) rows = rows.filter(e => (e.particulars + ' ' + e.category + ' ' + (e.paidBy || '') + ' ' + e.vch).toLowerCase().includes(q));
  const groups = [];
  for (const e of rows) {
    const k = e.date || '';
    let g = groups[groups.length - 1];
    if (!g || g.k !== k) { g = { k, rows: [] }; groups.push(g); }
    g.rows.push(e);
  }
  el.innerHTML = `
    <div class="screen-head slim"><button class="icon-btn" id="tr-back" aria-label="Back">${ICONS.back}</button><div class="screen-title">Transactions</div><button class="icon-btn" id="tr-search" aria-label="Search">${ICONS.search}</button></div>
    <input id="tr-q" class="search-input" placeholder="Search entries" value="${esc(trQuery)}" ${trQuery ? '' : 'hidden'}>
    <div class="chips">${['all', 'income', 'expenses'].map(f => `<button class="chip ${trFilter === f ? 'active' : ''}" data-f="${f}">${f === 'all' ? 'All' : f === 'income' ? 'Income' : 'Expenses'}</button>`).join('')}</div>
    ${groups.map(g => `<div class="day-label">${esc(dayLabel(g.k))}</div><div class="card list">${g.rows.map(e => txRow(e, true)).join('')}</div>`).join('') || '<div class="card"><div class="empty">Nothing here yet</div></div>'}`;
  document.getElementById('tr-back').onclick = () => go('home');
  document.getElementById('tr-search').onclick = () => { const i = document.getElementById('tr-q'); i.hidden = !i.hidden; if (!i.hidden) i.focus(); };
  document.getElementById('tr-q').oninput = (ev) => { trQuery = ev.target.value; const pos = ev.target.selectionStart; go('transactions'); const i = document.getElementById('tr-q'); i.hidden = false; i.focus(); i.setSelectionRange(pos, pos); };
  el.querySelectorAll('[data-f]').forEach(b => b.onclick = () => { trFilter = b.dataset.f; go('transactions'); });
  bindTxActions(el);
};

/* ---- Analytics ---- */
function periodBuckets(kind) {
  const now = new Date();
  const out = [];
  if (kind === 'week') {
    for (let i = 6; i >= 0; i--) { const d = new Date(now); d.setDate(d.getDate() - i); out.push({ key: d.toLocaleDateString('en-CA'), label: ['Sun','Mon','Tue','Wed','Thu','Fri','Sat'][d.getDay()], test: (x) => x === d.toLocaleDateString('en-CA') }); }
  } else if (kind === 'month') {
    for (let i = 5; i >= 0; i--) { const d = new Date(now.getFullYear(), now.getMonth() - i, 1); const k = d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0'); out.push({ key: k, label: MONTHS[d.getMonth()], test: (x) => x.slice(0, 7) === k }); }
  } else {
    for (let i = 3; i >= 0; i--) { const y = String(now.getFullYear() - i); out.push({ key: y, label: y, test: (x) => x.slice(0, 4) === y }); }
  }
  return out;
}
RENDER.analytics = (el) => {
  const pays = allPayments();
  const buckets = periodBuckets(anPeriod).map(b => ({ ...b, v: pays.filter(e => e.date && b.test(e.date)).reduce((s, e) => s + e.amount, 0) }));
  const cur = buckets[buckets.length - 1].v, prev = buckets[buckets.length - 2].v;
  const max = Math.max(1, ...buckets.map(b => b.v));
  const delta = prev > 0 ? Math.round(((cur - prev) / prev) * 1000) / 10 : null;
  const unit = anPeriod === 'week' ? 'yesterday' : anPeriod === 'month' ? 'last month' : 'last year';
  const inCur = pays.filter(e => e.date && buckets[buckets.length - 1].test(e.date));
  const cats = {};
  for (const e of inCur) cats[e.category] = (cats[e.category] || 0) + e.amount;
  const catRows = Object.entries(cats).sort((a, b) => b[1] - a[1]);
  el.innerHTML = `
    <div class="screen-head slim"><div class="screen-title left">Spending Analytics</div></div>
    <div class="seg3">${['week', 'month', 'year'].map(p => `<button class="${anPeriod === p ? 'active' : ''}" data-p="${p}">${p[0].toUpperCase() + p.slice(1)}</button>`).join('')}</div>
    <div class="card">
      <div class="c-label">Total spending</div>
      <div class="big num">${inr(cur)}</div>
      <div class="delta ${delta === null ? '' : delta > 0 ? 'up' : 'down'}">${delta === null ? 'No earlier data to compare' : (delta > 0 ? '↑ ' : '↓ ') + Math.abs(delta) + '% vs. ' + unit}</div>
      <div class="bars">${buckets.map((b, i) => `<div class="bar-col"><div class="bar-val">${b.v ? shortInr(b.v) : ''}</div><div class="bar ${i === buckets.length - 1 ? 'cur' : ''}" style="height:${Math.max(3, Math.round(b.v / max * 100))}%"></div><div class="bar-lbl">${esc(b.label)}</div></div>`).join('')}</div>
    </div>
    <div class="sec-head"><div class="sec-title">Top Spending Categories</div></div>
    <div class="card list">${catRows.map(([c, v]) => `
      <div class="tx">${tile(c)}<div class="tx-mid"><div class="tx-title">${esc(c)}</div><div class="progress thin"><i style="width:${Math.round(v / cur * 100)}%;background:${catColor(c)}"></i></div></div>
      <div class="tx-right"><div class="tx-amt">${inr(v)}</div><div class="tx-sub">${Math.round(v / cur * 100)}%</div></div></div>`).join('') || '<div class="empty">No spending in this period</div>'}</div>`;
  el.querySelectorAll('[data-p]').forEach(b => b.onclick = () => { anPeriod = b.dataset.p; go('analytics'); });
};

/* ---- Accounts (payable / receivable / spending breakdown) ---- */
function donut(cats) {
  const total = cats.reduce((s, c) => s + c[1], 0);
  if (!total) return '';
  let acc = 0;
  const stops = cats.map(([c, v]) => { const a = acc / total * 360; acc += v; return `${catColor(c)} ${a}deg ${acc / total * 360}deg`; }).join(',');
  return `<div class="donut-wrap"><div class="donut" style="background:conic-gradient(${stops})"><div class="donut-in"><b class="num">${shortInr(total)}</b><span>spent</span></div></div>
    <div class="legend">${cats.map(([c, v]) => `<div><i style="background:${catColor(c)}"></i>${esc(c)}<b>${Math.round(v / total * 100)}%</b></div>`).join('')}</div></div>`;
}
RENDER.accounts = (el) => {
  const owe = S.payables.reduce((s, p) => s + p.amount, 0), paid = S.payables.reduce((s, p) => s + p.paid, 0);
  const pct = owe ? Math.min(100, Math.round(paid / owe * 100)) : 0;
  const cats = {};
  for (const e of allPayments()) cats[e.category] = (cats[e.category] || 0) + e.amount;
  const catRows = Object.entries(cats).sort((a, b) => b[1] - a[1]);
  let list = '';
  if (accTab === 'payable') {
    list = S.payables.map(p => `
      <div class="acc-row txw"><div class="tx">${tile('Reimbursement')}<div class="tx-mid"><div class="tx-title">${esc(p.to)}</div><div class="tx-sub">${esc(p.particulars)} · ${esc(p.vch || '')}</div></div>
      <div class="tx-right"><div class="tx-amt">${inr(p.amount - p.paid)}</div><span class="pill ${p.status === 'Paid' ? 'paid' : 'outstanding'}">${esc(p.status)}</span></div></div>
      ${p.status !== 'Paid' ? `<div class="tx-actions"><button class="mini-btn" data-reimb="${p.id}">Reimburse</button></div>` : ''}</div>`).join('') || '<div class="empty">Nothing owed. Partner own-money expenses appear here automatically.</div>';
  } else {
    list = `<div class="list-head"><button class="btn btn-primary btn-small" id="new-inv">+ New Invoice</button></div>` + (S.receivables.map(r => {
      const rd = (r.received || []).reduce((x, y) => x + y.amount, 0);
      const st = rd >= r.amount ? 'Paid' : rd > 0 ? 'Partial' : 'Outstanding';
      return `<div class="acc-row txw"><div class="tx">${tile('Sales')}<div class="tx-mid"><div class="tx-title">${esc(r.customer)}</div><div class="tx-sub">${esc(r.inv)} · ${esc(r.particulars)}</div></div>
      <div class="tx-right"><div class="tx-amt">${inr(r.amount - rd)}</div><span class="pill ${st.toLowerCase()}">${st}</span></div></div>
      ${st !== 'Paid' ? `<div class="tx-actions"><button class="mini-btn" data-arpay="${r.id}">+ Payment</button></div>` : ''}</div>`;
    }).join('') || '<div class="empty">No invoices yet. Money owed to us appears here.</div>');
  }
  el.innerHTML = `
    <div class="screen-head slim"><div class="screen-title left">Accounts</div></div>
    <div class="hero green">
      <div class="hero-top"><span>Money we owe (payable)</span></div>
      <div class="hero-amt num">${inr(apOutstanding())}</div>
      <div class="progress on-dark"><i style="width:${pct}%"></i></div>
      <div class="hero-foot"><span>${inr(paid)} paid</span><span>${inr(owe - paid)} remaining</span></div>
    </div>
    <div class="seg3 two"><button class="${accTab === 'payable' ? 'active' : ''}" data-t="payable">Payable</button><button class="${accTab === 'receivable' ? 'active' : ''}" data-t="receivable">Receivable</button></div>
    <div class="card list">${list}</div>
    <div class="sec-head"><div class="sec-title">Spending Breakdown</div></div>
    <div class="card">${donut(catRows) || '<div class="empty">No spending yet</div>'}</div>`;
  el.querySelectorAll('[data-t]').forEach(b => b.onclick = () => { accTab = b.dataset.t; go('accounts'); });
  el.querySelectorAll('[data-reimb]').forEach(b => b.onclick = () => openReimbModal(b.dataset.reimb));
  el.querySelectorAll('[data-arpay]').forEach(b => b.onclick = () => openArpayModal(b.dataset.arpay));
  const ni = document.getElementById('new-inv'); if (ni) ni.onclick = openInvModal;
};

/* ---- Partners & fund ---- */
RENDER.partners = (el) => {
  const rows = cashBookRows();
  const W = 300, H = 110;
  let svg = '';
  if (rows.length > 1) {
    const vals = rows.map(r => r.balance), mn = Math.min(0, ...vals), mx = Math.max(1, ...vals);
    const pts = vals.map((v, i) => [i / (vals.length - 1) * W, H - 8 - (v - mn) / (mx - mn || 1) * (H - 16)]);
    const d = pts.map((p, i) => (i ? 'L' : 'M') + p[0].toFixed(1) + ' ' + p[1].toFixed(1)).join(' ');
    svg = `<svg viewBox="0 0 ${W} ${H}" class="line"><defs><linearGradient id="lg" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#1f9d6a" stop-opacity=".25"/><stop offset="1" stop-color="#1f9d6a" stop-opacity="0"/></linearGradient></defs><path d="${d} L${W} ${H} L0 ${H} Z" fill="url(#lg)"/><path d="${d}" fill="none" stroke="#1f9d6a" stroke-width="2.5" stroke-linejoin="round" stroke-linecap="round"/></svg>`;
  }
  const pr = partnerRows();
  const capTotal = pr.reduce((s, r) => s + r.capital, 0);
  el.innerHTML = `
    <div class="screen-head slim"><div class="screen-title left">Partners &amp; Fund</div></div>
    <div class="card">
      <div class="c-label">Funds received</div>
      <div class="big num">${inr(fundsReceived())}</div>
      <div class="delta ${cashInHand() >= 0 ? 'down' : 'up'}">Cash in hand ${inr(cashInHand())}</div>
      ${svg || '<div class="empty">The fund balance chart appears after two cash entries</div>'}
    </div>
    <div class="sec-head"><div class="sec-title">Partners</div></div>
    <div class="card list">${pr.map(r => `
      <div class="tx"><span class="tile" style="background:#1f9d6a1f;color:#1f9d6a">${esc(r.name.charAt(0).toUpperCase())}</span>
      <div class="tx-mid"><div class="tx-title">${esc(r.name)}</div><div class="tx-sub">Paid on behalf ${inr(r.onBehalf)} · Drawings ${inr(r.drawings)}</div>${capTotal ? `<div class="progress thin"><i style="width:${Math.round(r.capital / capTotal * 100)}%"></i></div>` : ''}</div>
      <div class="tx-right"><div class="tx-amt in">${inr(r.capital)}</div><div class="tx-sub">capital</div></div></div>`).join('') || '<div class="empty">No partners yet</div>'}</div>
    <p class="hint">Capital = investment entries. Drawings = personal expenses from the fund. Paid on behalf = company costs paid from a partner&#8217;s own money.</p>`;
};

/* ---- Profile / data ---- */
RENDER.profile = (el) => {
  const lb = S.meta && S.meta.lastBackup;
  el.innerHTML = `
    <div class="screen-head slim"><div class="screen-title left">Profile</div></div>
    <div class="profile-top"><div class="avatar big">A</div><div><div class="hello-name">Afnan</div><div class="tx-sub">WIRASAH Accounts Book</div></div></div>
    <div class="hero green">
      <div class="hero-top"><span>Your data</span></div>
      <div class="hero-amt small">Encrypted on this device</div>
      <div class="hero-foot"><span>${S.entries.length} entries</span><span>Last backup: ${lb ? esc(fmtDate(lb)) : 'not yet'}</span></div>
    </div>
    <div class="card list menu">
      <button class="menu-row" id="btn-sync"><span class="mi">${ICONS.down}</span><span>Google Sheet sync<small class="sync-line">${esc(syncLabel())}</small></span>${ICONS.chev}</button>
      <button class="menu-row" id="btn-xlsx"><span class="mi">${ICONS.xls}</span><span>Export to Excel</span>${ICONS.chev}</button>
      <button class="menu-row" id="btn-backup"><span class="mi">${ICONS.down}</span><span>Download encrypted backup</span>${ICONS.chev}</button>
      <button class="menu-row" id="btn-restore"><span class="mi">${ICONS.up}</span><span>Restore from backup</span>${ICONS.chev}</button>
      <button class="menu-row" id="btn-pass" ${AUTO() ? 'hidden' : ''}><span class="mi">${ICONS.key}</span><span>Change passphrase</span>${ICONS.chev}</button>
    </div>
    <input type="file" id="restore-file" accept=".json,application/json" hidden>
    <button class="btn btn-ghost btn-block logout" id="btn-lock" ${AUTO() ? 'hidden' : ''}>${ICONS.lockic} Lock app</button>
    <p class="hint center">Data stays encrypted on this device. Backups are encrypted with your passphrase.</p>`;
  document.getElementById('btn-sync').onclick = () => { if (syncCfg()) { syncNow().then(() => toast(syncLabel())); } else syncConnect(); };
  document.getElementById('btn-xlsx').onclick = exportXlsx;
  document.getElementById('btn-backup').onclick = downloadBackup;
  document.getElementById('btn-restore').onclick = () => document.getElementById('restore-file').click();
  document.getElementById('restore-file').onchange = restoreBackup;
  document.getElementById('btn-pass').onclick = changePassphrase;
  document.getElementById('btn-lock').onclick = lock;
};

/* ================= Modals ================= */
const openModal = (id) => document.getElementById(id).hidden = false;
const closeModal = (id) => document.getElementById(id).hidden = true;
document.querySelectorAll('[data-close]').forEach(b => b.onclick = () => closeModal(b.dataset.close));

let entryType = 'payment';
function fillFundSelect(sel) {
  const names = ['Janfin', ...partnerNames().filter(n => n !== 'Janfin')];
  sel.innerHTML = names.map(n => `<option value="${esc(n)}">${n === 'Janfin' ? 'Janfin (company fund)' : esc(n) + ' (own money)'}</option>`).join('');
}

function openEntryModal(editId) {
  const f = document.getElementById('entry-form');
  f.reset();
  document.getElementById('e-category').innerHTML = (entryType === 'payment' ? PAY_CATS : RCP_CATS).map(c => `<option>${c}</option>`).join('');
  fillFundSelect(document.getElementById('e-fund'));
  document.getElementById('partner-list').innerHTML = partnerNames().map(n => `<option value="${esc(n)}">`).join('');
  const e = editId ? S.entries.find(x => x.id === editId) : null;
  document.getElementById('entry-modal-title').textContent = e ? 'Edit Entry ' + e.vch : 'New Entry';
  document.getElementById('e-vch').value = e ? e.id : '';
  setEntryType(e ? e.type : 'payment');
  document.getElementById('e-date').value = e ? (e.date || '') : today();
  document.getElementById('e-amount').value = e ? e.amount : '';
  document.getElementById('e-particulars').value = e ? e.particulars : '';
  document.getElementById('e-category').value = e ? e.category : (entryType === 'payment' ? 'Materials' : 'Investment');
  document.getElementById('e-paidby').value = e ? (e.paidBy || '') : '';
  document.getElementById('e-fund').value = e ? e.fund : 'Janfin';
  updateFundHint();
  openModal('entry-modal');
}

function setEntryType(t) {
  entryType = t;
  document.querySelectorAll('#e-type .seg-btn').forEach(b => b.classList.toggle('active', b.dataset.val === t));
  document.getElementById('e-category').innerHTML = (t === 'payment' ? PAY_CATS : RCP_CATS).map(c => `<option>${c}</option>`).join('');
  updateFundHint();
}
document.querySelectorAll('#e-type .seg-btn').forEach(b => b.onclick = () => setEntryType(b.dataset.val));
document.getElementById('e-fund').onchange = updateFundHint;
function updateFundHint() {
  const fund = document.getElementById('e-fund').value;
  document.getElementById('e-fund-hint').hidden = !(entryType === 'payment' && fund !== 'Janfin');
}

document.getElementById('entry-form').onsubmit = async (ev) => {
  ev.preventDefault();
  const id = document.getElementById('e-vch').value;
  const amount = parseFloat(document.getElementById('e-amount').value);
  if (!(amount > 0)) return;
  const fund = document.getElementById('e-fund').value;
  const rec = {
    id: id || uid(),
    vch: id ? S.entries.find(x => x.id === id).vch : nextVch(),
    date: document.getElementById('e-date').value || '',
    particulars: document.getElementById('e-particulars').value.trim(),
    category: document.getElementById('e-category').value,
    paidBy: document.getElementById('e-paidby').value.trim() || 'Afnan',
    fund, amount: Math.round(amount * 100) / 100,
    type: entryType
  };
  if (!rec.particulars) return;
  if (id) {
    const i = S.entries.findIndex(x => x.id === id);
    S.entries[i] = rec;
  } else {
    S.entries.push(rec);
    /* rule: partner own-money payment → payable to that partner */
    if (rec.type === 'payment' && rec.fund !== 'Janfin') {
      S.payables.push({ id: uid(), date: rec.date, vch: rec.vch, to: rec.fund === rec.paidBy ? rec.paidBy : rec.fund, particulars: rec.particulars, amount: rec.amount, paid: 0, status: 'Outstanding' });
    }
  }
  await saveState();
  closeModal('entry-modal');
  go(currentView);
  toast(id ? 'Entry updated' : 'Entry saved — ' + rec.vch);
};

function openReimbModal(pid) {
  const p = S.payables.find(x => x.id === pid);
  document.getElementById('r-id').value = pid;
  document.getElementById('r-summary').innerHTML = `<strong>${esc(p.to)}</strong> — ${esc(p.particulars)}<br>Outstanding: <strong class="num">${inr(p.amount - p.paid)}</strong>`;
  document.getElementById('r-date').value = today();
  document.getElementById('r-amount').value = (p.amount - p.paid).toFixed(2);
  openModal('reimb-modal');
}
document.getElementById('reimb-form').onsubmit = async (ev) => {
  ev.preventDefault();
  const p = S.payables.find(x => x.id === document.getElementById('r-id').value);
  const amt = Math.round(parseFloat(document.getElementById('r-amount').value) * 100) / 100;
  if (!(amt > 0)) return;
  const date = document.getElementById('r-date').value || today();
  S.entries.push({ id: uid(), vch: nextVch(), date, particulars: `Reimbursement: ${p.to} — ${p.particulars}`, category: 'Reimbursement', paidBy: 'Afnan', fund: 'Janfin', amount: amt, type: 'payment' });
  p.paid = Math.round((p.paid + amt) * 100) / 100;
  p.status = p.paid >= p.amount ? 'Paid' : 'Outstanding';
  await saveState();
  closeModal('reimb-modal');
  go('payable');
  toast('Reimbursed — recorded in Cash Book');
};

function openInvModal() {
  document.getElementById('inv-form').reset();
  document.getElementById('i-id').value = '';
  document.getElementById('i-date').value = today();
  document.getElementById('i-no').value = nextInv();
  openModal('inv-modal');
}
document.getElementById('inv-form').onsubmit = async (ev) => {
  ev.preventDefault();
  const amt = Math.round(parseFloat(document.getElementById('i-amount').value) * 100) / 100;
  if (!(amt > 0)) return;
  S.receivables.push({
    id: uid(), date: document.getElementById('i-date').value || today(),
    inv: document.getElementById('i-no').value.trim(), customer: document.getElementById('i-customer').value.trim(),
    particulars: document.getElementById('i-particulars').value.trim(), amount: amt, received: []
  });
  await saveState();
  closeModal('inv-modal');
  go('receivable');
  toast('Invoice saved');
};

function openArpayModal(rid) {
  const r = S.receivables.find(x => x.id === rid);
  const rd = (r.received || []).reduce((x, y) => x + y.amount, 0);
  document.getElementById('ap-id').value = rid;
  document.getElementById('ap-summary').innerHTML = `<strong>${esc(r.inv)}</strong> — ${esc(r.customer)}<br>Outstanding: <strong class="num">${inr(r.amount - rd)}</strong>`;
  document.getElementById('ap-date').value = today();
  document.getElementById('ap-amount').value = (r.amount - rd).toFixed(2);
  openModal('arpay-modal');
}
document.getElementById('arpay-form').onsubmit = async (ev) => {
  ev.preventDefault();
  const r = S.receivables.find(x => x.id === document.getElementById('ap-id').value);
  const amt = Math.round(parseFloat(document.getElementById('ap-amount').value) * 100) / 100;
  if (!(amt > 0)) return;
  const date = document.getElementById('ap-date').value || today();
  r.received = r.received || [];
  r.received.push({ date, amount: amt });
  S.entries.push({ id: uid(), vch: nextVch(), date, particulars: `${r.inv} — ${r.customer} (${r.particulars})`, category: 'Sales', paidBy: '', fund: 'Janfin', amount: amt, type: 'receipt' });
  await saveState();
  closeModal('arpay-modal');
  go('receivable');
  toast('Payment added to Cash Book');
};

/* confirm */
let confirmCb = null;
function confirmBox(text, cb) {
  document.getElementById('confirm-text').innerHTML = text;
  confirmCb = cb;
  openModal('confirm-modal');
}
document.getElementById('confirm-yes').onclick = () => { closeModal('confirm-modal'); if (confirmCb) confirmCb(); };

/* ================= Excel export ================= */
function exportXlsx() {
  const wb = XLSX.utils.book_new();
  const dash = [
    ['WIRASAH · ACCOUNTS BOOK'], ['Dashboard'], [],
    ['Metric', 'Amount ₹', 'Notes'],
    ['Funds received (Janfin capital)', fundsReceived(), ''],
    ['Expenses paid from fund', fundExpenses(), ''],
    ['Cash in hand (Janfin fund)', cashInHand(), ''],
    [],
    ['Accounts payable (money we owe)', apOutstanding(), S.payables.filter(p => p.status !== 'Paid').map(p => p.to + ' - ' + p.particulars).join('; ')],
    ['Accounts receivable (money owed to us)', arOutstanding(), S.receivables.length ? '' : 'No entries yet'],
    ['Business operating expenses', opExpenses(), 'Excludes partner drawings'],
    ['Partner drawings (all partners)', drawings(), 'Not a business cost'],
    ['Entries', S.entries.length, S.entries.length ? 'V001 - ' + S.entries[S.entries.length - 1].vch : ''],
    ['Last updated', fmtDate(today())]
  ];
  XLSX.utils.book_append_sheet(wb, XLSX.utils.aoa_to_sheet(dash), 'Dashboard');

  const cb = [['WIRASAH · Cash Book'], [], ['Date', 'Vch', 'Particulars', 'Receipt ₹', 'Payment ₹', 'Balance ₹']];
  for (const r of cashBookRows()) cb.push([fmtDate(r.date), r.vch, r.particulars, r.receipt || '', r.payment || '', r.balance]);
  cb.push(['', '', 'TOTALS', fundsReceived(), fundExpenses(), '']);
  XLSX.utils.book_append_sheet(wb, XLSX.utils.aoa_to_sheet(cb), 'Cash Book');

  const j = [['WIRASAH · Journal (day book)'], [], ['Date', 'Vch', 'Particulars', 'Category', 'Paid By', 'Fund', 'Amount ₹']];
  for (const e of entriesSorted()) j.push([fmtDate(e.date), e.vch, e.particulars, e.category, e.paidBy || '', e.fund, e.amount]);
  XLSX.utils.book_append_sheet(wb, XLSX.utils.aoa_to_sheet(j), 'Journal');

  const ap = [['WIRASAH · ACCOUNTS PAYABLE'], ['Money we owe'], ['Date', 'Vch', 'Payable To', 'Particulars', 'Amount ₹', 'Paid ₹', 'Outstanding ₹', 'Status']];
  for (const p of S.payables) ap.push([fmtDate(p.date), p.vch || '', p.to, p.particulars, p.amount, p.paid, p.amount - p.paid, p.status]);
  ap.push(['', '', '', 'TOTALS', S.payables.reduce((s, p) => s + p.amount, 0), S.payables.reduce((s, p) => s + p.paid, 0), apOutstanding(), '']);
  XLSX.utils.book_append_sheet(wb, XLSX.utils.aoa_to_sheet(ap), 'Accounts Payable');

  const ar = [['WIRASAH · ACCOUNTS RECEIVABLE'], ['Money owed to us'], ['Date', 'Invoice', 'Customer', 'Particulars', 'Amount ₹', 'Received ₹', 'Outstanding ₹', 'Status']];
  for (const r of S.receivables) {
    const rd = (r.received || []).reduce((x, y) => x + y.amount, 0);
    ar.push([fmtDate(r.date), r.inv, r.customer, r.particulars, r.amount, rd, r.amount - rd, rd >= r.amount ? 'Paid' : rd > 0 ? 'Partial' : 'Outstanding']);
  }
  ar.push(['', '', '', 'TOTALS', S.receivables.reduce((s, r) => s + r.amount, 0), S.receivables.reduce((s, r) => s + (r.received || []).reduce((x, y) => x + y.amount, 0), 0), arOutstanding(), '']);
  XLSX.utils.book_append_sheet(wb, XLSX.utils.aoa_to_sheet(ar), 'Accounts Receivable');

  const pr = [['WIRASAH · Partners'], [], ['Partner', 'Capital contributed ₹', 'Drawings / personal ₹', 'Paid on behalf ₹', 'Notes']];
  for (const r of partnerRows()) pr.push([r.name, r.capital, r.drawings, r.onBehalf, r.note]);
  const prs = partnerRows();
  pr.push(['TOTALS', prs.reduce((s, r) => s + r.capital, 0), prs.reduce((s, r) => s + r.drawings, 0), prs.reduce((s, r) => s + r.onBehalf, 0), '']);
  XLSX.utils.book_append_sheet(wb, XLSX.utils.aoa_to_sheet(pr), 'Partners');

  const cats = {};
  for (const e of allPayments()) cats[e.category] = (cats[e.category] || 0) + e.amount;
  const tot = Object.values(cats).reduce((s, v) => s + v, 0);
  const ex = [['WIRASAH · Expenses by category'], [], ['Category', 'Amount ₹', 'Share %']];
  for (const [c, v] of Object.entries(cats).sort((a, b) => b[1] - a[1])) ex.push([c, v, Math.round(v / tot * 1000) / 10]);
  ex.push(['TOTAL', tot, '']);
  XLSX.utils.book_append_sheet(wb, XLSX.utils.aoa_to_sheet(ex), 'Expenses');

  XLSX.writeFile(wb, 'WIRASAH-Accounts-Book.xlsx');
  toast('Excel file downloaded');
}

/* ================= Backup / restore / passphrase ================= */
async function downloadBackup() {
  S.meta = S.meta || {}; S.meta.lastBackup = today(); await saveState();
  const blob = await encryptObj(_key, S);
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([JSON.stringify(blob)], { type: 'application/json' }));
  a.download = 'wirasah-accounts-backup.json';
  a.click();
  URL.revokeObjectURL(a.href);
  toast('Backup downloaded'); if (currentView === 'profile') go('profile');
}

async function restoreBackup(ev) {
  const file = ev.target.files[0];
  ev.target.value = '';
  if (!file) return;
  let blob;
  try { blob = JSON.parse(await file.text()); } catch { toast('Not a backup file'); return; }
  const pass = prompt('Passphrase for this backup file:');
  if (!pass) return;
  try {
    const data = (await decryptWithPass(blob, pass)).data;
    S = data;
    await saveState(); // re-encrypt with current key
    go('dashboard');
    toast('Backup restored');
  } catch { toast('Wrong passphrase or damaged file'); }
}

async function changePassphrase() {
  const p1 = prompt('New passphrase (at least 8 characters):');
  if (!p1) return;
  if (p1.length < 8) { toast('Too short — use at least 8 characters'); return; }
  const p2 = prompt('Type the new passphrase again:');
  if (p1 !== p2) { toast('Passphrases did not match'); return; }
  _salt = crypto.getRandomValues(new Uint8Array(16));
  _key = await deriveKey(p1, _salt);
  await saveState();
  toast('Passphrase changed');
}

/* ================= Google Sheet sync (token endpoint, last write wins per record) ================= */
const SYNC_COLS = ['entries', 'payables', 'receivables'];
let _syncTimer = null, _syncBusy = false, _syncAgain = false, _syncPoll = null;
const AUTO = () => !!(window.WIRASAH_SYNC && window.WIRASAH_SYNC.autoKey);
const syncCfg = () => (S && S.meta && S.meta.sync) || null;
function syncLabel() {
  const c = syncCfg();
  if (!c) return 'Not connected';
  if (c.err) return 'Offline or error. Will retry (' + c.err + ')';
  return c.last ? 'Synced ' + new Date(c.last).toLocaleTimeString('en-IN', { hour: '2-digit', minute: '2-digit' }) : 'Connected';
}
function syncInit() {
  S.meta = S.meta || {};
  if (!S.meta.sync && window.WIRASAH_SYNC && window.WIRASAH_SYNC.url && window.WIRASAH_SYNC.token) {
    S.meta.sync = { url: window.WIRASAH_SYNC.url, token: window.WIRASAH_SYNC.token, since: 0, snap: {}, u: {} };
  }
  if (S.meta.sync) { setTimeout(syncNow, 300); clearInterval(_syncPoll); _syncPoll = setInterval(syncNow, 60000); }
  window.addEventListener('online', syncNow);
}
function syncStop() { clearInterval(_syncPoll); clearTimeout(_syncTimer); }
function scheduleSync() { if (!syncCfg()) return; clearTimeout(_syncTimer); _syncTimer = setTimeout(syncNow, 2000); }
function syncUpdateUi() { const el = document.querySelector('.sync-line'); if (el) el.textContent = syncLabel(); }
async function syncNow() {
  const c = syncCfg();
  if (!c || !_key || !S) return;
  if (_syncBusy) { _syncAgain = true; return; }
  _syncBusy = true;
  try {
    const now = Date.now(), changes = [], cur = {};
    for (const col of SYNC_COLS) for (const r of S[col]) { const k = col + '|' + r.id; cur[k] = JSON.stringify(r); }
    for (const k in cur) {
      if (c.snap[k] !== cur[k]) { const [col, id] = k.split('|'); c.u[k] = now; changes.push({ c: col, id, u: now, d: 0, data: JSON.parse(cur[k]) }); }
    }
    for (const k in c.snap) {
      if (!(k in cur)) { const [col, id] = k.split('|'); c.u[k] = now; changes.push({ c: col, id, u: now, d: 1, data: {} }); }
    }
    const res = await fetch(c.url, { method: 'POST', redirect: 'follow', headers: { 'Content-Type': 'text/plain;charset=utf-8' },
      body: JSON.stringify({ token: c.token, since: c.since || 0, changes }) });
    const j = await res.json();
    if (!j.ok) throw new Error(j.error || 'sync failed');
    // our pushed state is now the baseline
    const snap = {};
    for (const k in cur) snap[k] = cur[k];
    let applied = 0;
    for (const r of j.records) {
      if (!SYNC_COLS.includes(r.c)) continue;
      const k = r.c + '|' + r.id;
      if (r.u <= (c.u[k] || 0) && !(r.u === c.u[k] && false)) continue;
      const idx = S[r.c].findIndex(x => String(x.id) === String(r.id));
      if (r.d) { if (idx >= 0) S[r.c].splice(idx, 1); delete snap[k]; delete c.u[k]; c.u[k] = r.u; applied++; continue; }
      const rec = Object.assign({}, r.data, { id: r.id });
      if (idx >= 0) S[r.c][idx] = rec; else S[r.c].push(rec);
      snap[k] = JSON.stringify(rec); c.u[k] = r.u; applied++;
    }
    // deletions pushed this round are baseline
    c.snap = snap; c.since = j.now; c.last = Date.now(); c.err = '';
    await saveState(true);
    if (applied && typeof go === 'function' && !document.querySelector('.modal-wrap:not([hidden])') && !(document.activeElement && document.activeElement.tagName === 'INPUT')) go(currentView);
  } catch (e) {
    if (S && S.meta && S.meta.sync) S.meta.sync.err = (e && e.message || 'network').slice(0, 40);
  }
  _syncBusy = false;
  syncUpdateUi();
  if (_syncAgain) { _syncAgain = false; scheduleSync(); }
}
async function syncConnect() {
  const url = prompt('Sync web app URL (https://script.google.com/...)');
  if (!url) return;
  const token = prompt('Sync token');
  if (!token) return;
  S.meta.sync = { url: url.trim(), token: token.trim(), since: 0, snap: {}, u: {} };
  await saveState(true); syncNow(); toast('Sync connected');
}

/* ================= Lock / unlock ================= */
function lock() {
  if (AUTO()) return;
  if (typeof syncStop === 'function') syncStop();
  _key = null; S = null;
  document.getElementById('app').hidden = true;
  document.getElementById('lock-screen').style.display = 'flex';
  document.getElementById('pass-input').value = '';
  document.getElementById('lock-error').hidden = true;
  document.getElementById('unlock-form').hidden = !localStorage.getItem(LS_DATA);
  document.getElementById('setup-form').hidden = !!localStorage.getItem(LS_DATA);
}

function enterApp() {
  if (typeof syncInit === 'function') syncInit();
  document.getElementById('lock-screen').style.display = 'none';
  document.getElementById('app').hidden = false;
  go('home');
}

document.getElementById('unlock-form').onsubmit = async (ev) => {
  ev.preventDefault();
  const pass = document.getElementById('pass-input').value;
  if (!pass) return;
  const btn = ev.target.querySelector('button');
  btn.textContent = 'Unlocking…'; btn.disabled = true;
  try {
    const blob = JSON.parse(localStorage.getItem(LS_DATA));
    const r = await decryptWithPass(blob, pass);
    _salt = r.salt; _key = r.key; S = Object.assign(defaultState(), r.data);
    enterApp();
  } catch (err) {
    document.getElementById('lock-error').hidden = false;
  }
  btn.textContent = 'Unlock'; btn.disabled = false;
};

/* first-run setup: import backup or start empty */
let setupFile = null;
document.getElementById('setup-file-btn').onclick = () => document.getElementById('setup-file').click();
document.getElementById('setup-file').onchange = (ev) => {
  setupFile = ev.target.files[0] || null;
  document.getElementById('setup-file-name').textContent = setupFile ? setupFile.name : '';
};
document.getElementById('setup-import').onclick = async () => {
  const errEl = document.getElementById('setup-error');
  errEl.hidden = true;
  const pass = document.getElementById('setup-pass').value;
  if (!setupFile || !pass) { errEl.textContent = !setupFile ? 'Choose the backup file first.' : 'Enter the backup passphrase.'; errEl.hidden = false; return; }
  try {
    const blob = JSON.parse(await setupFile.text());
    if (!blob || !blob.salt || !blob.iv || !blob.ct) throw new Error('format');
    const r = await decryptWithPass(blob, pass);
    _salt = r.salt; _key = r.key; S = Object.assign(defaultState(), r.data);
    await saveState();
    enterApp();
    toast('Backup restored on this device');
  } catch (err) {
    errEl.textContent = (err && err.message === 'format') || err instanceof SyntaxError
      ? 'That file is not a WIRASAH encrypted backup. Pick the file named wirasah-accounts-backup.json.'
      : 'Wrong passphrase for this backup (or the file is damaged). Type the passphrase set when the backup was made. It is case sensitive.';
    errEl.hidden = false;
  }
};
document.getElementById('fresh-start').onclick = async () => {
  const errEl = document.getElementById('fresh-error');
  errEl.hidden = true;
  const p1 = document.getElementById('fresh-pass-1').value;
  const p2 = document.getElementById('fresh-pass-2').value;
  if (p1.length < 8) { errEl.textContent = 'Too short — use at least 8 characters'; errEl.hidden = false; return; }
  if (p1 !== p2) { errEl.textContent = 'Passphrases did not match'; errEl.hidden = false; return; }
  _salt = crypto.getRandomValues(new Uint8Array(16));
  _key = await deriveKey(p1, _salt);
  S = defaultState();
  await saveState();
  enterApp();
};

/* auto-lock after 15 min hidden */
let hideAt = null;
document.addEventListener('visibilitychange', () => {
  if (document.hidden) { hideAt = Date.now(); }
  else if (hideAt && Date.now() - hideAt > 15 * 60 * 1000 && _key && !AUTO()) lock();
  hideAt = document.hidden ? hideAt : null;
});

/* ================= Nav wiring ================= */
document.addEventListener('click', (ev) => {
  const nav = ev.target.closest('.nav-item');
  if (nav && nav.dataset.view) go(nav.dataset.view);
});
document.getElementById('fab').onclick = () => openEntryModal(null);

/* ================= Init ================= */
(function initLock() {
  const hasLocal = !!localStorage.getItem(LS_DATA);
  document.getElementById('unlock-form').hidden = !hasLocal;
  document.getElementById('setup-form').hidden = hasLocal;
})();


/* APK build only: device-bound key, no passphrase prompt (sync-config.js sets autoKey) */
async function autoBoot() {
  document.getElementById('lock-screen').style.display = 'none';
  const b64 = (u8) => btoa(String.fromCharCode(...u8));
  let pw = localStorage.getItem('wirasah_auto_pw');
  const blob = localStorage.getItem(LS_DATA);
  if (pw && blob) {
    try {
      const r = await decryptWithPass(JSON.parse(blob), pw);
      _salt = r.salt; _key = r.key; S = Object.assign(defaultState(), r.data);
      enterApp(); return;
    } catch (e) { /* fall through to a fresh book; the Sheet is the main copy */ }
  }
  if (blob) localStorage.setItem('wirasah_old_blob', blob);
  pw = b64(crypto.getRandomValues(new Uint8Array(32)));
  localStorage.setItem('wirasah_auto_pw', pw);
  _salt = crypto.getRandomValues(new Uint8Array(16));
  _key = await deriveKey(pw, _salt);
  S = defaultState();
  await saveState(true);
  enterApp();
}
if (window.WIRASAH_SYNC && window.WIRASAH_SYNC.autoKey) autoBoot();

/* ================= PWA ================= */
if ('serviceWorker' in navigator) {
  navigator.serviceWorker.register('sw.js').catch(() => {});
}
