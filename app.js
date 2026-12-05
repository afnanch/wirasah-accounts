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

async function saveState() {
  const blob = await encryptObj(_key, S);
  localStorage.setItem(LS_DATA, JSON.stringify(blob));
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
const VIEWS = [
  { id: 'dashboard', label: 'Dashboard', icon: '◈' },
  { id: 'cashbook', label: 'Cash Book', icon: '◧' },
  { id: 'journal', label: 'Journal', icon: '≣' },
  { id: 'payable', label: 'Payable', icon: '↗' },
  { id: 'receivable', label: 'Receivable', icon: '↙' },
  { id: 'partners', label: 'Partners', icon: '◉' },
  { id: 'reports', label: 'Reports', icon: '▤' },
  { id: 'settings', label: 'Data & Backup', icon: '⚙' }
];
const TAB_IDS = ['dashboard', 'cashbook', 'journal', 'reports', 'more'];
const MORE_IDS = ['payable', 'receivable', 'partners', 'settings'];
let currentView = 'dashboard';

function renderNav() {
  const side = document.getElementById('side-nav');
  side.innerHTML = VIEWS.map(v =>
    `<button class="nav-item ${v.id === currentView ? 'active' : ''}" data-view="${v.id}"><span class="ni">${v.icon}</span>${v.label}</button>`).join('');
  const tabs = document.getElementById('tabbar');
  const tabItems = TAB_IDS.map(id => id === 'more'
    ? { id: 'more', label: 'More', icon: '\u22EF' }
    : VIEWS.find(v => v.id === id));
  tabs.innerHTML = tabItems.map(v =>
    `<button class="nav-item ${(v.id === 'more' ? MORE_IDS.includes(currentView) : v.id === currentView) ? 'active' : ''}" data-view="${v.id}"><span class="ni">${v.icon}</span>${v.label}</button>`).join('');
  document.getElementById('more-list').innerHTML = MORE_IDS.map(id => {
    const v = VIEWS.find(x => x.id === id);
    return `<button class="nav-item" data-view="${v.id}"><span class="ni">${v.icon}</span>${v.label}</button>`;
  }).join('');
}

function go(view) {
  currentView = view;
  renderNav();
  document.getElementById('page-title').textContent = VIEWS.find(v => v.id === view).label;
  const el = document.getElementById('view');
  el.innerHTML = '';
  RENDER[view](el);
  window.scrollTo(0, 0);
}

const RENDER = {};

RENDER.dashboard = (el) => {
  const aps = S.payables.filter(p => p.status !== 'Paid');
  const apNote = aps.length ? aps.map(p => `${esc(p.to)} – ${esc(p.particulars)}`).join('; ') : 'Nothing owed';
  const arN = arOutstanding();
  el.innerHTML = `
    <div class="cards">
      <div class="card hero"><div class="c-label">Cash in hand (Janfin fund)</div><div class="c-val num">${inr(cashInHand())}</div>
        <div class="c-note">Funds received ${inr(fundsReceived())} · spent from fund ${inr(fundExpenses())}</div></div>
      <div class="card"><div class="c-label">Accounts payable</div><div class="c-val num">${inr(apOutstanding())}</div><div class="c-note">${apNote}</div></div>
      <div class="card"><div class="c-label">Accounts receivable</div><div class="c-val num">${inr(arN)}</div><div class="c-note">${S.receivables.length ? S.receivables.length + ' invoice(s)' : 'No entries yet'}</div></div>
      <div class="card"><div class="c-label">Business operating expenses</div><div class="c-val num">${inr(opExpenses())}</div><div class="c-note">Excludes partner drawings</div></div>
      <div class="card"><div class="c-label">Partner drawings</div><div class="c-val num">${inr(drawings())}</div><div class="c-note">Not a business cost</div></div>
      <div class="card"><div class="c-label">Entries</div><div class="c-val num">${S.entries.length}</div><div class="c-note">${S.entries.length ? 'next voucher ' + esc(nextVch()) : 'No vouchers yet'}</div></div>
    </div>
    <div class="section-title">Recent entries</div>
    <div class="table-wrap"><table>
      <thead><tr><th>Date</th><th>Vch</th><th>Particulars</th><th class="r">Amount</th></tr></thead>
      <tbody>${entriesSorted().slice(-6).reverse().map(e => `
        <tr><td class="d">${fmtDateShort(e.date)}</td><td>${esc(e.vch)}</td>
        <td>${esc(e.particulars)}<span class="sub">${esc(e.category)}${e.paidBy ? ' · ' + esc(e.paidBy) : ''}</span></td>
        <td class="r num ${e.type === 'receipt' ? 'in' : 'out'}">${e.type === 'receipt' ? '+' : '−'}${inr(e.amount)}</td></tr>`).join('') || '<tr><td colspan="4" class="empty">No entries yet</td></tr>'}</tbody>
    </table></div>`;
};

RENDER.cashbook = (el) => {
  const rows = cashBookRows();
  const tr = rows.reduce((s, r) => s + r.receipt, 0), tp = rows.reduce((s, r) => s + r.payment, 0);
  el.innerHTML = `
    <div class="table-wrap"><table>
      <thead><tr><th>Date</th><th>Vch</th><th>Particulars</th><th class="r">Receipt ₹</th><th class="r">Payment ₹</th><th class="r">Balance ₹</th></tr></thead>
      <tbody>${rows.map(r => `
        <tr><td class="d">${fmtDateShort(r.date)}</td><td>${esc(r.vch)}</td><td>${esc(r.particulars)}</td>
        <td class="r num in">${r.receipt ? inr(r.receipt) : ''}</td>
        <td class="r num out">${r.payment ? inr(r.payment) : ''}</td>
        <td class="r num">${inr(r.balance)}</td></tr>`).join('') || '<tr><td colspan="6" class="empty">No cash entries yet</td></tr>'}
        ${rows.length ? `<tr class="total-row"><td></td><td></td><td>TOTALS</td><td class="r num">${inr(tr)}</td><td class="r num">${inr(tp)}</td><td class="r num">${inr(cashInHand())}</td></tr>` : ''}</tbody>
    </table></div>
    <p class="hint" style="margin-top:14px">Every rupee in and out of the Janfin fund. Entries paid from a partner&#8217;s own money live in the Journal and Accounts Payable.</p>`;
};

RENDER.journal = (el) => {
  const rows = entriesSorted().slice().reverse();
  const total = rows.reduce((s, e) => s + e.amount, 0);
  el.innerHTML = `
    <div class="table-wrap"><table>
      <thead><tr><th>Date</th><th>Vch</th><th>Particulars</th><th>Category</th><th>Paid By</th><th>Fund</th><th class="r">Amount ₹</th><th></th></tr></thead>
      <tbody>${rows.map(e => `
        <tr><td class="d">${fmtDateShort(e.date)}</td><td>${esc(e.vch)}</td>
        <td>${esc(e.particulars)}</td><td>${esc(e.category)}</td><td>${esc(e.paidBy || '—')}</td><td>${esc(e.fund)}</td>
        <td class="r num ${e.type === 'receipt' ? 'in' : 'out'}">${inr(e.amount)}</td>
        <td><div class="row-actions"><button class="mini-btn" data-edit="${e.id}">Edit</button><button class="mini-btn" data-del="${e.id}">Delete</button></div></td></tr>`).join('') || '<tr><td colspan="8" class="empty">No entries yet</td></tr>'}
        ${rows.length ? `<tr class="total-row"><td></td><td></td><td>TOTALS</td><td colspan="3"></td><td class="r num">${inr(total)}</td><td></td></tr>` : ''}</tbody>
    </table></div>`;
  el.querySelectorAll('[data-edit]').forEach(b => b.onclick = () => openEntryModal(b.dataset.edit));
  el.querySelectorAll('[data-del]').forEach(b => b.onclick = () => {
    const e = S.entries.find(x => x.id === b.dataset.del);
    confirmBox(`Delete entry ${esc(e.vch)} — ${esc(e.particulars)} (${inr(e.amount)})?`, async () => {
      S.entries = S.entries.filter(x => x.id !== e.id);
      await saveState(); go('journal'); toast('Entry deleted');
    });
  });
};

RENDER.payable = (el) => {
  const rows = S.payables;
  const tot = rows.reduce((s, p) => s + p.amount, 0), paid = rows.reduce((s, p) => s + p.paid, 0);
  el.innerHTML = `
    <div class="table-wrap"><table>
      <thead><tr><th>Date</th><th>Vch</th><th>Payable To</th><th>Particulars</th><th class="r">Amount</th><th class="r">Paid</th><th class="r">Outstanding</th><th>Status</th><th></th></tr></thead>
      <tbody>${rows.map(p => `
        <tr><td class="d">${fmtDateShort(p.date)}</td><td>${esc(p.vch || '—')}</td><td>${esc(p.to)}</td><td>${esc(p.particulars)}</td>
        <td class="r num">${inr(p.amount)}</td><td class="r num">${inr(p.paid)}</td><td class="r num">${inr(p.amount - p.paid)}</td>
        <td><span class="pill ${p.status === 'Paid' ? 'paid' : 'outstanding'}">${p.status}</span></td>
        <td>${p.status !== 'Paid' ? `<button class="mini-btn" data-reimb="${p.id}">Reimburse</button>` : ''}</td></tr>`).join('') || '<tr><td colspan="9" class="empty">Nothing owed. Partner own-money expenses appear here automatically.</td></tr>'}
        ${rows.length ? `<tr class="total-row"><td></td><td></td><td></td><td>TOTALS</td><td class="r num">${inr(tot)}</td><td class="r num">${inr(paid)}</td><td class="r num">${inr(tot - paid)}</td><td></td><td></td></tr>` : ''}</tbody>
    </table></div>`;
  el.querySelectorAll('[data-reimb]').forEach(b => b.onclick = () => openReimbModal(b.dataset.reimb));
};

RENDER.receivable = (el) => {
  const rows = S.receivables;
  const tot = rows.reduce((s, r) => s + r.amount, 0);
  const rec = rows.reduce((s, r) => s + (r.received || []).reduce((x, y) => x + y.amount, 0), 0);
  el.innerHTML = `
    <div class="list-head"><div class="section-title">Invoices</div><button class="btn btn-primary btn-small" id="new-inv">+ New Invoice</button></div>
    <div class="table-wrap"><table>
      <thead><tr><th>Date</th><th>Invoice</th><th>Customer</th><th>Particulars</th><th class="r">Amount</th><th class="r">Received</th><th class="r">Outstanding</th><th>Status</th><th></th></tr></thead>
      <tbody>${rows.map(r => {
        const rd = (r.received || []).reduce((x, y) => x + y.amount, 0);
        const st = rd >= r.amount ? 'Paid' : rd > 0 ? 'Partial' : 'Outstanding';
        return `<tr><td class="d">${fmtDateShort(r.date)}</td><td>${esc(r.inv)}</td><td>${esc(r.customer)}</td><td>${esc(r.particulars)}</td>
        <td class="r num">${inr(r.amount)}</td><td class="r num">${inr(rd)}</td><td class="r num">${inr(r.amount - rd)}</td>
        <td><span class="pill ${st.toLowerCase()}">${st}</span></td>
        <td>${st !== 'Paid' ? `<button class="mini-btn" data-arpay="${r.id}">+ Payment</button>` : ''}</td></tr>`;
      }).join('') || '<tr><td colspan="9" class="empty">No invoices yet. Money owed to us appears here.</td></tr>'}
      ${rows.length ? `<tr class="total-row"><td></td><td></td><td></td><td>TOTALS</td><td class="r num">${inr(tot)}</td><td class="r num">${inr(rec)}</td><td class="r num">${inr(tot - rec)}</td><td></td><td></td></tr>` : ''}</tbody>
    </table></div>`;
  document.getElementById('new-inv').onclick = openInvModal;
  el.querySelectorAll('[data-arpay]').forEach(b => b.onclick = () => openArpayModal(b.dataset.arpay));
};

RENDER.partners = (el) => {
  const rows = partnerRows();
  const t = (k) => rows.reduce((s, r) => s + r[k], 0);
  el.innerHTML = `
    <div class="table-wrap"><table>
      <thead><tr><th>Partner</th><th class="r">Capital contributed ₹</th><th class="r">Drawings / personal ₹</th><th class="r">Paid on behalf ₹</th><th>Notes</th></tr></thead>
      <tbody>${rows.map(r => `
        <tr><td><strong>${esc(r.name)}</strong></td><td class="r num">${inr(r.capital)}</td><td class="r num">${inr(r.drawings)}</td><td class="r num">${inr(r.onBehalf)}</td><td>${esc(r.note)}</td></tr>`).join('')}
        <tr class="total-row"><td>TOTALS</td><td class="r num">${inr(t('capital'))}</td><td class="r num">${inr(t('drawings'))}</td><td class="r num">${inr(t('onBehalf'))}</td><td></td></tr></tbody>
    </table></div>
    <p class="hint" style="margin-top:14px">Capital contributed = investment entries. Drawings = personal expenses taken from the fund. Paid on behalf = company expenses paid from a partner&#8217;s own money (reimbursed from Accounts Payable).</p>`;
};

RENDER.reports = (el) => {
  const rows = entriesSorted();
  const months = new Map();
  for (const e of rows) {
    const key = e.date ? e.date.slice(0, 7) : 'undated';
    if (!months.has(key)) months.set(key, []);
    months.get(key).push(e);
  }
  const mName = (k) => {
    if (k === 'undated') return 'Undated';
    const [y, m] = k.split('-');
    return ['January','February','March','April','May','June','July','August','September','October','November','December'][+m - 1] + ' ' + y;
  };
  let runBal = 0;
  const blocks = [...months.entries()].map(([k, list]) => {
    const receipts = list.filter(e => e.type === 'receipt' && e.fund === 'Janfin').reduce((s, e) => s + e.amount, 0);
    const payments = list.filter(e => e.type === 'payment' && e.fund === 'Janfin').reduce((s, e) => s + e.amount, 0);
    const opening = runBal; runBal = Math.round((runBal + receipts - payments) * 100) / 100;
    const cats = {};
    for (const e of list.filter(e => e.type === 'payment')) cats[e.category] = (cats[e.category] || 0) + e.amount;
    return `<div class="month-block">
      <div class="month-name">${mName(k)}</div>
      <div class="cards" style="grid-template-columns:repeat(auto-fill,minmax(140px,1fr))">
        <div class="card"><div class="c-label">Opening cash</div><div class="c-val num">${inr(opening)}</div></div>
        <div class="card"><div class="c-label">Receipts</div><div class="c-val num in">${inr(receipts)}</div></div>
        <div class="card"><div class="c-label">Payments</div><div class="c-val num out">${inr(payments)}</div></div>
        <div class="card"><div class="c-label">Closing cash</div><div class="c-val num">${inr(runBal)}</div></div>
      </div>
      ${Object.keys(cats).length ? `<div class="table-wrap" style="margin-top:10px"><table>
        <thead><tr><th>Category</th><th class="r">Amount ₹</th></tr></thead>
        <tbody>${Object.entries(cats).sort((a, b) => b[1] - a[1]).map(([c, v]) => `<tr><td>${esc(c)}</td><td class="r num">${inr(v)}</td></tr>`).join('')}</tbody>
      </table></div>` : ''}
    </div>`;
  });
  el.innerHTML = blocks.join('') || '<div class="empty">No data yet</div>';
};

RENDER.settings = (el) => {
  el.innerHTML = `
    <div class="set-item"><div><div class="s-label">Export to Excel</div><div class="s-note">Downloads the full accounts book as one .xlsx file — Dashboard, Cash Book, Journal, Payable, Receivable, Partners, Expenses.</div></div><button class="btn btn-primary btn-small" id="btn-xlsx">Export</button></div>
    <div class="set-item"><div><div class="s-label">Encrypted backup</div><div class="s-note">Download an encrypted backup file. Use it to move your data to another phone or laptop — import it there with the same passphrase.</div></div><button class="btn btn-ghost btn-small" id="btn-backup">Download</button></div>
    <div class="set-item"><div><div class="s-label">Restore backup</div><div class="s-note">Replace this device&#8217;s data with a backup file.</div></div><button class="btn btn-ghost btn-small" id="btn-restore">Import</button></div>
    <div class="set-item"><div><div class="s-label">Change passphrase</div><div class="s-note">Re-encrypts all data on this device with a new passphrase.</div></div><button class="btn btn-ghost btn-small" id="btn-pass">Change</button></div>
    <input type="file" id="restore-file" accept=".json,application/json" hidden>`;
  document.getElementById('btn-xlsx').onclick = exportXlsx;
  document.getElementById('btn-backup').onclick = downloadBackup;
  document.getElementById('btn-restore').onclick = () => document.getElementById('restore-file').click();
  document.getElementById('restore-file').onchange = restoreBackup;
  document.getElementById('btn-pass').onclick = changePassphrase;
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
  const blob = await encryptObj(_key, S);
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([JSON.stringify(blob)], { type: 'application/json' }));
  a.download = 'wirasah-accounts-backup.json';
  a.click();
  URL.revokeObjectURL(a.href);
  toast('Backup downloaded');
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

/* ================= Lock / unlock ================= */
function lock() {
  _key = null; S = null;
  document.getElementById('app').hidden = true;
  document.getElementById('lock-screen').style.display = 'flex';
  document.getElementById('pass-input').value = '';
  document.getElementById('lock-error').hidden = true;
  document.getElementById('unlock-form').hidden = !localStorage.getItem(LS_DATA);
  document.getElementById('setup-form').hidden = !!localStorage.getItem(LS_DATA);
}
document.getElementById('lock-btn').onclick = lock;
document.getElementById('lock-btn-side').onclick = lock;

function enterApp() {
  document.getElementById('lock-screen').style.display = 'none';
  document.getElementById('app').hidden = false;
  go('dashboard');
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
  else if (hideAt && Date.now() - hideAt > 15 * 60 * 1000 && _key) lock();
  hideAt = document.hidden ? hideAt : null;
});

/* ================= Nav wiring ================= */
document.addEventListener('click', (ev) => {
  const nav = ev.target.closest('.nav-item');
  if (nav && nav.dataset.view) {
    if (nav.dataset.view === 'more') { document.getElementById('more-modal').hidden = false; }
    else { document.getElementById('more-modal').hidden = true; go(nav.dataset.view); }
  }
});
document.getElementById('fab').onclick = () => openEntryModal(null);

/* ================= Init ================= */
(function initLock() {
  const hasLocal = !!localStorage.getItem(LS_DATA);
  document.getElementById('unlock-form').hidden = !hasLocal;
  document.getElementById('setup-form').hidden = hasLocal;
})();

/* ================= PWA ================= */
if ('serviceWorker' in navigator) {
  navigator.serviceWorker.register('sw.js').catch(() => {});
}
