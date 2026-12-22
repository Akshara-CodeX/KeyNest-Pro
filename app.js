/* =========================================================
   KeyNest - app.js
   Encrypted local vault. Everything stays on this device.
   - Vault is one AES-256-GCM blob in localStorage
   - Key comes from the master password via PBKDF2-SHA256
   - Documents & biometric key wrapper live in IndexedDB
   ========================================================= */
(() => {
  'use strict';

  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));
  const enc = new TextEncoder();
  const dec = new TextDecoder();

  const V_KEY = 'keynest_vault_v1';
  const P_KEY = 'keynest_prefs_v1';
  const DECOY_KEY = 'keynest_cache_v1';   // decoy vault blob (deliberately neutral name)
  const ITER = 310000;
  const MAX_PINNED = 6;
  const MAX_LOGS = 500;
  const MAX_DOC = 15 * 1024 * 1024;
  const DB_NAME = 'keynest_files_v1', DB_STORE = 'files', BIO_STORE = 'bio';

  const CATS = [
    ['social', '💬', 'Social'], ['work', '💼', 'Work'], ['study', '🎓', 'Study'],
    ['finance', '💳', 'Finance'], ['shopping', '🛍️', 'Shopping'],
    ['entertainment', '🎬', 'Fun'], ['other', '📌', 'Others']
  ];
  const METHODS = ['Email + password', 'Username + password', 'Phone + OTP', 'Google', 'Apple', 'Facebook', 'GitHub', 'Others'];
  const NO_PASSWORD_METHODS = ['Phone + OTP', 'Google', 'Apple', 'Facebook', 'GitHub'];
  const EMAIL_PURPOSES = ['Personal', 'Work / Office', 'Study / College', 'Banking / Finance', 'Shopping', 'Social Media', 'Recovery / Backup', 'Others'];
  const APP_CATS = ['Social', 'Messaging', 'Finance / UPI', 'Work / Productivity', 'Study', 'Shopping', 'Entertainment', 'Utility', 'Health', 'Travel', 'Others'];
  const DCATS = [
    ['marksheet', '📝', 'Marksheets'], ['id', '🪪', 'ID proofs'], ['cert', '🎓', 'Certificates'],
    ['fee', '🧾', 'Fees & receipts'], ['bank', '🏦', 'Bank'], ['photo', '🖼️', 'Photo & sign'], ['other', '📁', 'Others']
  ];
  const DOC_TYPES = [
    ['pdf', 'PDF', '📄'], ['jpeg', 'JPEG', '🖼️'], ['jpg', 'JPG', '🖼️'], ['pjpeg', 'PJPEG', '🖼️'],
    ['avif', 'AVIF', '🖼️'], ['word', 'Word', '📝'], ['ppt', 'PPT', '📊'], ['xlsheet', 'XLSheet', '📈'],
    ['image', 'Other Image', '🖼️'], ['txt', 'Text', '📃'], ['other', 'Other File', '📎']
  ];
  const THEMES = [
    ['white', 'White', 'linear-gradient(135deg,#FFFFFF,#E2E8F0)'],
    ['blush', 'Blush', 'linear-gradient(135deg,#F2DCE5,#D989AD)'],
    ['matcha', 'Matcha', 'linear-gradient(135deg,#E5EEDA,#7DA668)'],
    ['sky', 'Sky', 'linear-gradient(135deg,#E1ECF8,#6C9FDE)'],
    ['midnight', 'Midnight', 'linear-gradient(135deg,#231C38,#B98BE8)']
  ];

  /* ---------------- State ---------------- */
  let prefs = loadPrefs();
  const state = {
    key: null, salt: null, iter: ITER, unlocked: false,
    entries: [], cards: [], docs: [], emails: [], apps: [], logs: [],
    dek: null, dekB64: '', lastBackup: 0,
    filter: 'all', view: 'all', q: '', searchMode: 'all', smartCat: '', smartCustom: '', smartDate: '',
    sort: 'name', openId: null, revealed: new Set(), editingId: null,
    tab: 'accounts', ifilter: 'all', dfilter: 'all', dtypeFilter: '', openInfo: null, infoEdit: null,
    openEmailId: null, editingEmailId: null, openAppId: null, editingAppId: null,
    logFilter: 'all', logQ: '', decoy: false, unlockNotice: null, remindHidden: false
  };
  const storeKey = () => state.decoy ? DECOY_KEY : V_KEY;
  let idleTimer = null, clipTimer = null, toastTimer = null;
  let guardUntil = 0;
  let fails = 0, blockedUntil = 0;
  let genTarget = 'entry';
  let health = new Map();
  let lastShakeAt = 0, shakeCount = 0, prevAcc = null;
  let dlContext = { scope: 'all', single: null };

  /* ---------------- Helpers ---------------- */
  function loadPrefs() {
    const d = {
      theme: 'white', name: '', autolock: 5, clipSec: 20, lockHide: true,
      blockScreenshots: true, panicShake: true, shakeSensitivity: 'medium',
      docQuotaMB: 250, bioEnabled: false, unlockEvents: []
    };
    try {
      const p = Object.assign(d, JSON.parse(localStorage.getItem(P_KEY) || '{}'));
      if (p.theme === 'light') p.theme = 'white';
      return p;
    } catch (e) { return d; }
  }
  function savePrefs() { try { localStorage.setItem(P_KEY, JSON.stringify(prefs)); } catch (e) { /* ignore */ } }
  function esc(s) { return String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])); }
  function uid() { const a = new Uint8Array(8); crypto.getRandomValues(a); return Array.from(a, b => b.toString(16).padStart(2, '0')).join(''); }
  function b64e(buf) {
    const b = new Uint8Array(buf); let s = '';
    for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode.apply(null, b.subarray(i, i + 0x8000));
    return btoa(s);
  }
  function b64d(str) { return Uint8Array.from(atob(str), c => c.charCodeAt(0)); }
  function toast(msg, actionLabel, action) {
    const t = $('#toast'); t.innerHTML = '';
    const sp = document.createElement('span'); sp.textContent = msg; t.appendChild(sp);
    if (actionLabel) {
      const b = document.createElement('button'); b.type = 'button'; b.className = 'toast-act'; b.textContent = actionLabel;
      b.addEventListener('click', () => { t.classList.remove('show'); if (action) action(); });
      t.appendChild(b);
    }
    t.classList.toggle('has-action', !!actionLabel); t.classList.add('show');
    clearTimeout(toastTimer); toastTimer = setTimeout(() => t.classList.remove('show'), actionLabel ? 6500 : 2600);
  }
  function hasVault() { try { return !!localStorage.getItem(V_KEY); } catch (e) { return false; } }
  function show(el, on) { if (el) el.hidden = !on; }
  const fmtDate = t => t ? new Date(t).toLocaleDateString('en-IN', { day: 'numeric', month: 'short', year: 'numeric' }) : '—';
  const fmtDateTime = t => t ? new Date(t).toLocaleString('en-IN', { day: 'numeric', month: 'short', year: 'numeric', hour: 'numeric', minute: '2-digit', hour12: true }) : '—';

  /* ---------------- Crypto ---------------- */
  async function deriveKey(pw, salt, iter) {
    const base = await crypto.subtle.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt, iterations: iter, hash: 'SHA-256' },
      base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  }
  async function encryptVault(key, salt, iter, data) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(JSON.stringify(data)));
    return { app: 'keynest', v: 1, kdf: 'PBKDF2-SHA256', iter, salt: b64e(salt), iv: b64e(iv), ct: b64e(ct) };
  }
  async function decryptBlob(blob, pw) {
    const salt = b64d(blob.salt);
    const key = await deriveKey(pw, salt, blob.iter);
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64d(blob.iv) }, key, b64d(blob.ct));
    return { key, salt, iter: blob.iter, data: JSON.parse(dec.decode(pt)) };
  }
  async function persist() {
    if (!state.key || !state.salt) return;
    const blob = await encryptVault(state.key, state.salt, state.iter, {
      entries: state.entries,
      name: prefs.name || '',
      profile: state.cards,
      docs: state.docs,
      emails: state.emails,
      apps: state.apps,
      logs: state.logs.slice(0, MAX_LOGS),
      lastBackup: state.lastBackup || 0,
      dek: state.dekB64
    });
    localStorage.setItem(storeKey(), JSON.stringify(blob));
  }

  /* ---------------- Activity Log ---------------- */
  function addLog(type, action, detail = '', persistNow = false) {
    if (!Array.isArray(state.logs)) state.logs = [];
    state.logs.unshift({ id: uid(), at: Date.now(), type, action, detail });
    if (state.logs.length > MAX_LOGS) state.logs.length = MAX_LOGS;
    if (persistNow && state.unlocked && state.key) persist().catch(() => {});
  }
  function filteredLogs() {
    const q = (state.logQ || '').trim().toLowerCase();
    return (state.logs || []).filter(l => {
      if (state.logFilter === 'auth' && l.type !== 'auth' && l.type !== 'lock') return false;
      else if (state.logFilter !== 'all' && state.logFilter !== 'auth' && l.type !== state.logFilter) return false;
      if (q && ![l.action, l.detail, fmtDateTime(l.at)].join(' ').toLowerCase().includes(q)) return false;
      return true;
    });
  }
  // Download only: never removes or changes anything in the log.
  async function downloadActivityLog() {
    const items = filteredLogs();
    if (!items.length) { toast('No log entries to download'); return; }
    const fmt = $('#logFmt').value;
    const ok = await confirmMasterPassword('Confirm password to download log', 'Enter your master password to download the activity log. Nothing will be removed from the log.', 'Download log');
    if (!ok) return;
    const who = prefs.name || 'My', now = new Date();
    const stamp = now.toLocaleString('en-IN', { dateStyle: 'long', timeStyle: 'short' });
    const title = `${who} - KeyNest Activity Log`;
    const sub = `Saved on ${stamp} · ${items.length} entr${items.length > 1 ? 'ies' : 'y'}`;
    const slug = 'keynest-activity-log-' + now.toISOString().slice(0, 10);
    const typeName = { auth: 'Unlock', lock: 'Lock', copy: 'Copy', add: 'Added', edit: 'Edited', remove: 'Removed', download: 'Download', settings: 'Settings', screenshot: 'Screenshot' };
    if (fmt === 'csv') {
      const cell = v => '"' + String(v == null ? '' : v).replace(/"/g, '""') + '"';
      const text = '\uFEFF' + [['Date & time', 'Type', 'Action', 'Details'].map(cell).join(','),
        ...items.map(l => [fmtDateTime(l.at), typeName[l.type] || l.type, l.action, l.detail || ''].map(cell).join(','))].join('\r\n');
      await saveFile(slug + '.csv', 'text/csv', text);
    } else if (fmt === 'txt') {
      const text = [title, sub, '', ...items.map(l => `${fmtDateTime(l.at)}  [${typeName[l.type] || l.type}]  ${l.action}${l.detail ? ' - ' + l.detail : ''}`)].join('\r\n');
      await saveFile(slug + '.txt', 'text/plain', text);
    } else {
      const secs = [{ title: 'Activity log', items: items.map(l => ({ title: `${l.action}`, rows: [['Date & time', fmtDateTime(l.at)], ['Type', typeName[l.type] || l.type], ['Details', l.detail || '-']], subSections: [] })) }];
      if (fmt === 'docx') await saveBytes(slug + '.docx', 'application/vnd.openxmlformats-officedocument.wordprocessingml.document', buildDocxBytes(title, sub, secs), 'Activity log (.docx) downloaded');
      else await saveBytes(slug + '.pdf', 'application/pdf', buildPdfBytes(title, sub, secs), 'Activity log (PDF) downloaded');
    }
    addLog('download', `Downloaded activity log (${fmt.toUpperCase()})`, `${items.length} entries`, true);
    renderLogs();
  }
  function renderLogs() {
    const chips = [
      ['all', 'All'], ['auth', '🔓 Opens & Locks'], ['copy', '📋 Copied'],
      ['add', '➕ Added'], ['remove', '🗑️ Removed'], ['download', '⬇️ Downloads'], ['screenshot', '📸 Screenshots']
    ];
    $('#logChips').innerHTML = chips.map(([id, lbl]) =>
      `<button class="chip${state.logFilter === id ? ' active' : ''}" data-logf="${id}">${esc(lbl)}</button>`).join('');
    const q = state.logQ.trim().toLowerCase();
    const icons = { auth: '🔓', lock: '🔒', copy: '📋', add: '➕', edit: '✏️', remove: '🗑️', download: '⬇️', settings: '⚙️', screenshot: '📸' };
    const items = filteredLogs();
    $('#logList').innerHTML = items.length ? items.map(l =>
      `<div class="log-item"><div class="log-ico">${icons[l.type] || '📌'}</div>
        <div class="log-body"><b>${esc(l.action)}</b>${l.detail ? `<span>${esc(l.detail)}</span>` : ''}<small>${esc(fmtDateTime(l.at))}</small></div></div>`).join('')
      : '<p class="muted small">No activity recorded for this filter.</p>';
  }
  function openActivityLog() {
    state.logFilter = 'all'; state.logQ = ''; $('#logSearch').value = '';
    renderLogs(); $('#activityOverlay').hidden = false;
  }

  /* ---------------- Usage tracking & Pinning (max 6) ---------------- */
  function allItemsWithKind() {
    const out = [];
    state.entries.forEach(x => out.push({ kind: 'account', item: x, title: x.name, sub: x.email || x.username || 'Account', icon: (x.name || '?').trim().charAt(0).toUpperCase(), style: avatarStyle(x.name || '?') }));
    state.cards.forEach(x => { const t = TPLS[x.tpl]; if (t) out.push({ kind: 'info', item: x, title: cardTitle(x), sub: cardSub(x) || t.title, icon: t.icon, style: avatarStyle(t.title) }); });
    state.emails.forEach(x => out.push({ kind: 'email', item: x, title: x.email, sub: emailPurposeLabel(x), icon: '📧', style: avatarStyle(x.email || 'E') }));
    state.apps.forEach(x => out.push({ kind: 'app', item: x, title: x.name, sub: appCategoryLabel(x), icon: '📱', style: avatarStyle(x.name || 'A') }));
    state.docs.forEach(x => { const dt = detectDocType(x.fname, x.mime); out.push({ kind: 'doc', item: x, title: x.title, sub: `${dt.label} · ${fmtSize(x.size || 0)}`, icon: dt.icon, style: avatarStyle(x.title || 'D') }); });
    return out;
  }
  function pinnedCount() {
    return allItemsWithKind().filter(x => x.item.pinned).length;
  }
  function canPinMore(item) {
    return item.pinned || pinnedCount() < MAX_PINNED;
  }
  async function togglePin(kind, id) {
    const rec = allItemsWithKind().find(x => x.kind === kind && x.item.id === id);
    if (!rec) return;
    if (!rec.item.pinned && pinnedCount() >= MAX_PINNED) {
      toast(`Maximum ${MAX_PINNED} items can be pinned at the top. Unpin one first.`);
      return;
    }
    rec.item.pinned = !rec.item.pinned;
    rec.item.pinAt = rec.item.pinned ? Date.now() : 0;
    addLog('edit', rec.item.pinned ? 'Pinned to home screen' : 'Unpinned from home screen', rec.title);
    await persist(); renderAll();
    toast(rec.item.pinned ? `Pinned "${rec.title}" to top` : `Unpinned "${rec.title}"`);
  }
  function bumpUsage(item) {
    if (!item || !state.unlocked) return;
    item.useCount = (item.useCount || 0) + 1;
    item.lastUsed = Date.now();
    persist().catch(() => {});
  }
  async function autoPinMostUsed() {
    const all = allItemsWithKind();
    const cur = all.filter(x => x.item.pinned);
    let slots = MAX_PINNED - cur.length;
    if (slots <= 0) { toast('All 6 pin slots are already filled.'); return; }
    const candidates = all.filter(x => !x.item.pinned).sort((a, b) => (b.item.useCount || 0) - (a.item.useCount || 0) || (b.item.lastUsed || b.item.updated || 0) - (a.item.lastUsed || a.item.updated || 0));
    let pinnedNow = 0;
    for (const c of candidates) {
      if (slots <= 0) break;
      c.item.pinned = true; c.item.pinAt = Date.now(); slots--; pinnedNow++;
    }
    if (pinnedNow) {
      addLog('edit', `Auto-pinned ${pinnedNow} most-used items`, 'Home screen top dock');
      await persist(); renderAll(); toast(`Pinned top ${pinnedNow} items to home screen`);
    } else toast('Add items first to pin them.');
  }
  function renderPinnedDock() {
    const dock = $('#pinnedDock');
    const showDock = state.tab === 'accounts' && state.view === 'all';
    if (!showDock) { show(dock, false); return; }
    const all = allItemsWithKind();
    if (!all.length) { show(dock, false); return; }
    const pinned = all.filter(x => x.item.pinned).sort((a, b) => (b.item.useCount || 0) - (a.item.useCount || 0) || (a.item.pinAt || 0) - (b.item.pinAt || 0)).slice(0, MAX_PINNED);
    const mostUsed = all.filter(x => !x.item.pinned && (x.item.useCount || 0) > 0).sort((a, b) => (b.item.useCount || 0) - (a.item.useCount || 0)).slice(0, 6);
    show(dock, true);

    const tileHtml = r => {
      const it = r.item, k = r.kind;
      let acts = '';
      if (k === 'account') {
        if (it.password) acts += `<button class="mini primary" data-pin-act="copy-pass" data-id="${it.id}">Copy pass</button>`;
        if (it.email) acts += `<button class="mini" data-pin-act="copy-email" data-id="${it.id}">Email</button>`;
        if (it.username) acts += `<button class="mini" data-pin-act="copy-user" data-id="${it.id}">User</button>`;
      } else if (k === 'email') {
        acts += `<button class="mini primary" data-pin-act="em-copy" data-id="${it.id}">Copy email</button>`;
        if (it.password) acts += `<button class="mini" data-pin-act="em-pass" data-id="${it.id}">Pass</button>`;
      } else if (k === 'info') {
        acts += `<button class="mini primary" data-pin-act="info-copy" data-id="${it.id}">Copy details</button>`;
      } else if (k === 'app') {
        if (it.password) acts += `<button class="mini primary" data-pin-act="app-pass" data-id="${it.id}">Copy pass</button>`;
        if (it.emailRef) acts += `<button class="mini" data-pin-act="app-email" data-id="${it.id}">Email</button>`;
        if (it.username) acts += `<button class="mini" data-pin-act="app-user" data-id="${it.id}">User</button>`;
        if (!it.password && !it.emailRef && !it.username) acts += `<button class="mini primary" data-pin-act="app-copy" data-id="${it.id}">Copy name</button>`;
      } else if (k === 'doc') {
        acts += `<button class="mini primary" data-pin-act="doc-view" data-id="${it.id}">View</button>`;
      }
      acts += `<button class="mini" data-pin-act="unpin" data-kind="${k}" data-id="${it.id}" title="Unpin">Unpin</button>`;
      return `<div class="pin-tile">
        <div class="pin-top" data-pin-act="jump" data-kind="${k}" data-id="${it.id}">
          <div class="pin-ava" style="${r.style}">${r.icon}</div>
          <div class="pin-info"><b>${esc(r.title)}</b><small>${esc(r.sub)}${it.useCount ? ` · ${it.useCount}×` : ''}</small></div>
        </div>
        <div class="pin-acts">${acts}</div>
      </div>`;
    };

    const mostUsedHtml = mostUsed.length ? `<div class="most-used-strip"><span class="tiny muted">Most used (tap 📌 to pin):</span>` +
      mostUsed.map(r => `<button type="button" class="app-pill" data-pin-act="pin" data-kind="${r.kind}" data-id="${r.item.id}">📌 ${esc(r.title)} <small>${r.item.useCount}×</small></button>`).join('') + `</div>` : '';

    dock.innerHTML = `<div class="pinned-head">
        <h3>📌 Pinned at top (${pinned.length}/${MAX_PINNED})</h3>
        ${pinned.length < MAX_PINNED ? `<button type="button" class="mini" data-pin-act="autopin">Pin most used</button>` : ''}
      </div>
      ${pinned.length ? `<div class="pinned-grid">${pinned.map(tileHtml).join('')}</div>` : '<p class="muted small">Pin up to 6 of your most used accounts, cards, emails, apps, or documents here for instant 1-tap access.</p>'}
      ${mostUsedHtml}`;
  }

  /* ---------------- Password strength + hack-time engine ---------------- */
  const COMMON = ('password 123456 123456789 12345678 qwerty abc123 111111 123123 admin welcome iloveyou 000000 letmein monkey dragon master login sunshine princess football baseball batman superman hello freedom whatever trustno1 passw0rd shadow michael jennifer hunter ranger buster soccer harley jordan thomas killer pepper joshua cheese computer internet india indian krishna shiva ganesh hanuman radha ram sita sharma singh kumar gupta verma yadav khan patel cricket kohli dhoni sachin rohit bollywood mumbai delhi bangalore hyderabad chennai kolkata pune college student school teacher mobile phone love lover family friend friends mother father sister brother bhai pyaar jaan sweet cute baby angel secret admin123 test testing user guest root pass qwertyuiop asdfgh zxcvbn lovely happy rainbow flower summer winter spring monday sunday birthday cookie banana orange apple google facebook instagram whatsapp youtube gmail yahoo hotmail netflix amazon flipkart paytm jio airtel ironman spiderman avengers pokemon naruto goku messi ronaldo barcelona arsenal chelsea manchester liverpool').split(' ');
  const L33T = { '@': 'a', '4': 'a', '3': 'e', '1': 'i', '!': 'i', '0': 'o', '$': 's', '5': 's', '7': 't', '+': 't', '8': 'b', '9': 'g' };
  const KB_ROWS = ['qwertyuiop', 'asdfghjkl', 'zxcvbnm', '1234567890', 'qazwsxedcrfv'];
  const RATES = [
    ['Website login (throttled)', 10, 'about 10 guesses a second'],
    ['Stolen database, slow hash', 1e4, 'bcrypt or PBKDF2, 10 thousand a second'],
    ['Stolen database, fast hash', 1e10, 'a gaming PC, 10 billion a second'],
    ['Big cracking cluster', 1e13, '10 trillion a second']
  ];
  const lg = x => Math.log(x) / Math.LN2;
  let _an = { pw: null, r: null };
  function analyze(pw) {
    if (_an.pw === pw) return _an.r;
    const r = analyzeRaw(pw); _an = { pw, r }; return r;
  }
  function wordlike(s) {
    const v = (s.match(/[aeiouy]/g) || []).length, r = v / s.length;
    return r >= 0.25 && r <= 0.65 && !/[^aeiouy]{4}/.test(s) && !/[aeiou]{3}/.test(s);
  }
  function analyzeRaw(pw) {
    const n = pw.length;
    const out = { len: n, bits: 0, score: 0, label: '', pct: 0, segs: [], tips: [], flags: {} };
    if (!n) return out;
    const hasL = /[a-z]/.test(pw), hasU = /[A-Z]/.test(pw), hasD = /\d/.test(pw), hasS = /[^A-Za-z0-9]/.test(pw);
    const pool = (hasL ? 26 : 0) + (hasU ? 26 : 0) + (hasD ? 10 : 0) + (hasS ? 33 : 0) || 10;
    const bf = lg(pool);
    out.flags = { len8: n >= 8, len12: n >= 12, lower: hasL, upper: hasU, digit: hasD, symbol: hasS };
    const low = pw.toLowerCase();
    const norm = [...low].map(c => L33T[c] || c).join('');
    const best = new Array(n + 1).fill(Infinity), from = new Array(n + 1).fill(null); best[0] = 0;
    const cand = (i, j, bits, type, extra) => { if (best[i] + bits < best[j]) { best[j] = best[i] + bits; from[j] = { i, type, extra }; } };
    for (let i = 0; i < n; i++) {
      if (best[i] === Infinity) continue;
      cand(i, i + 1, bf, 'brute');
      if ('-_. '.includes(pw[i])) cand(i, i + 1, 2.5, 'sep');
      for (let j = i + 3; j <= Math.min(n, i + 24); j++) {
        const s = pw.slice(i, j), sl = low.slice(i, j), sn = norm.slice(i, j);
        let rank = COMMON.indexOf(sl), leet = false;
        if (rank < 0) { rank = COMMON.indexOf(sn); leet = rank >= 0 && sn !== sl; }
        let wl = -1; if (rank < 0) wl = WORDS.indexOf(sl);
        if (rank >= 0 || wl >= 0) {
          let b = rank >= 0 ? lg(rank + 1) + 1 : lg(WORDS.length);
          if (s !== sl && s !== sl.toUpperCase() && !(s[0] !== sl[0] && s.slice(1) === sl.slice(1))) b += lg(Math.max(2, j - i));
          else if (s !== sl) b += 1;
          if (leet) b += 2;
          cand(i, j, b, 'word', { word: sl, common: rank >= 0 });
        }
        if (j - i <= 14 && /^[A-Za-z]+$/.test(s) && (s === sl || s === sl[0].toUpperCase() + sl.slice(1).toLowerCase() || s === s.toUpperCase()) && wordlike(sl)) {
          cand(i, j, 14 + 0.8 * (j - i - 4) + (s === sl ? 0 : 1), 'name', { s });
        }
        let d = s.charCodeAt(1) - s.charCodeAt(0), seq = Math.abs(d) === 1;
        for (let k = 1; seq && k < s.length; k++) if (s.charCodeAt(k) - s.charCodeAt(k - 1) !== d) seq = false;
        if (seq) cand(i, j, lg(26 * 2 * (j - i)) + 1, 'sequence', { s });
        if (j - i >= 4) for (const row of KB_ROWS) if (row.includes(sl) || [...row].reverse().join('').includes(sl)) cand(i, j, lg(10 * (j - i)) + 3, 'keyboard', { s });
      }
      for (let bl = 1; bl <= 6 && i + bl * 2 <= n; bl++) {
        const blk = pw.slice(i, i + bl); let k = 2;
        while (pw.startsWith(blk, i + bl * (k - 1))) { cand(i, i + bl * k, bf * bl + lg(k) + 1, 'repeat', { blk, times: k }); k++; if (i + bl * k > n) break; }
      }
      const m4 = /^(19|20)\d{2}/.exec(pw.slice(i)); if (m4) cand(i, i + 4, 7.5, 'year', { s: m4[0] });
      if (/^\d{8}/.test(pw.slice(i))) cand(i, i + 8, 19, 'date', {});
      if (/^\d{6}/.test(pw.slice(i))) cand(i, i + 6, 15.5, 'date', {});
    }
    let bits = best[n]; const segs = []; let p = n;
    while (p > 0) { const f = from[p]; segs.unshift({ type: f.type, text: pw.slice(f.i, p), extra: f.extra }); p = f.i; }
    const merged = []; segs.forEach(sg => { const l = merged[merged.length - 1]; if (sg.type === 'brute' && l && l.type === 'brute') l.text += sg.text; else merged.push(sg); });
    bits = Math.min(Math.max(bits, 0), 1000);
    out.bits = bits; out.segs = merged;
    out.score = bits < 30 ? 0 : bits < 42 ? 1 : bits < 56 ? 2 : bits < 75 ? 3 : 4;
    out.label = ['Very weak', 'Weak', 'Okay', 'Strong', 'Excellent'][out.score];
    out.pct = Math.max(6, Math.min(100, Math.round(bits / 80 * 100)));
    const t = out.tips;
    merged.forEach(sg => {
      if (sg.type === 'word' && sg.extra.common) t.push(`"${sg.text}" is a very common word or password. Hackers try these first.`);
      else if (sg.type === 'sequence') t.push(`"${sg.text}" is an easy sequence.`);
      else if (sg.type === 'keyboard') t.push(`"${sg.text}" follows the keyboard layout.`);
      else if (sg.type === 'repeat') t.push(`"${sg.text}" repeats the same characters.`);
      else if (sg.type === 'year' || sg.type === 'date') t.push(`"${sg.text}" looks like a year or date. Birthdays are easy to guess.`);
    });
    if (n < 12) t.push('Make it at least 12 characters. Length matters most.');
    if (!(hasU && hasL)) t.push('Mix UPPER and lower case letters.');
    if (!hasD) t.push('Add a few digits.');
    if (!hasS) t.push('Add a symbol like ! or #.');
    return out;
  }
  function crackSeconds(bits, rate) { return Math.pow(2, Math.min(bits, 1000) - 1) / rate; }
  function humanTime(sec) {
    if (!isFinite(sec)) return 'practically forever, far longer than the universe has existed';
    if (sec < 0.001) return 'instantly';
    if (sec < 1) return 'less than a second';
    const u = [[60, 'second'], [60, 'minute'], [24, 'hour'], [30.4375, 'day'], [12, 'month']];
    let v = sec, i = 0;
    while (i < u.length && v >= u[i][0]) { v /= u[i][0]; i++; }
    if (i < u.length) { const k = Math.floor(v); return k + ' ' + u[i][1] + (k === 1 ? '' : 's'); }
    let y = Math.floor(v);
    if (y < 1) y = 1;
    if (y < 1e6) return y.toLocaleString('en-IN') + (y === 1 ? ' year' : ' years');
    const big = [[1e21, 'sextillion'], [1e18, 'quintillion'], [1e15, 'quadrillion'], [1e12, 'trillion'], [1e9, 'billion'], [1e6, 'million'], [1e3, 'thousand']];
    if (y >= 1e27) return 'practically forever, far longer than the universe has existed';
    for (const [m, nm] of big) if (y >= m) return Math.floor(y / m).toLocaleString('en-IN') + ' ' + nm + ' years';
    return y + ' years';
  }
  const hackTime = (pw, rate = 1e10) => pw ? humanTime(crackSeconds(analyze(pw).bits, rate)) : '';
  function strength(pw) {
    if (!pw) return { score: 0, pct: 0, label: '', bits: 0 };
    const a = analyze(pw); return { score: a.score, pct: a.pct, label: a.label, bits: a.bits };
  }
  function setMeter(el, pw) {
    const s = strength(pw);
    el.style.width = pw ? s.pct + '%' : '0';
    el.style.background = s.score <= 1 ? 'var(--bad)' : s.score === 2 ? 'var(--warn)' : 'var(--ok)';
    return s;
  }
  function crackHtml(pw) {
    if (!pw) return '';
    const a = analyze(pw);
    return `Hackers need about <b>${esc(humanTime(crackSeconds(a.bits, 1e10)))}</b> to crack this`;
  }
  const CHECKS = [['len12', '12+ characters'], ['upper', 'Capital letter'], ['lower', 'Small letter'], ['digit', 'Number'], ['symbol', 'Symbol']];
  function renderChecker() {
    const pw = $('#chkInput').value, box = $('#chkResult');
    if (!pw) { box.innerHTML = '<p class="muted">Type a password above to see how strong it is and how long a hacker would need.</p>'; return; }
    const a = analyze(pw), cls = a.score <= 1 ? 'bad' : a.score === 2 ? 'warn' : 'ok';
    const rows = RATES.map(([nm, rate, desc]) => `<div class="crk-row"><div><b>${esc(nm)}</b><small>${esc(desc)}</small></div><span class="crk-t ${crackSeconds(a.bits, rate) < 86400 * 30 ? 'bad' : crackSeconds(a.bits, rate) < 3.15e7 * 5 ? 'warn' : 'ok'}">${esc(humanTime(crackSeconds(a.bits, rate)))}</span></div>`).join('');
    const checks = CHECKS.map(([k, t]) => `<span class="chk ${a.flags[k] ? 'yes' : 'no'}">${a.flags[k] ? '✓' : '✗'} ${t}</span>`).join('');
    const tips = a.tips.slice(0, 5).map(t => `<li>${esc(t)}</li>`).join('');
    box.innerHTML = `<div class="crk-hero ${cls}"><small>A hacker with a powerful computer needs</small><div class="crk-big">${esc(humanTime(crackSeconds(a.bits, 1e10)))}</div><span class="badge ${cls}">${esc(a.label)}</span></div>
      <div class="meter"><span style="width:${a.pct}%;background:var(--${cls})"></span></div>
      <p class="hint">${a.len} characters · about ${Math.round(a.bits)} bits of guessing strength</p>
      <div class="chk-row">${checks}</div>
      ${tips ? `<div class="sub-title">How to make it stronger</div><ul class="tips">${tips}</ul>` : '<p class="notice ok-note">No obvious weak patterns found. Nice.</p>'}
      <div class="sub-title">Time to crack, by type of attack</div><div class="crk-table">${rows}</div>
      <p class="hint">An estimate for an average guess. Real attacks vary, and sites that limit attempts or use slow hashing are much safer. This check runs only on your device.</p>`;
  }

  function randInt(max) {
    const a = new Uint32Array(1), lim = Math.floor(0x100000000 / max) * max;
    let x; do { crypto.getRandomValues(a); x = a[0]; } while (x >= lim);
    return x % max;
  }
  const WORDS = ["able", "acid", "aged", "also", "area", "army", "away", "baby", "back", "ball", "band", "bank", "base", "bath", "bear", "beat", "bell", "belt", "bird", "blue", "boat", "body", "bold", "bone", "book", "boot", "born", "both", "bowl", "bulb", "burn", "cafe", "cake", "calm", "camp", "card", "care", "cart", "case", "cash", "cave", "chat", "chef", "chip", "city", "clay", "club", "coal", "coat", "code", "coin", "cold", "cook", "cool", "copy", "cord", "corn", "cost", "crew", "crop", "cube", "curl", "dark", "data", "dawn", "deal", "deer", "desk", "dial", "dice", "dish", "dive", "door", "dove", "down", "draw", "drum", "duck", "dust", "east", "easy", "edge", "face", "fact", "fair", "farm", "fast", "fern", "file", "film", "fire", "fish", "five", "flag", "flat", "flow", "foam", "fold", "food", "fork", "fort", "frog", "fuel", "full", "gain", "game", "gate", "gift", "glad", "glow", "goal", "gold", "golf", "good", "gram", "grid", "grow", "gulf", "hair", "half", "hall", "hand", "hawk", "heat", "hero", "hill", "home", "hope", "horn", "host", "huge", "hunt", "idea", "inch", "iron", "jade", "jazz", "join", "jump", "jury", "keen", "keep", "kind", "king", "kite", "lake", "lamp", "land", "lane", "lark", "leaf", "lens", "lime", "line", "lion", "list", "loop", "lord", "luck", "lunch", "maple", "mark", "mask", "mate", "meal", "melon", "mild", "mint", "moon", "moss", "near", "nest", "nice", "node", "note", "oak", "oasis", "ocean", "olive", "open", "orbit", "otter", "oval", "pace", "pack", "page", "palm", "park", "path", "pear", "pine", "plum", "pond", "pool", "port", "quiz", "rain", "ramp", "reed", "rice", "ring", "road", "rock", "roof", "root", "rose", "ruby", "sage", "sail", "salt", "sand", "seal", "seed", "shop", "silk", "snow", "soda", "song", "star", "stem", "tide", "tiger", "toad", "tree", "twin", "vast", "wave", "wind", "wolf", "yard", "zinc", "zone"];
  function generatePassphrase(n) {
    const w = []; for (let i = 0; i < n; i++) { const x = WORDS[randInt(WORDS.length)]; w.push(randInt(4) === 0 ? x[0].toUpperCase() + x.slice(1) : x); }
    return w.join('-') + '-' + (10 + randInt(90));
  }
  function generatePassword(len, o) {
    const sets = [];
    if (o.lower) sets.push(o.easy ? 'abcdefghijkmnopqrstuvwxyz' : 'abcdefghijklmnopqrstuvwxyz');
    if (o.upper) sets.push(o.easy ? 'ABCDEFGHJKLMNPQRSTUVWXYZ' : 'ABCDEFGHIJKLMNOPQRSTUVWXYZ');
    if (o.digits) sets.push(o.easy ? '23456789' : '0123456789');
    if (o.symbols) sets.push('!@#$%^&*()-_=+?');
    if (!sets.length) sets.push('abcdefghijkmnopqrstuvwxyz');
    const all = sets.join('');
    const out = sets.map(s => s[randInt(s.length)]);
    while (out.length < len) out.push(all[randInt(all.length)]);
    for (let i = out.length - 1; i > 0; i--) { const j = randInt(i + 1); [out[i], out[j]] = [out[j], out[i]]; }
    return out.slice(0, len).join('');
  }

  /* ---------------- 2-step codes (TOTP, RFC 6238) ---------------- */
  function base32Decode(str) {
    const A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    const clean = String(str || '').replace(/[\s=-]/g, '').toUpperCase();
    if (!clean) return null;
    let bits = ''; const out = [];
    for (const c of clean) { const v = A.indexOf(c); if (v < 0) return null; bits += v.toString(2).padStart(5, '0'); }
    for (let i = 0; i + 8 <= bits.length; i += 8) out.push(parseInt(bits.slice(i, i + 8), 2));
    return out.length ? new Uint8Array(out) : null;
  }
  async function totp(secret, t) {
    const key = base32Decode(secret); if (!key) return null;
    const counter = Math.floor((t || Date.now()) / 30000);
    const buf = new ArrayBuffer(8), dv = new DataView(buf);
    dv.setUint32(0, Math.floor(counter / 0x100000000)); dv.setUint32(4, counter >>> 0);
    const k = await crypto.subtle.importKey('raw', key, { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
    const h = new Uint8Array(await crypto.subtle.sign('HMAC', k, buf));
    const o = h[h.length - 1] & 15;
    const code = (((h[o] & 0x7f) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3]) % 1000000;
    return String(code).padStart(6, '0');
  }
  const totpCache = new Map();
  async function updateTotp() {
    const els = $$('[data-totp]'); if (!els.length) return;
    const slot = Math.floor(Date.now() / 30000), left = 30 - Math.floor((Date.now() / 1000) % 30);
    for (const el of els) {
      const sec = el.dataset.totp; let c = totpCache.get(sec);
      if (!c || c.slot !== slot) { c = { slot, code: await totp(sec) }; totpCache.set(sec, c); }
      el.textContent = c.code ? c.code.slice(0, 3) + ' ' + c.code.slice(3) : 'Invalid key';
    }
    $$('[data-totp-left]').forEach(e => { e.textContent = left + 's'; });
  }

  /* ---------------- Greeting + clock ---------------- */
  function tick() {
    const now = new Date(), h = now.getHours();
    const part = h < 5 ? 'Good night' : h < 12 ? 'Good morning' : h < 17 ? 'Good afternoon' : h < 21 ? 'Good evening' : 'Good night';
    const nm = prefs.name ? ', ' + prefs.name : '';
    $('#greetingText').textContent = `${part}${nm} ✨`;
    $('#lockGreeting').textContent = `${part}${nm}`;
    $('#dateText').textContent = now.toLocaleDateString('en-IN', { weekday: 'long', day: 'numeric', month: 'long', year: 'numeric' });
    $('#timeText').textContent = now.toLocaleTimeString('en-IN', { hour: 'numeric', minute: '2-digit', hour12: true }).toUpperCase();
  }

  /* ---------------- Themes (5 total: White, Blush, Matcha, Sky, Midnight) ---------------- */
  function applyTheme(t) {
    if (t === 'light') t = 'white';
    if (!THEMES.some(x => x[0] === t)) t = 'white';
    document.body.setAttribute('data-theme', t);
    prefs.theme = t; savePrefs();
    const meta = document.querySelector('meta[name="theme-color"]');
    const colors = { white: '#FFFFFF', blush: '#F9EEF2', matcha: '#F3F6EC', sky: '#EFF5FC', midnight: '#19152A' };
    if (meta) meta.setAttribute('content', colors[t] || '#FFFFFF');
    $$('.theme-dot').forEach(b => b.classList.toggle('active', b.dataset.theme === t));
  }
  function buildThemePop() {
    $('#themePop').innerHTML = THEMES.map(([id, name, bg]) =>
      `<button class="theme-dot" data-theme="${id}"><i style="background:${bg}"></i>${name}</button>`).join('');
  }

  /* ---------------- Screenshot Tracking ---------------- */
  // Browsers cannot see OS screenshots directly, so KeyNest records one when it can be detected:
  //  - PrintScreen / Win+Shift+S / Cmd+Shift+3-4-5 / Ctrl+P keyboard shortcuts
  //  - the Android app calling window.onKeyNestScreenshot() (Android 14+ ScreenCaptureCallback, or a blocked attempt)
  let lastShotAt = 0;
  function currentPageLabel() {
    // Topmost open dialog wins (that is what is visible on screen)
    const open = $$('.overlay').filter(o => !o.hidden);
    if (open.length) {
      const top = open[open.length - 1];
      const h = top.querySelector('.modal-head h3, h3');
      const name = h ? h.textContent.trim() : 'Dialog';
      return { page: name, detail: '' };
    }
    const tab = state.tab;
    let page = '', detail = '';
    if (tab === 'accounts') {
      const views = { all: 'All accounts', email: 'By email', emails: 'My Emails', apps: 'Mobile Apps' };
      page = 'Accounts › ' + (views[state.view] || 'All accounts');
      const find = (arr, id) => arr.find(x => x.id === id);
      if (state.view === 'emails' && state.openEmailId) { const e = find(state.emails, state.openEmailId); if (e) detail = e.email; }
      else if (state.view === 'apps' && state.openAppId) { const a = find(state.apps, state.openAppId); if (a) detail = a.name; }
      else if (state.openId) { const e = find(state.entries, state.openId); if (e) detail = e.name; }
    } else if (tab === 'info') {
      page = 'My info';
      const c = state.cards.find(x => x.id === state.openInfo);
      if (c) { try { detail = cardTitle(c); } catch (e) { /* ignore */ } }
    } else {
      page = 'Documents';
    }
    return { page, detail };
  }
  function recordScreenshot(method) {
    if (!state.unlocked || !state.key) return;          // only while the vault is open
    const now = Date.now();
    if (now - lastShotAt < 2000) return;                 // one shortcut can fire several key events
    lastShotAt = now;
    const { page, detail } = currentPageLabel();
    const parts = ['Page: ' + page];
    if (detail) parts.push('Item: ' + detail);
    if (method) parts.push('Detected via ' + method);
    addLog('screenshot', 'Screenshot taken', parts.join(' · '), true);
    toast('📸 Screenshot recorded in Activity log');
    if (!$('#activityOverlay').hidden) renderLogs();
  }
  window.onKeyNestScreenshot = () => recordScreenshot('Android');
  function bindSecurityExtras() {
    $('#logDlBtn').addEventListener('click', downloadActivityLog);
    $('#decoySetBtn').addEventListener('click', setDecoyPassword);
    $('#decoyRemoveBtn').addEventListener('click', removeDecoy);
  }
  function bindScreenshotWatch() {
    document.addEventListener('keyup', ev => {
      if (ev.key === 'PrintScreen') recordScreenshot('PrintScreen key');
    });
    document.addEventListener('keydown', ev => {
      const k = (ev.key || '').toLowerCase();
      if (ev.key === 'PrintScreen') recordScreenshot('PrintScreen key');
      else if (ev.metaKey && ev.shiftKey && ['3', '4', '5'].includes(ev.code ? ev.code.replace('Digit', '') : k)) recordScreenshot('Mac screenshot shortcut');
      else if (ev.metaKey && ev.shiftKey && k === 's') recordScreenshot('Windows Snipping shortcut');
      else if ((ev.ctrlKey || ev.metaKey) && k === 'p') recordScreenshot('Print / Save as PDF');
    }, true);
  }

  /* ---------------- Screenshot Block / Privacy Shield ---------------- */
  function syncScreenshotBlock() {
    const on = !!prefs.blockScreenshots;
    if (window.AndroidBridge) {
      try {
        if (typeof AndroidBridge.setScreenshotBlock === 'function') AndroidBridge.setScreenshotBlock(on);
        if (typeof AndroidBridge.setBlockScreenshots === 'function') AndroidBridge.setBlockScreenshots(on);
        if (typeof AndroidBridge.setSecureFlag === 'function') AndroidBridge.setSecureFlag(on);
      } catch (e) { /* ignore */ }
    }
    if (!on) show($('#privacyVeil'), false);
  }
  function updateScreenshotStatusText() {
    const el = $('#screenshotStatus'); if (!el) return;
    const hasBridge = !!(window.AndroidBridge && (typeof AndroidBridge.setScreenshotBlock === 'function' || typeof AndroidBridge.setBlockScreenshots === 'function' || typeof AndroidBridge.setSecureFlag === 'function'));
    if (hasBridge) el.textContent = prefs.blockScreenshots ? 'Android screenshot blocking is ON (FLAG_SECURE active).' : 'Android screenshot blocking is OFF.';
    else el.textContent = prefs.blockScreenshots ? 'Privacy shield is ON (switches on Android FLAG_SECURE inside the Android app, and blurs the screen on window blur in browsers).' : 'Screenshot blocking & privacy shield are OFF.';
  }

  /* ---------------- Select + "Others" helper ---------------- */
  function bindSelectOther(sel, inp, otherVal = '__other__') {
    if (!sel || !inp) return;
    const toggle = () => {
      const isOther = sel.value === otherVal;
      show(inp, isOther);
      if (isOther && document.activeElement === sel) inp.focus();
    };
    sel.addEventListener('change', toggle);
  }
  function setSelectOther(sel, inp, val, presets, otherVal = '__other__') {
    const v = val == null ? '' : String(val);
    if (v && presets.includes(v)) {
      sel.value = v; show(inp, false); inp.value = '';
    } else if (v) {
      sel.value = otherVal; show(inp, true); inp.value = v;
    } else {
      sel.value = presets[0] || otherVal; show(inp, sel.value === otherVal); inp.value = '';
    }
  }
  function readSelectOther(sel, inp, fallback, otherVal = '__other__') {
    if (sel.value === otherVal) return inp.value.trim() || fallback;
    return sel.value;
  }

  /* ---------------- Custom Heading + Data Editor (Sectioned Details) ---------------- */
  function csItemRow(lbl = '', val = '', sec = false) {
    return `<div class="cs-item">
      <div class="qa-line">
        <input class="cs-lbl" type="text" maxlength="40" placeholder="Field name (optional, e.g. PIN / ID)" value="${esc(lbl)}">
        <button type="button" class="icon-btn" data-csrm-item aria-label="Remove item">✕</button>
      </div>
      <div class="qa-line">
        <div class="pw-wrap"><input class="cs-val" type="${sec ? 'password' : 'text'}" maxlength="240" autocomplete="off" placeholder="Data / value" value="${esc(val)}"><button type="button" class="eye" data-roweye>${sec ? 'Show' : 'Hide'}</button></div>
        <label class="check tiny"><input type="checkbox" class="cs-sec" ${sec ? 'checked' : ''}><span>Secret</span></label>
      </div>
    </div>`;
  }
  function csBlockHtml(heading = '', items = [{ label: '', value: '', secret: false }]) {
    const rows = (items && items.length ? items : [{ label: '', value: '', secret: false }]).map(x => csItemRow(x.label, x.value, x.secret)).join('');
    return `<div class="cs-block">
      <div class="cs-head-row">
        <input class="cs-head" type="text" maxlength="50" placeholder="Heading (e.g. Recovery Details, Office ID)" value="${esc(heading)}">
        <button type="button" class="icon-btn" data-csrm-block aria-label="Remove heading">✕</button>
      </div>
      <div class="cs-items">${rows}</div>
      <button type="button" class="link-btn" data-csadd-item>+ Add data under this heading</button>
    </div>`;
  }
  function addCsBlock(containerEl) {
    containerEl.insertAdjacentHTML('beforeend', csBlockHtml('', [{ label: '', value: '', secret: false }]));
    const heads = $$('.cs-head', containerEl);
    if (heads.length) heads[heads.length - 1].focus();
  }
  function readCsBlocks(containerEl) {
    if (!containerEl) return [];
    return $$('.cs-block', containerEl).map(blk => {
      const heading = $('.cs-head', blk).value.trim();
      const items = $$('.cs-item', blk).map(it => ({
        label: $('.cs-lbl', it).value.trim(),
        value: $('.cs-val', it).value,
        secret: $('.cs-sec', it).checked
      })).filter(x => x.label || x.value);
      items.forEach(x => { if (!x.label) x.label = 'Detail'; });
      return { heading: heading || 'Additional details', items };
    }).filter(b => b.items.length > 0 || (b.heading && b.heading !== 'Additional details'));
  }
  function renderCsDetails(sections, ownerId, prefix = 'cs') {
    return (sections || []).map((sec, si) => {
      const rows = (sec.items || []).map((x, ii) => {
        const k = `${ownerId}:${prefix}_${si}_${ii}`;
        const shown = !x.secret || state.revealed.has(k);
        return `<div class="drow"><span class="k">${esc(x.label)}</span><span class="v">` +
          (x.secret && !shown ? '<span class="mono">••••••••</span>' : `<span>${esc(x.value)}</span>`) +
          (x.secret ? `<button class="mini" data-act="cs-reveal" data-id="${ownerId}" data-k="${k}">${shown ? 'Hide' : 'Show'}</button>` : '') +
          `<button class="mini" data-act="cs-copy" data-id="${ownerId}" data-si="${si}" data-ii="${ii}" data-prefix="${prefix}">Copy</button></span></div>`;
      }).join('');
      return `<div class="sub-title">${esc(sec.heading)}</div>${rows}`;
    }).join('');
  }
  function wireCsDelegates(rootEl) {
    rootEl.addEventListener('click', ev => {
      const eye = ev.target.closest('[data-roweye]');
      if (eye) { const inp = $('input', eye.parentElement); const hide = inp.type === 'password'; inp.type = hide ? 'text' : 'password'; eye.textContent = hide ? 'Hide' : 'Show'; return; }
      const rm = ev.target.closest('[data-rm]'); if (rm) { rm.closest('.qa-row, .cf-row').remove(); return; }
      const rmBlk = ev.target.closest('[data-csrm-block]'); if (rmBlk) { rmBlk.closest('.cs-block').remove(); return; }
      const rmIt = ev.target.closest('[data-csrm-item]'); if (rmIt) { rmIt.closest('.cs-item').remove(); return; }
      const addIt = ev.target.closest('[data-csadd-item]');
      if (addIt) {
        const list = $('.cs-items', addIt.closest('.cs-block'));
        list.insertAdjacentHTML('beforeend', csItemRow());
        const lbls = $$('.cs-lbl', list); if (lbls.length) lbls[lbls.length - 1].focus();
      }
    });
    rootEl.addEventListener('change', ev => {
      if (ev.target.classList.contains('cf-s') || ev.target.classList.contains('cs-sec')) {
        const row = ev.target.closest('.cf-row, .cs-item');
        const inp = $('.cf-v, .cs-val', row), eye = $('[data-roweye]', row);
        if (inp && eye) { inp.type = ev.target.checked ? 'password' : 'text'; eye.textContent = ev.target.checked ? 'Show' : 'Hide'; }
      }
    });
  }

  /* ---------------- Lock screen & Fingerprint Biometrics ---------------- */
  async function idbBioTx(mode, fn) {
    return idb().then(d => new Promise((res, rej) => {
      const t = d.transaction(BIO_STORE, mode); let req;
      try { req = fn(t.objectStore(BIO_STORE)); } catch (e) { rej(e); return; }
      t.oncomplete = () => res(req && 'result' in req ? req.result : undefined);
      t.onerror = () => rej(t.error); t.onabort = () => rej(t.error);
    }));
  }
  const bioGet = () => idbBioTx('readonly', s => s.get('bio')).catch(() => null);
  const bioPut = rec => idbBioTx('readwrite', s => s.put(rec));
  const bioDel = () => idbBioTx('readwrite', s => s.delete('bio')).catch(() => {});

  function hasAndroidBio() {
    return !!(window.AndroidBridge && (typeof AndroidBridge.authenticateBiometric === 'function' || typeof AndroidBridge.hasBiometric === 'function'));
  }
  async function checkWebAuthnAvailable() {
    if (!window.isSecureContext || !window.PublicKeyCredential || !PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable) return false;
    try { return await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable(); } catch (e) { return false; }
  }
  function runAndroidBiometric() {
    return new Promise((res, rej) => {
      if (typeof AndroidBridge.authenticateBiometric !== 'function') { rej(new Error('No biometric bridge')); return; }
      window.__keynestBioResolve = ok => { window.__keynestBioResolve = null; ok ? res(true) : rej(new Error('Biometric cancelled')); };
      try {
        const r = AndroidBridge.authenticateBiometric();
        if (r === true) { window.__keynestBioResolve = null; res(true); }
        else if (r === false) { window.__keynestBioResolve = null; rej(new Error('Biometric failed')); }
      } catch (e) { window.__keynestBioResolve = null; rej(e); }
    });
  }
  window.onKeyNestBiometricResult = ok => { if (typeof window.__keynestBioResolve === 'function') window.__keynestBioResolve(!!ok); };

  async function refreshBioUI() {
    const rec = await bioGet();
    const active = !!(prefs.bioEnabled && rec && hasVault());
    show($('#bioUnlockBtn'), active);
    const setupBtn = $('#bioSetupBtn'), st = $('#bioStatus');
    if (setupBtn && st) {
      if (prefs.bioEnabled && rec) {
        setupBtn.textContent = 'Disable Fingerprint Unlock';
        st.textContent = `Fingerprint unlock is ON (${rec.mode === 'android' ? 'Android Biometric' : 'Device Biometrics'}).`;
      } else {
        setupBtn.textContent = '👆 Enable Fingerprint Unlock';
        const androidOk = hasAndroidBio();
        const webOk = await checkWebAuthnAvailable();
        if (androidOk) st.textContent = 'Android fingerprint / biometric unlock is ready to enable.';
        else if (webOk) st.textContent = 'Device fingerprint / Windows Hello / Touch ID is ready to enable.';
        else if (!window.isSecureContext) st.textContent = 'Fingerprint unlock works on HTTPS, localhost, or the KeyNest Android app (file:// pages restrict WebAuthn).';
        else st.textContent = 'No built-in platform fingerprint sensor reported by this browser.';
      }
    }
  }
  async function setupOrToggleBiometric() {
    if (state.decoy) { toast('Fingerprint unlock is not available here'); return; }
    const rec = await bioGet();
    if (prefs.bioEnabled && rec) {
      prefs.bioEnabled = false; savePrefs(); await bioDel();
      addLog('settings', 'Fingerprint unlock disabled', '', true);
      await refreshBioUI(); toast('Fingerprint unlock disabled'); return;
    }
    const pw = await openPrompt({
      title: 'Enable Fingerprint Unlock',
      text: 'Enter your master password to bind fingerprint unlock to this device.',
      needPassword: true, okLabel: 'Verify & Enroll',
      validate: async v => { try { await decryptBlob(JSON.parse(localStorage.getItem(storeKey())), v); return null; } catch (e) { return 'That is not the right password.'; } }
    });
    if (!pw || pw === true) return;
    try {
      let mode = null, credId = null;
      if (hasAndroidBio()) {
        await runAndroidBiometric();
        mode = 'android';
      } else {
        const webOk = await checkWebAuthnAvailable();
        if (!webOk) {
          toast(!window.isSecureContext ? 'Fingerprint requires HTTPS, localhost, or Android app' : 'Biometric sensor unavailable in this browser');
          return;
        }
        const challenge = crypto.getRandomValues(new Uint8Array(32));
        const userId = crypto.getRandomValues(new Uint8Array(16));
        const cred = await navigator.credentials.create({
          publicKey: {
            challenge,
            rp: { name: 'KeyNest Vault', id: location.hostname || 'localhost' },
            user: { id: userId, name: prefs.name || 'keynest-user', displayName: prefs.name || 'KeyNest Owner' },
            pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
            authenticatorSelection: { authenticatorAttachment: 'platform', userVerification: 'required', residentKey: 'preferred' },
            timeout: 60000
          }
        });
        if (!cred) throw new Error('Cancelled');
        mode = 'webauthn';
        credId = b64e(cred.rawId);
      }
      const wrappingKey = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, wrappingKey, enc.encode(pw));
      await bioPut({ id: 'bio', mode, credId, wrappingKey, iv, ct });
      prefs.bioEnabled = true; savePrefs();
      addLog('settings', 'Fingerprint unlock enabled', mode === 'android' ? 'Android Biometric' : 'Device WebAuthn', true);
      await refreshBioUI(); toast('Fingerprint unlock enabled');
    } catch (e) {
      toast('Could not set up fingerprint unlock');
    }
  }
  async function updateBioSecretOnPwChange(newPw) {
    if (state.decoy) return;
    if (!prefs.bioEnabled) return;
    const rec = await bioGet();
    if (!rec || !rec.wrappingKey) { prefs.bioEnabled = false; savePrefs(); await bioDel(); return; }
    try {
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, rec.wrappingKey, enc.encode(newPw));
      rec.iv = iv; rec.ct = ct;
      await bioPut(rec);
    } catch (e) {
      prefs.bioEnabled = false; savePrefs(); await bioDel();
    }
  }
  async function unlockWithBiometric() {
    const err = $('#lockError'); err.textContent = '';
    const rec = await bioGet();
    if (!rec || !prefs.bioEnabled) { err.textContent = 'Fingerprint unlock is not configured.'; return; }
    const btn = $('#bioUnlockBtn'); btn.disabled = true; btn.textContent = 'Checking fingerprint…';
    try {
      if (rec.mode === 'android') {
        await runAndroidBiometric();
      } else {
        if (!window.isSecureContext || !window.PublicKeyCredential) throw new Error('WebAuthn unavailable');
        const challenge = crypto.getRandomValues(new Uint8Array(32));
        const assertion = await navigator.credentials.get({
          publicKey: {
            challenge,
            allowCredentials: rec.credId ? [{ type: 'public-key', id: b64d(rec.credId) }] : undefined,
            userVerification: 'required',
            timeout: 60000
          }
        });
        if (!assertion) throw new Error('Cancelled');
      }
      const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: rec.iv }, rec.wrappingKey, rec.ct);
      const pw = dec.decode(pt);
      const blob = JSON.parse(localStorage.getItem(V_KEY));
      const r = await decryptBlob(blob, pw);
      state.key = r.key; state.salt = r.salt; state.iter = r.iter;
      await initData(r.data);
      addLog('auth', 'Vault opened', 'Unlocked with fingerprint');
      consumeUnlockEvents();
      await persist();
      openApp(); announceUnlockNotice();
    } catch (e) {
      err.textContent = 'Fingerprint verification failed or cancelled. Enter master password.';
    } finally {
      btn.disabled = false; btn.textContent = '👆 Unlock with Fingerprint';
    }
  }

  /* ---------------- Lock & Panic Lock ---------------- */
  function showLock(msg) {
    state.unlocked = false;
    clearTimeout(idleTimer);
    show($('#privacyVeil'), false);
    show($('#app'), false); show($('#lockScreen'), true);
    const creating = !hasVault();
    show($('#nameRow'), creating); show($('#createExtra'), creating); show($('#restoreLink'), creating);
    $('#lockSub').textContent = creating ? 'Create a master password to start your vault.' : 'Enter your master password to open your vault.';
    $('#lockSubmit').textContent = creating ? 'Create vault' : 'Unlock';
    $('#masterLabel').textContent = creating ? 'Choose a master password' : 'Master password';
    $('#masterInput').value = ''; $('#masterConfirm').value = '';
    $('#masterInput').type = 'password'; $('#lockError').textContent = msg || '';
    $('#masterMeter').style.width = '0'; $('#masterHint').textContent = 'Use 8+ characters. A short sentence works well.';
    $('#nameInput').value = prefs.name || '';
    tick();
    refreshBioUI();
  }
  function clearDOMSensitive() {
    $$('.overlay').forEach(o => o.hidden = true);
    const tp = $('#themePop'); if (tp) tp.hidden = true;
    $('#searchInput').value = '';
    $('#list').innerHTML = ''; $('#emailView').innerHTML = ''; $('#infoList').innerHTML = '';
    $('#docList').innerHTML = ''; $('#infoAlert').innerHTML = '';
    $('#emailsList').innerHTML = ''; $('#appsList').innerHTML = '';
    $('#pinnedDock').innerHTML = ''; $('#docStorageDash').innerHTML = '';
    $('#emailsDash').innerHTML = ''; $('#appsDash').innerHTML = '';
    $('#logList').innerHTML = '';
  }
  function resetStateMemory() {
    state.key = null; state.salt = null; state.entries = []; state.revealed.clear();
    state.cards = []; state.docs = []; state.emails = []; state.apps = []; state.logs = [];
    state.dek = null; state.dekB64 = ''; state.tab = 'accounts';
    state.ifilter = 'all'; state.dfilter = 'all'; state.dtypeFilter = '';
    state.openInfo = null; state.infoEdit = null; docPending = []; releaseView();
    state.openId = null; state.q = ''; state.filter = 'all'; state.view = 'all';
    state.openEmailId = null; state.openAppId = null;
    state.decoy = false; state.unlockNotice = null; state.remindHidden = false;
    clearTimeout(clipTimer); totpCache.clear();
  }
  async function lock(msg, reason) {
    if (state.unlocked && state.key) {
      addLog('lock', reason || 'Vault locked', '');
      try { await persist(); } catch (e) { /* ignore */ }
    }
    resetStateMemory();
    clearDOMSensitive();
    showLock(msg);
  }
  async function panicLock() {
    // Immediately clear UI & clipboard on frame 0
    const wasUnlocked = state.unlocked && state.key;
    const keyRef = state.key, saltRef = state.salt, iterRef = state.iter;
    state.unlocked = false;
    state.revealed.clear();
    clearDOMSensitive();
    showLock('Panic lock activated. Clipboard cleared.');
    clearTimeout(clipTimer);
    try {
      if (window.AndroidBridge && typeof AndroidBridge.clearClipboard === 'function') AndroidBridge.clearClipboard();
    } catch (e) { /* ignore */ }
    writeClipboard('').catch(() => {});
    if (wasUnlocked && keyRef) {
      addLog('lock', 'Panic lock triggered', 'Vault locked instantly and clipboard cleared');
      try {
        const blob = await encryptVault(keyRef, saltRef, iterRef, {
          entries: state.entries, name: prefs.name || '', profile: state.cards, docs: state.docs,
          emails: state.emails, apps: state.apps, logs: state.logs.slice(0, MAX_LOGS),
          lastBackup: state.lastBackup || 0, dek: state.dekB64
        });
        localStorage.setItem(storeKey(), JSON.stringify(blob));
      } catch (e) { /* ignore */ }
    }
    resetStateMemory();
  }

  function openApp() {
    show($('#lockScreen'), false); show($('#app'), true);
    state.unlocked = true; fails = 0;
    $('#masterInput').value = ''; $('#masterConfirm').value = '';
    syncScreenshotBlock();
    setView('all'); renderAll(); resetIdle(); tick();
  }
  function resetIdle() {
    clearTimeout(idleTimer);
    if (!state.unlocked) return;
    idleTimer = setTimeout(() => lock('Locked after a period of inactivity.', 'Auto-locked (inactivity)'), (prefs.autolock || 5) * 60000);
  }

  /* ---------------- Failed-attempt log & Decoy vault ---------------- */
  // Wrong-password tries are stored (time only, never the password) in plain prefs because the vault is
  // still locked at that moment. They are folded into the encrypted Activity Log on the next real unlock.
  function recordUnlockEvent(kind) {
    if (!Array.isArray(prefs.unlockEvents)) prefs.unlockEvents = [];
    prefs.unlockEvents.push({ at: Date.now(), k: kind });
    if (prefs.unlockEvents.length > 50) prefs.unlockEvents = prefs.unlockEvents.slice(-50);
    savePrefs();
  }
  function consumeUnlockEvents() {
    const ev = Array.isArray(prefs.unlockEvents) ? prefs.unlockEvents : [];
    if (!ev.length) return;
    const f = ev.filter(x => x.k === 'f'), d = ev.filter(x => x.k === 'd');
    prefs.unlockEvents = []; savePrefs();
    state.unlockNotice = {
      fails: f.length, lastFail: f.length ? f[f.length - 1].at : 0,
      decoy: d.length, lastDecoy: d.length ? d[d.length - 1].at : 0
    };
    if (f.length) addLog('auth', 'Failed unlock attempts', `${f.length} wrong password attempt${f.length > 1 ? 's' : ''} since last successful unlock · latest ${fmtDateTime(state.unlockNotice.lastFail)}`);
    if (d.length) addLog('auth', 'Decoy vault was opened', `${d.length} time${d.length > 1 ? 's' : ''} · latest ${fmtDateTime(state.unlockNotice.lastDecoy)}`);
  }
  function announceUnlockNotice() {
    const n = state.unlockNotice; if (!n) return;
    if (n.fails) toast(`⚠️ ${n.fails} failed unlock attempt${n.fails > 1 ? 's' : ''} since your last login`);
    else if (n.decoy) toast('⚠️ The decoy vault was opened while you were away');
  }
  async function tryDecoyUnlock(pw) {
    const raw = localStorage.getItem(DECOY_KEY); if (!raw) return false;
    try {
      const r = await decryptBlob(JSON.parse(raw), pw);
      state.decoy = true;
      state.key = r.key; state.salt = r.salt; state.iter = r.iter;
      await initData(r.data);
      if (r.data.seed && !state.entries.length && !state.cards.length) await seedDecoy();
      recordUnlockEvent('d');
      addLog('auth', 'Vault opened', 'Unlocked with master password');
      await persist();
      openApp();
      return true;
    } catch (e) {
      state.decoy = false; state.key = null; state.salt = null;
      return false;
    }
  }
  async function seedDecoy() {
    await addSamples(true);
    [state.entries, state.cards, state.emails, state.apps].forEach(a => a.forEach(x => { delete x.sample; }));
    state.logs = [];
  }
  function refreshDecoyUI() {
    const box = $('#decoyBox'); if (!box) return;
    show(box, !state.decoy);
    const on = !!localStorage.getItem(DECOY_KEY);
    $('#decoyStatus').textContent = on
      ? 'Decoy vault is ON. Typing the decoy password on the lock screen opens a believable fake vault. Your real data stays hidden.'
      : 'Decoy vault is OFF. Set a second password that opens a harmless fake vault if someone forces you to unlock.';
    $('#decoySetBtn').textContent = on ? 'Change decoy password' : 'Set decoy password';
    show($('#decoyRemoveBtn'), on);
  }
  async function setDecoyPassword() {
    if (state.decoy) return;
    const hadOne = !!localStorage.getItem(DECOY_KEY);
    const ok = await confirmMasterPassword('Confirm master password', hadOne ? 'Changing the decoy password starts a fresh decoy vault. Enter your master password to continue.' : 'Enter your master password to set up a decoy vault.', 'Continue');
    if (!ok) return;
    const real = JSON.parse(localStorage.getItem(V_KEY));
    const pw = await openPrompt({
      title: 'Decoy password', text: 'Choose a DIFFERENT password. Typing it on the lock screen opens the decoy vault.',
      needPassword: true, okLabel: 'Create decoy vault',
      validate: async v => {
        if (v.length < 8 || strength(v).score < 2) return 'Use 8+ characters with some variety.';
        try { await decryptBlob(real, v); return 'The decoy password must be different from your master password.'; } catch (e) { return null; }
      }
    });
    if (!pw || pw === true) return;
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const key = await deriveKey(pw, salt, ITER);
    const blob = await encryptVault(key, salt, ITER, { entries: [], profile: [], docs: [], emails: [], apps: [], logs: [], lastBackup: 0, dek: '', seed: true });
    localStorage.setItem(DECOY_KEY, JSON.stringify(blob));
    addLog('settings', hadOne ? 'Decoy password changed' : 'Decoy vault enabled', '', true);
    refreshDecoyUI(); toast('Decoy vault ready');
  }
  async function removeDecoy() {
    if (state.decoy) return;
    const ok = await confirmMasterPassword('Remove decoy vault?', 'The decoy password and its fake data will be deleted. Enter your master password to confirm.', 'Remove');
    if (!ok) return;
    localStorage.removeItem(DECOY_KEY);
    addLog('settings', 'Decoy vault removed', '', true);
    refreshDecoyUI(); toast('Decoy vault removed');
  }

  async function onLockSubmit(e) {
    e.preventDefault();
    const err = $('#lockError'); err.textContent = '';
    const pw = $('#masterInput').value;
    const creating = !hasVault();
    const btn = $('#lockSubmit');
    if (Date.now() < blockedUntil) { err.textContent = `Too many tries. Wait ${Math.ceil((blockedUntil - Date.now()) / 1000)}s.`; return; }
    if (!pw) { err.textContent = 'Enter your master password.'; return; }
    if (!(window.crypto && crypto.subtle)) { err.textContent = 'Secure storage is not available in this browser.'; return; }
    const label = btn.textContent; btn.disabled = true; btn.textContent = creating ? 'Creating…' : 'Unlocking…';
    try {
      if (creating) {
        if (pw.length < 8) { err.textContent = 'Use at least 8 characters.'; return; }
        if (strength(pw).score < 2) { err.textContent = 'That password is too easy to guess. Make it longer or add variety.'; return; }
        if (pw !== $('#masterConfirm').value) { err.textContent = 'The two passwords do not match.'; return; }
        prefs.name = $('#nameInput').value.trim(); savePrefs();
        state.salt = crypto.getRandomValues(new Uint8Array(16)); state.iter = ITER;
        state.key = await deriveKey(pw, state.salt, state.iter); await initData({});
        addLog('auth', 'Vault created', 'New vault initialized');
        await persist(); openApp(); toast('Vault created. Add your first account.');
      } else {
        const blob = JSON.parse(localStorage.getItem(V_KEY));
        try {
          const r = await decryptBlob(blob, pw);
          state.key = r.key; state.salt = r.salt; state.iter = r.iter; await initData(r.data);
          if (r.data.name && !prefs.name) { prefs.name = r.data.name; savePrefs(); }
          addLog('auth', 'Vault opened', 'Unlocked with master password');
          consumeUnlockEvents();
          await persist();
          openApp(); announceUnlockNotice();
        } catch (ex) {
          if (await tryDecoyUnlock(pw)) return;
          recordUnlockEvent('f');
          fails++;
          if (fails >= 5) { blockedUntil = Date.now() + 30000; fails = 0; err.textContent = 'Too many wrong tries. Wait 30 seconds.'; }
          else err.textContent = 'That is not the right password.';
        }
      }
    } finally { btn.disabled = false; btn.textContent = label; }
  }

  /* ---------------- Smart Search Engine ---------------- */
  function fuzzyTokenMatch(text, tok) {
    if (!tok) return true;
    if (text.includes(tok)) return true;
    if (tok.length < 4) return false;
    // Allow 1-character edit/subsequence typo on words
    const words = text.split(/[^a-z0-9@.+-]+/).filter(Boolean);
    for (const w of words) {
      if (Math.abs(w.length - tok.length) > 1 || w.length < 3) continue;
      let i = 0, j = 0, edits = 0;
      while (i < w.length && j < tok.length) {
        if (w[i] === tok[j]) { i++; j++; }
        else {
          edits++; if (edits > 1) break;
          if (w.length > tok.length) i++;
          else if (tok.length > w.length) j++;
          else { i++; j++; }
        }
      }
      edits += (w.length - i) + (tok.length - j);
      if (edits <= 1) return true;
    }
    return false;
  }
  function smartMatch(query, meta) {
    // meta: { catText, customText, dateText, allText, typeText, emailText }
    const q = (query || '').trim().toLowerCase();
    if (state.searchMode === 'category' && state.smartCat) {
      if (!meta.catText.toLowerCase().includes(state.smartCat.toLowerCase())) return false;
    }
    if (state.searchMode === 'custom' && state.smartCustom) {
      if (!meta.customText.toLowerCase().includes(state.smartCustom.toLowerCase())) return false;
    }
    if (state.searchMode === 'date' && state.smartDate) {
      if (!meta.dateText.toLowerCase().includes(state.smartDate.toLowerCase())) return false;
    }
    if (!q) return true;
    const tokens = q.split(/\s+/).filter(Boolean);
    const scopeText = (state.searchMode === 'category' ? meta.catText + ' ' + meta.allText
      : state.searchMode === 'custom' ? meta.customText
      : state.searchMode === 'date' ? meta.dateText
      : meta.allText).toLowerCase();
    return tokens.every(tok => {
      const m = /^(cat|category|custom|date|type|email):(.+)$/.exec(tok);
      if (m) {
        const k = m[1], v = m[2];
        if (k === 'cat' || k === 'category') return meta.catText.toLowerCase().includes(v);
        if (k === 'custom') return meta.customText.toLowerCase().includes(v);
        if (k === 'date') return meta.dateText.toLowerCase().includes(v);
        if (k === 'type') return (meta.typeText || '').toLowerCase().includes(v);
        if (k === 'email') return (meta.emailText || meta.allText).toLowerCase().includes(v);
      }
      return fuzzyTokenMatch(scopeText, tok);
    });
  }
  function collectCustomSearchText(item) {
    const parts = [];
    (item.custom || []).forEach(x => { parts.push(x.label); if (!x.secret && x.value) parts.push(x.value); });
    (item.customSections || []).forEach(sec => {
      parts.push(sec.heading);
      (sec.items || []).forEach(x => { parts.push(x.label); if (!x.secret && x.value) parts.push(x.value); });
    });
    return parts.join(' ');
  }
  function collectDateSearchText(item) {
    return [item.userDate || '', item.userDate ? fmtISO(item.userDate) : '', item.created ? fmtDateTime(item.created) : '', item.created ? isoDay(item.created) : ''].join(' ');
  }
  function renderSmartBar() {
    const bar = $('#smartBar');
    if (state.searchMode === 'all') { show(bar, false); bar.dataset.modeKey = ''; return; }
    show(bar, true);
    const modeKey = `${state.searchMode}|${state.tab}|${state.view}|${state.entries.length}|${state.cards.length}|${state.emails.length}|${state.apps.length}|${state.docs.length}`;
    if (bar.dataset.modeKey === modeKey) {
      if (state.searchMode === 'custom') {
        $$('[data-scustom]', bar).forEach(b => b.classList.toggle('active', b.dataset.scustom === state.smartCustom));
        const clr = $('#smartCustomClr', bar); if (clr) show(clr, !!state.smartCustom);
        const inp = $('#smartCustomInp', bar); if (inp && inp.value !== state.smartCustom && document.activeElement !== inp) inp.value = state.smartCustom;
      } else if (state.searchMode === 'date') {
        const clr = $('#smartDateClr', bar); if (clr) show(clr, !!state.smartDate);
        const inp = $('#smartDateInp', bar); if (inp && inp.value !== state.smartDate && document.activeElement !== inp) inp.value = state.smartDate;
      }
      return;
    }
    bar.dataset.modeKey = modeKey;
    if (state.searchMode === 'category') {
      let cats = [];
      if (state.tab === 'accounts' && (state.view === 'all' || state.view === 'email')) {
        cats = CATS.map(c => c[2]).concat(state.entries.map(e => e.customCategory).filter(Boolean));
      } else if (state.tab === 'accounts' && state.view === 'emails') {
        cats = EMAIL_PURPOSES.concat(state.emails.map(e => e.purposeCustom).filter(Boolean));
      } else if (state.tab === 'accounts' && state.view === 'apps') {
        cats = APP_CATS.concat(state.apps.map(a => a.categoryCustom).filter(Boolean));
      } else if (state.tab === 'info') {
        cats = GROUPS.map(g => g[2]);
      } else {
        cats = DCATS.map(c => c[2]).concat(state.docs.map(d => d.customCat).filter(Boolean));
      }
      const uniq = [...new Set(cats.filter(Boolean))];
      bar.innerHTML = `<div class="smart-bar-row"><label>Category filter:</label>
        <select id="smartCatSel"><option value="">All categories</option>${uniq.map(c => `<option${state.smartCat === c ? ' selected' : ''}>${esc(c)}</option>`).join('')}</select>
        <span class="tiny muted">Or type <code>cat:keyword</code> in search</span></div>`;
    } else if (state.searchMode === 'custom') {
      const headings = new Set();
      const grab = list => (list || []).forEach(it => {
        (it.custom || []).forEach(x => { if (x.label) headings.add(x.label); });
        (it.customSections || []).forEach(s => { if (s.heading) headings.add(s.heading); (s.items || []).forEach(x => { if (x.label) headings.add(x.label); }); });
      });
      grab(state.entries); grab(state.cards); grab(state.emails); grab(state.apps); grab(state.docs);
      const chips = [...headings].slice(0, 14).map(h =>
        `<button type="button" class="chip${state.smartCustom === h ? ' active' : ''}" data-scustom="${esc(h)}">${esc(h)}</button>`).join('');
      bar.innerHTML = `<div class="smart-bar-row"><label>Custom heading / field:</label>
        <input type="text" id="smartCustomInp" value="${esc(state.smartCustom)}" placeholder="Filter by custom heading or value…">
        <button type="button" class="mini" id="smartCustomClr"${state.smartCustom ? '' : ' hidden'}>Clear</button></div>
        ${chips ? `<div class="chips">${chips}</div>` : '<span class="tiny muted">Add custom headings or fields to items to filter them here.</span>'}`;
    } else if (state.searchMode === 'date') {
      bar.innerHTML = `<div class="smart-bar-row"><label>Filter by date / year:</label>
        <input type="text" id="smartDateInp" value="${esc(state.smartDate)}" placeholder="e.g. 2026-11 or 2024 or Nov">
        <input type="date" id="smartDatePick" value="${/^\d{4}-\d{2}-\d{2}$/.test(state.smartDate) ? state.smartDate : ''}">
        <button type="button" class="mini" id="smartDateClr"${state.smartDate ? '' : ' hidden'}>Clear</button></div>`;
    }
  }

  /* ---------------- Health + filters (Accounts) ---------------- */
  function accountCatLabel(e) {
    if (e.category === 'other' && e.customCategory) return e.customCategory;
    const c = CATS.find(x => x[0] === e.category);
    return c ? c[2] : (e.category || 'Others');
  }
  function accountMethodLabel(e) {
    return (e.method === 'Others' || e.method === 'Other') && e.customMethod ? e.customMethod : (e.method || 'Email + password');
  }
  // Banking / email accounts are higher risk, so they are flagged sooner (90 days) than the rest (180 days).
  const pwMaxAgeDays = e => (e.category === 'finance' || /mail|outlook|yahoo|proton|icloud|bank|upi/i.test(e.name || '')) ? 90 : 180;
  function reuseGroups() {
    const m = new Map();
    state.entries.forEach(e => { if (e.password) { if (!m.has(e.password)) m.set(e.password, []); m.get(e.password).push(e); } });
    return [...m.values()].filter(g => g.length > 1);
  }
  function computeHealth() {
    const counts = new Map(), now = Date.now();
    state.entries.forEach(e => { if (e.password) counts.set(e.password, (counts.get(e.password) || 0) + 1); });
    health = new Map(state.entries.map(e => {
      const has = !!e.password;
      return [e.id, {
        weak: has && strength(e.password).score < 2,
        reused: has && counts.get(e.password) > 1,
        old: has && (now - (e.pwChanged || e.created || now)) > pwMaxAgeDays(e) * 86400000
      }];
    }));
  }
  const needsAttention = e => { const h = health.get(e.id); return h && (h.weak || h.reused || h.old); };
  function visibleEntries() {
    return state.entries.filter(e => {
      if (state.filter === 'fav' && !e.fav) return false;
      if (state.filter === 'pin' && !e.pinned) return false;
      if (state.filter === 'attention' && !needsAttention(e)) return false;
      if (CATS.some(c => c[0] === state.filter) && e.category !== state.filter) return false;
      const cat = accountCatLabel(e);
      const customText = [collectCustomSearchText(e), ...(e.qa || []).map(x => x.q)].join(' ');
      const dateText = collectDateSearchText(e);
      const allText = [e.name, e.fullName, cat, accountMethodLabel(e), e.username, e.email, e.url, e.notes, e.phone, e.recovery, customText, dateText].join(' ');
      return smartMatch(state.q, { catText: cat, customText, dateText, allText, emailText: [e.email, e.recovery].join(' ') });
    }).sort((a, b) => {
      const f = (b.fav ? 1 : 0) - (a.fav ? 1 : 0);
      if (state.sort === 'most') return (b.useCount || 0) - (a.useCount || 0) || f || a.name.localeCompare(b.name);
      if (state.sort === 'updated') return f || (b.updated || 0) - (a.updated || 0);
      if (state.sort === 'created') return f || (b.created || 0) - (a.created || 0);
      return f || a.name.localeCompare(b.name);
    });
  }

  /* ---------------- Rendering ---------------- */
  function avatarStyle(name) {
    let h = 0; for (const ch of String(name || 'K')) h = (h * 31 + ch.charCodeAt(0)) % 360;
    return `background:hsl(${h} 65% 90%);color:hsl(${h} 50% 28%)`;
  }
  const shortMethod = m => ({ 'Email + password': 'Email', 'Username + password': 'User ID', 'Phone + OTP': 'OTP' }[m] || m);

  function renderAll() {
    computeHealth(); renderSummary(); renderBackupReminder(); renderSecurityReminders(); renderPinnedDock(); renderSmartBar(); renderChips(); applyTabChrome();
    if (state.tab === 'info') { renderInfo(); return; }
    if (state.tab === 'docs') { renderDocs(); return; }
    show($('#infoList'), false); show($('#docList'), false); show($('#infoAlert'), false); show($('#docStorageDash'), false);
    if (state.view === 'emails') { renderMyEmails(); return; }
    if (state.view === 'apps') { renderMobileApps(); return; }
    show($('#emailsDash'), false); show($('#emailsList'), false); show($('#appsDash'), false); show($('#appsList'), false);
    const list = visibleEntries();
    const none = list.length === 0;
    show($('#list'), state.view === 'all' && !none);
    show($('#emailView'), state.view === 'email' && !none);
    show($('#empty'), none);
    if (none) {
      const hasAny = state.entries.length > 0;
      setEmpty(hasAny, '🪺', 'Your nest is empty', 'Add the first account: the app name, the email you signed up with, and its password.', 'Add your first account', true);
    } else if (state.view === 'all') renderList(list); else renderEmailView(list);
    const allEmails = [...new Set([...state.entries.map(e => e.email), ...state.emails.map(e => e.email)].filter(Boolean))];
    $('#emailList').innerHTML = allEmails.map(m => `<option value="${esc(m)}">`).join('');
    updateTotp();
  }

  function renderSecurityReminders() {
    const bar = $('#secRemind'); if (!bar) return;
    const rows = [];
    const n = state.unlockNotice;
    if (n && n.fails) rows.push(`<div class="sr-row bad"><span>🚨 <b>${n.fails} failed unlock attempt${n.fails > 1 ? 's' : ''}</b> since your last login. Latest: ${esc(fmtDateTime(n.lastFail))}.</span><button type="button" class="mini" data-sr="ack">Got it</button></div>`);
    if (n && n.decoy) rows.push(`<div class="sr-row bad"><span>🎭 The <b>decoy vault was opened ${n.decoy} time${n.decoy > 1 ? 's' : ''}</b>. Latest: ${esc(fmtDateTime(n.lastDecoy))}.</span><button type="button" class="mini" data-sr="ack">Got it</button></div>`);
    const old = state.entries.filter(e => (health.get(e.id) || {}).old);
    if (old.length) {
      const names = old.slice(0, 3).map(e => esc(e.name)).join(', ') + (old.length > 3 ? ` +${old.length - 3} more` : '');
      rows.push(`<div class="sr-row warn"><span>⏰ <b>${old.length} password${old.length > 1 ? 's are' : ' is'} due for a change:</b> ${names}. <small>(banking &amp; email: 3 months, others: 6 months)</small></span><button type="button" class="mini" data-sr="report">Review</button></div>`);
    }
    const dup = reuseGroups();
    if (dup.length) {
      const txt = dup.slice(0, 2).map(g => g.slice(0, 3).map(e => esc(e.name)).join(' = ')).join(' · ') + (dup.length > 2 ? ` +${dup.length - 2} more` : '');
      rows.push(`<div class="sr-row warn"><span>🔁 <b>Same password reused:</b> ${txt}.</span><button type="button" class="mini" data-sr="report">Review</button></div>`);
    }
    const on = rows.length && state.tab === 'accounts' && !state.remindHidden;
    show(bar, !!on);
    bar.innerHTML = on ? rows.join('') + '<button type="button" class="mini ghost sr-hide" data-sr="hide">Hide for now</button>' : '';
  }
  function renderBackupReminder() {
    const bar = $('#backupRemind');
    const totalItems = state.entries.length + state.cards.length + state.docs.length + state.emails.length + state.apps.length;
    const stale = totalItems >= 3 && (!state.lastBackup || (Date.now() - state.lastBackup) > 30 * 86400000);
    show(bar, stale && state.tab === 'accounts');
    if (stale) {
      bar.innerHTML = `<span>🛡️ <b>Backup reminder:</b> ${state.lastBackup ? 'Last backup was over 30 days ago.' : 'You haven\'t exported an encrypted backup yet.'}</span>
        <button type="button" class="mini primary" id="remindBackupBtn">Export backup</button>`;
    }
  }

  function renderSummary() {
    const b = $('#attentionBtn');
    if (state.tab === 'accounts') {
      setLabels('Accounts', 'Emails', 'Mobile Apps', 'Security');
      const withPw = state.entries.filter(e => e.password);
      const good = withPw.filter(e => !needsAttention(e)).length;
      const emailSet = new Set([
        ...state.entries.map(e => (e.email || '').toLowerCase()),
        ...state.emails.map(e => (e.email || '').toLowerCase())
      ].filter(Boolean));
      $('#statAccounts').textContent = state.entries.length;
      $('#statEmails').textContent = emailSet.size;
      $('#statApps').textContent = state.apps.length;
      $('#statScore').textContent = (withPw.length ? Math.round(good / withPw.length * 100) : 100) + '%';
      const n = state.entries.filter(needsAttention).length;
      show(b, state.entries.length > 0);
      b.classList.toggle('ok', n === 0);
      b.textContent = n > 0 ? `⚠ ${n} ${n === 1 ? 'account needs' : 'accounts need'} attention. Open security report` : '✓ Looking good. Open security report';
    } else if (state.tab === 'info') {
      show(b, false);
      let filled = 0, total = 0;
      state.cards.forEach(c => { const t = TPLS[c.tpl]; if (!t) return; t.fields.forEach(fd => { if (fd.h) return; total++; if (c.f[fd.k]) filled++; }); });
      setLabels('Cards', 'Fields saved', 'Pinned', 'Filled in');
      $('#statAccounts').textContent = state.cards.length;
      $('#statEmails').textContent = filled + state.cards.reduce((s, c) => s + (c.custom || []).length + (c.customSections || []).reduce((ss, x) => ss + x.items.length, 0), 0);
      $('#statApps').textContent = state.cards.filter(c => c.pinned || c.fav).length;
      $('#statScore').textContent = (total ? Math.round(filled / total * 100) : 0) + '%';
    } else {
      show(b, false);
      const used = state.docs.reduce((s, d) => s + (d.size || 0), 0);
      const quota = (prefs.docQuotaMB || 250) * 1048576;
      setLabels('Documents', 'Space used', 'Remaining', 'Categories');
      $('#statAccounts').textContent = state.docs.length;
      $('#statEmails').textContent = fmtSize(used);
      $('#statApps').textContent = fmtSize(Math.max(0, quota - used));
      $('#statScore').textContent = new Set(state.docs.map(d => docCategoryLabel(d))).size;
    }
  }
  function setLabels(a, b, c, d) {
    $('#statL1').textContent = a; $('#statL2').textContent = b; $('#statL3').textContent = c; $('#statL4').textContent = d;
  }

  function renderChips() {
    if (state.tab === 'info' || state.tab === 'docs') { renderOtherChips(); return; }
    if (state.view === 'emails' || state.view === 'apps') { $('#chips').innerHTML = ''; return; }
    const anyAttention = state.entries.some(needsAttention);
    if (state.filter === 'attention' && !anyAttention) state.filter = 'all';
    const chips = [['all', 'All'], ['pin', '📌 Pinned'], ['fav', '★ Favorites'], ...CATS.map(c => [c[0], `${c[1]} ${c[2]}`])];
    if (anyAttention) chips.push(['attention', '⚠ Attention']);
    $('#chips').innerHTML = chips.map(([id, label]) =>
      `<button class="chip${state.filter === id ? ' active' : ''}" data-filter="${id}">${esc(label)}</button>`).join('');
  }

  function cardHtml(e) {
    const h = health.get(e.id) || {};
    const open = state.openId === e.id;
    const rev = k => state.revealed.has(e.id + ':' + k);
    const sub = e.email || e.username || e.url || '';
    const cat = CATS.find(c => c[0] === e.category);
    const catName = accountCatLabel(e);
    const methodLabel = accountMethodLabel(e);
    let badges = `<span class="badge">${esc(shortMethod(methodLabel))}</span>`;
    if (e.pinned) badges += '<span class="badge pin">📌 Pinned</span>';
    if (e.twofa || e.totp) badges += '<span class="badge ok">2FA</span>';
    if (h.weak) badges += '<span class="badge bad">Weak</span>';
    else if (h.reused) badges += '<span class="badge warn">Reused</span>';
    else if (h.old) badges += '<span class="badge warn">Old</span>';

    const row = (k, v) => v ? `<div class="drow"><span class="k">${k}</span><span class="v">${v}</span></div>` : '';
    const btn = (act, txt, extra = '') => `<button class="mini" data-act="${act}" data-id="${e.id}" ${extra}>${txt}</button>`;

    // Quick copy for ID-like custom fields on collapsed card
    const idCustomBtns = (e.custom || []).filter(x => x.value && (/id|code|roll|acc|key|num|pin/i.test(x.label) || !x.secret)).slice(0, 2)
      .map(x => `<button class="mini" data-act="copy-cf" data-id="${e.id}" data-i="${(e.custom || []).indexOf(x)}">Copy ${esc(x.label)}</button>`).join('');

    let details = '';
    if (open) {
      const st = e.password ? strength(e.password) : null;
      const qa = (e.qa || []).map((x, i) => `<div class="qa-item"><div class="q">${esc(x.q || 'Question')}</div>
          <div class="a"><span class="mono">${rev('qa' + i) ? esc(x.a) : '••••••••'}</span>${btn('reveal-qa', rev('qa' + i) ? 'Hide' : 'Show', `data-i="${i}"`)}${btn('copy-qa', 'Copy', `data-i="${i}"`)}</div></div>`).join('');
      const cf = (e.custom || []).map((x, i) => row(esc(x.label), (x.secret && !rev('cf' + i) ? '<span class="mono">••••••••</span>' : esc(x.value)) +
          (x.secret ? btn('reveal-cf', rev('cf' + i) ? 'Hide' : 'Show', `data-i="${i}"`) : '') + btn('copy-cf', 'Copy', `data-i="${i}"`))).join('');
      const cs = renderCsDetails(e.customSections, e.id, 'acs');
      const hist = (e.history || []).map((x, i) => row('Old password · ' + fmtDate(x.at), `<span class="mono">${rev('h' + i) ? esc(x.pw) : '••••••••'}</span>` + btn('reveal-old', rev('h' + i) ? 'Hide' : 'Show', `data-i="${i}"`) + btn('copy-old', 'Copy', `data-i="${i}"`))).join('');
      details = `<div class="details">
        ${row('Added to list', esc(fmtDateTime(e.created)))}
        ${e.userDate ? row('Account created on (you)', esc(fmtISO(e.userDate))) : ''}
        ${row('Name', e.fullName ? esc(e.fullName) + btn('copy-fullname', 'Copy') : '')}
        ${row('Username / ID', e.username ? esc(e.username) + btn('copy-user', 'Copy') : '')}
        ${row('Email', e.email ? esc(e.email) + btn('copy-email', 'Copy') : '')}
        ${row('Phone', e.phone ? esc(e.phone) + btn('copy-phone', 'Copy') : '')}
        ${row('Logs in with', esc(methodLabel))}
        ${e.password ? row('Password', `<span class="mono">${rev('pw') ? esc(e.password) : '••••••••••'}</span>` + btn('reveal', rev('pw') ? 'Hide' : 'Show') + btn('copy-pass', 'Copy')) : ''}
        ${st ? row('Strength', esc(st.label)) : ''}
        ${st ? row('Time to hack', esc(hackTime(e.password))) : ''}
        ${e.totp ? row('2-step code', `<span class="mono totp" data-totp="${esc(e.totp)}">------</span><span class="totp-left" data-totp-left></span>` + btn('copy-totp', 'Copy')) : ''}
        ${row('Recovery email', e.recovery ? esc(e.recovery) + btn('copy-rec', 'Copy') : '')}
        ${row('Date of birth used', e.dob ? esc(e.dob) + btn('copy-dob', 'Copy') : '')}
        ${row('2-step', e.twofa || e.totp ? 'On' : 'Off')}
        ${row('Category', (cat ? cat[1] + ' ' : '') + esc(catName))}
        ${row('Website', e.url ? esc(e.url) + btn('copy-url', 'Copy') : '')}
        ${qa ? `<div class="sub-title">Security questions</div>${qa}` : ''}
        ${cs}
        ${cf ? `<div class="sub-title">More fields</div>${cf}` : ''}
        ${hist ? `<div class="sub-title">Password history</div>${hist}` : ''}
        ${e.notes ? `<div class="notes"><span class="notes-text">${esc(e.notes)}</span>${btn('copy-notes', 'Copy')}</div>` : ''}
        ${row('Last changed', esc(fmtDateTime(e.updated)))}
      </div>`;
    }
    return `<article class="card glass" data-id="${e.id}">
      <div class="card-added"><span>Added: <b>${esc(fmtDateTime(e.created))}</b></span>${e.userDate ? `<span>Created: <b>${esc(fmtISO(e.userDate))}</b></span>` : ''}</div>
      <div class="card-main" data-act="toggle" data-id="${e.id}">
        <div class="avatar" style="${avatarStyle(e.name)}">${esc(e.name.trim().charAt(0).toUpperCase() || '?')}</div>
        <div class="card-info"><h3>${e.fav ? '★ ' : ''}${esc(e.name)}</h3><p>${esc(sub) || '&nbsp;'}</p></div>
        <div class="badges">${badges}</div>
      </div>
      <div class="card-actions">
        ${e.password ? `<button class="mini primary" data-act="copy-pass" data-id="${e.id}">Copy password</button>` : ''}
        ${e.email ? btn('copy-email', 'Copy email') : ''}
        ${e.fullName ? btn('copy-fullname', 'Copy name') : ''}
        ${e.username ? btn('copy-user', 'Copy username') : ''}
        ${e.phone && !e.username ? btn('copy-phone', 'Copy phone') : ''}
        ${idCustomBtns}
        <button class="mini${e.pinned ? ' active-pin' : ''}" data-act="pin" data-id="${e.id}">${e.pinned ? '📌 Pinned' : 'Pin'}</button>
        ${btn('download', '⬇️ Download')}
        ${btn('edit', 'Edit')}
      </div>
      ${details}
    </article>`;
  }
  function renderList(list) { $('#list').innerHTML = list.map(cardHtml).join(''); }

  function renderEmailView(list) {
    const groups = new Map();
    list.forEach(e => {
      const k = (e.email || '').trim().toLowerCase() || '__none';
      if (!groups.has(k)) groups.set(k, { label: e.email || '', items: [] });
      groups.get(k).items.push(e);
    });
    const arr = [...groups.entries()].sort((a, b) => (a[0] === '__none') - (b[0] === '__none') || b[1].items.length - a[1].items.length || a[0].localeCompare(b[0]));
    $('#emailView').innerHTML = arr.map(([k, g]) => {
      const savedEm = k !== '__none' ? state.emails.find(x => (x.email || '').toLowerCase() === k) : null;
      return `<article class="egroup glass">
        <div class="egroup-head">
          <div><h3>${k === '__none' ? 'No email saved' : esc(g.label)}</h3>
          <span>${g.items.length} ${g.items.length === 1 ? 'account' : 'accounts'}${savedEm ? ' · Purpose: ' + esc(emailPurposeLabel(savedEm)) : ''}</span></div>
          <div class="ibtns">
            ${savedEm && savedEm.password ? `<button class="mini" data-act="copy-em-pass" data-id="${savedEm.id}">Copy pass</button>` : ''}
            ${k === '__none' ? '' : `<button class="mini" data-act="copy-egroup" data-email="${esc(g.label)}">Copy</button>`}
          </div>
        </div>
        <div class="apps">${g.items.sort((a, b) => a.name.localeCompare(b.name)).map(e =>
      `<button class="app-pill" data-act="open-from-email" data-id="${e.id}">${esc(e.name)} <small>${esc(shortMethod(accountMethodLabel(e)))}</small></button>`).join('')}</div>
      </article>`;
    }).join('');
  }

  /* ---------------- My Emails View (Count + Email + Password + Purpose) ---------------- */
  function emailPurposeLabel(em) {
    return em.purpose === 'Others' && em.purposeCustom ? em.purposeCustom : (em.purpose || 'Personal');
  }
  function visibleEmails() {
    return state.emails.filter(em => {
      const pur = emailPurposeLabel(em);
      const customText = collectCustomSearchText(em);
      const dateText = collectDateSearchText(em);
      const allText = [em.email, pur, em.notes, customText, dateText].join(' ');
      return smartMatch(state.q, { catText: pur, customText, dateText, allText, emailText: em.email });
    }).sort((a, b) => (b.pinned ? 1 : 0) - (a.pinned ? 1 : 0) || a.email.localeCompare(b.email));
  }
  function renderMyEmails() {
    show($('#list'), false); show($('#emailView'), false); show($('#appsDash'), false); show($('#appsList'), false);
    const dash = $('#emailsDash'), box = $('#emailsList');
    show(dash, true);
    const savedLow = new Set(state.emails.map(x => (x.email || '').trim().toLowerCase()));
    const discovered = [...new Set(state.entries.map(e => (e.email || '').trim()).filter(m => m && !savedLow.has(m.toLowerCase())))];
    const totalUnique = state.emails.length + discovered.length;

    dash.innerHTML = `<div class="storage-top">
        <h3>📧 My Emails (${state.emails.length} saved · ${totalUnique} total across vault)</h3>
        <button type="button" class="btn primary" id="emQuickOpen">+ Add email</button>
      </div>
      <p class="muted small">Store each email address with its password and purpose (e.g. Banking, College, Shopping, Work).</p>
      ${discovered.length ? `<div class="most-used-strip"><span class="tiny muted">Found in your Accounts (tap to save password &amp; purpose):</span>${discovered.slice(0, 8).map(m => `<button type="button" class="app-pill" data-em-discover="${esc(m)}">+ ${esc(m)}</button>`).join('')}</div>` : ''}`;

    const list = visibleEmails();
    show(box, list.length > 0); show($('#empty'), list.length === 0);
    if (!list.length) {
      setEmpty(state.emails.length > 0, '📧', 'No email accounts saved yet', 'Keep track of how many email accounts you own, along with each email password and purpose.', 'Add your first email', false);
      return;
    }
    box.innerHTML = list.map(em => {
      const open = state.openEmailId === em.id;
      const rev = state.revealed.has(em.id + ':pw');
      const linked = state.entries.filter(e => (e.email || '').trim().toLowerCase() === (em.email || '').trim().toLowerCase());
      const pur = emailPurposeLabel(em);
      const btn = (act, txt, extra = '') => `<button class="mini" data-em-act="${act}" data-id="${em.id}" ${extra}>${txt}</button>`;
      let details = '';
      if (open) {
        const st = em.password ? strength(em.password) : null;
        details = `<div class="details">
          <div class="drow"><span class="k">Added to list</span><span class="v">${esc(fmtDateTime(em.created))}</span></div>
          ${em.userDate ? `<div class="drow"><span class="k">Email created on (you)</span><span class="v">${esc(fmtISO(em.userDate))}</span></div>` : ''}
          <div class="drow"><span class="k">Email</span><span class="v">${esc(em.email)}${btn('copy-email', 'Copy')}</span></div>
          ${em.password ? `<div class="drow"><span class="k">Password</span><span class="v"><span class="mono">${rev ? esc(em.password) : '••••••••••'}</span>${btn('reveal', rev ? 'Hide' : 'Show')}${btn('copy-pass', 'Copy')}</span></div>` : ''}
          ${st ? `<div class="drow"><span class="k">Strength</span><span class="v">${esc(st.label)}</span></div>` : ''}
          <div class="drow"><span class="k">Purpose</span><span class="v">${esc(pur)}${btn('copy-purpose', 'Copy')}</span></div>
          ${linked.length ? `<div class="sub-title">Accounts using this email (${linked.length})</div><div class="apps">${linked.map(e => `<button class="app-pill" data-em-act="jump-acc" data-id="${e.id}">${esc(e.name)}</button>`).join('')}</div>` : ''}
          ${renderCsDetails(em.customSections, em.id, 'ecs')}
          ${em.notes ? `<div class="notes"><span class="notes-text">${esc(em.notes)}</span>${btn('copy-notes', 'Copy')}</div>` : ''}
        </div>`;
      }
      return `<article class="card glass" data-id="${em.id}">
        <div class="card-added"><span>Added: <b>${esc(fmtDateTime(em.created))}</b></span>${em.userDate ? `<span>Created: <b>${esc(fmtISO(em.userDate))}</b></span>` : ''}</div>
        <div class="card-main" data-em-act="toggle" data-id="${em.id}">
          <div class="avatar" style="${avatarStyle(em.email)}">📧</div>
          <div class="card-info"><h3>${esc(em.email)}</h3><p>Purpose: ${esc(pur)} · ${linked.length} linked ${linked.length === 1 ? 'account' : 'accounts'}</p></div>
          <div class="badges">${em.pinned ? '<span class="badge pin">📌 Pinned</span>' : ''}<span class="badge">${esc(pur)}</span></div>
        </div>
        <div class="card-actions">
          <button class="mini primary" data-em-act="copy-email" data-id="${em.id}">Copy email</button>
          ${em.password ? btn('copy-pass', 'Copy password') : ''}
          ${btn('copy-purpose', 'Copy purpose')}
          <button class="mini${em.pinned ? ' active-pin' : ''}" data-em-act="pin" data-id="${em.id}">${em.pinned ? '📌 Pinned' : 'Pin'}</button>
          ${btn('download', '⬇️ Download')}
          ${btn('edit', 'Edit')}
        </div>
        ${details}
      </article>`;
    }).join('');
  }
  function openEmailModal(id, prefillEmail) {
    state.editingEmailId = id || null;
    const em = id ? state.emails.find(x => x.id === id) : null;
    $('#emTitle').textContent = em ? 'Edit email account' : 'Add email account';
    const meta = $('#emAddedMeta');
    if (em) { meta.textContent = `Added to list: ${fmtDateTime(em.created)}`; show(meta, true); } else show(meta, false);
    $('#emAddr').value = em ? em.email : (prefillEmail || '');
    $('#emPass').value = em ? em.password || '' : ''; $('#emPass').type = 'password';
    setSelectOther($('#emPurpose'), $('#emPurposeCustom'), em ? (em.purpose === 'Others' && em.purposeCustom ? em.purposeCustom : em.purpose) : 'Personal', EMAIL_PURPOSES, 'Others');
    $('#emUserDate').value = em ? em.userDate || '' : '';
    $('#emNotes').value = em ? em.notes || '' : '';
    $('#emPin').checked = !!(em && em.pinned);
    $('#emCsList').innerHTML = ((em && em.customSections) || []).map(s => csBlockHtml(s.heading, s.items)).join('');
    show($('#emDelete'), !!em);
    onEmPassInput();
    $('#emailModalOverlay').hidden = false;
    setTimeout(() => $(em ? '#emPass' : '#emAddr').focus(), 50);
  }
  function onEmPassInput() {
    const pw = $('#emPass').value, s = setMeter($('#emMeter'), pw);
    $('#emStrength').textContent = pw ? s.label : '';
  }
  async function saveEmailModal(ev) {
    ev.preventDefault();
    const email = $('#emAddr').value.trim(); if (!email) { $('#emAddr').focus(); return; }
    const wantPin = $('#emPin').checked;
    const existing = state.editingEmailId ? state.emails.find(x => x.id === state.editingEmailId) : null;
    if (wantPin && !(existing && existing.pinned) && pinnedCount() >= MAX_PINNED) {
      toast(`Max ${MAX_PINNED} pinned items reached. Unpin one first.`); return;
    }
    const rawPur = $('#emPurpose').value;
    const purposeCustom = rawPur === 'Others' ? $('#emPurposeCustom').value.trim() : '';
    const now = Date.now();
    const data = {
      email, password: $('#emPass').value, purpose: rawPur, purposeCustom,
      userDate: $('#emUserDate').value, customSections: readCsBlocks($('#emCsList')),
      notes: $('#emNotes').value.trim(), pinned: wantPin, pinAt: wantPin ? (existing && existing.pinAt ? existing.pinAt : now) : 0,
      updated: now
    };
    if (existing) { Object.assign(existing, data); addLog('edit', 'Edited email account', email); }
    else { state.emails.push(Object.assign({ id: uid(), created: now, useCount: 0 }, data)); addLog('add', 'Added email account', `${email} (${purposeCustom || rawPur})`); }
    await persist(); $('#emailModalOverlay').hidden = true; renderAll();
    toast(existing ? 'Email updated' : 'Email saved');
  }
  async function deleteEmailModal() {
    const em = state.emails.find(x => x.id === state.editingEmailId); if (!em) return;
    const ok = await openPrompt({ title: 'Delete email entry?', text: `"${em.email}" will be removed from My Emails.`, okLabel: 'Delete' });
    if (ok === null) return;
    const idx = state.emails.indexOf(em); state.emails.splice(idx, 1); state.openEmailId = null;
    addLog('remove', 'Deleted email entry', em.email);
    await persist(); $('#emailModalOverlay').hidden = true; renderAll();
    toast('Email deleted', 'Undo', async () => {
      if (!state.unlocked || state.emails.some(x => x.id === em.id)) return;
      state.emails.splice(Math.min(idx, state.emails.length), 0, em);
      addLog('add', 'Restored email entry', em.email); await persist(); renderAll(); toast('Email restored');
    });
  }

  /* ---------------- Mobile Apps View (Alphabetical A-Z, Add One by One) ---------------- */
  function appCategoryLabel(a) {
    return a.category === 'Others' && a.categoryCustom ? a.categoryCustom : (a.category || 'Utility');
  }
  function visibleApps() {
    return state.apps.filter(a => {
      const cat = appCategoryLabel(a);
      const customText = collectCustomSearchText(a);
      const dateText = collectDateSearchText(a);
      const allText = [a.name, a.fullName, a.username, cat, a.purpose, a.emailRef, a.phone, a.notes, customText, dateText].join(' ');
      return smartMatch(state.q, { catText: cat, customText, dateText, allText, emailText: a.emailRef || '' });
    }).sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: 'base' })); // Strict alphabetical A-Z
  }
  function renderMobileApps() {
    show($('#list'), false); show($('#emailView'), false); show($('#emailsDash'), false); show($('#emailsList'), false);
    const dash = $('#appsDash'), box = $('#appsList');
    show(dash, true);
    const haveLow = new Set(state.apps.map(x => x.name.trim().toLowerCase()));
    const fromAccounts = state.entries.filter(e => e.name && !haveLow.has(e.name.trim().toLowerCase()));

    dash.innerHTML = `<div class="storage-top">
        <h3>📱 Mobile Apps Using Right Now: ${state.apps.length} (A–Z)</h3>
        ${fromAccounts.length ? `<button type="button" class="mini" id="syncAppsBtn">+ Import ${fromAccounts.length} from Accounts</button>` : ''}
      </div>
      <form class="quick-add-row" id="quickAppForm" autocomplete="off">
        <input type="text" id="qaAppName" maxlength="60" placeholder="Add app one by one (e.g. WhatsApp, PhonePe…)" required>
        <select id="qaAppCat">${APP_CATS.map(c => `<option>${esc(c)}</option>`).join('')}</select>
        <input type="text" id="qaAppCatOther" class="other-input" maxlength="40" placeholder="Type category…" hidden>
        <button type="submit" class="btn primary">+ Add app</button>
      </form>`;

    const qaSel = $('#qaAppCat', dash), qaOther = $('#qaAppCatOther', dash);
    bindSelectOther(qaSel, qaOther, 'Others');
    $('#quickAppForm', dash).addEventListener('submit', async ev => {
      ev.preventDefault();
      const name = $('#qaAppName').value.trim(); if (!name) return;
      const cat = qaSel.value, catCustom = cat === 'Others' ? qaOther.value.trim() : '';
      const now = Date.now();
      state.apps.push({ id: uid(), name, fullName: '', username: '', password: '', phone: '', category: cat, categoryCustom: catCustom, purpose: '', emailRef: '', userDate: '', customSections: [], notes: '', pinned: false, created: now, updated: now, useCount: 0 });
      addLog('add', 'Added mobile app', `${name} (${catCustom || cat})`);
      await persist(); renderAll();
      const inp = $('#qaAppName'); if (inp) { inp.value = ''; inp.focus(); }
      toast(`Added "${name}" (arranged A–Z)`);
    });

    const list = visibleApps();
    show(box, list.length > 0); show($('#empty'), list.length === 0);
    if (!list.length) {
      setEmpty(state.apps.length > 0, '📱', 'No mobile apps listed yet', 'Add the mobile apps you use one by one above — they are counted and arranged alphabetically (A to Z) with Name, Username, Password & Email.', 'Add your first app', false);
      return;
    }
    box.innerHTML = list.map((a, idx) => {
      const open = state.openAppId === a.id;
      const rev = state.revealed.has(a.id + ':pw');
      const cat = appCategoryLabel(a);
      const btn = (act, txt) => `<button class="mini" data-ma-act="${act}" data-id="${a.id}">${txt}</button>`;
      const subParts = [a.fullName, a.username, a.emailRef, cat].filter(Boolean);
      let details = '';
      if (open) {
        const st = a.password ? strength(a.password) : null;
        details = `<div class="details">
          <div class="drow"><span class="k">Added to list</span><span class="v">${esc(fmtDateTime(a.created))}</span></div>
          ${a.userDate ? `<div class="drow"><span class="k">Started using on (you)</span><span class="v">${esc(fmtISO(a.userDate))}</span></div>` : ''}
          ${a.fullName ? `<div class="drow"><span class="k">Name</span><span class="v">${esc(a.fullName)}${btn('copy-fullname', 'Copy')}</span></div>` : ''}
          ${a.username ? `<div class="drow"><span class="k">Username / ID</span><span class="v">${esc(a.username)}${btn('copy-user', 'Copy')}</span></div>` : ''}
          ${a.emailRef ? `<div class="drow"><span class="k">Email</span><span class="v">${esc(a.emailRef)}${btn('copy-email', 'Copy')}</span></div>` : ''}
          ${a.password ? `<div class="drow"><span class="k">Password</span><span class="v"><span class="mono">${rev ? esc(a.password) : '••••••••••'}</span>${btn('reveal', rev ? 'Hide' : 'Show')}${btn('copy-pass', 'Copy')}</span></div>` : ''}
          ${st ? `<div class="drow"><span class="k">Strength</span><span class="v">${esc(st.label)}</span></div>` : ''}
          ${a.phone ? `<div class="drow"><span class="k">Phone</span><span class="v">${esc(a.phone)}${btn('copy-phone', 'Copy')}</span></div>` : ''}
          <div class="drow"><span class="k">Category</span><span class="v">${esc(cat)}</span></div>
          ${a.purpose ? `<div class="drow"><span class="k">Purpose</span><span class="v">${esc(a.purpose)}${btn('copy-purpose', 'Copy')}</span></div>` : ''}
          ${renderCsDetails(a.customSections, a.id, 'mcs')}
          ${a.notes ? `<div class="notes"><span class="notes-text">${esc(a.notes)}</span>${btn('copy-notes', 'Copy')}</div>` : ''}
        </div>`;
      }
      return `<article class="card glass" data-id="${a.id}">
        <div class="card-added"><span>#${idx + 1} A–Z · Added: <b>${esc(fmtDateTime(a.created))}</b></span>${a.userDate ? `<span>Using since: <b>${esc(fmtISO(a.userDate))}</b></span>` : ''}</div>
        <div class="card-main" data-ma-act="toggle" data-id="${a.id}">
          <div class="avatar" style="${avatarStyle(a.name)}">${esc(a.name.trim().charAt(0).toUpperCase() || 'A')}</div>
          <div class="card-info"><h3>${esc(a.name)}</h3><p>${esc(subParts.join(' · '))}</p></div>
          <div class="badges">${a.pinned ? '<span class="badge pin">📌 Pinned</span>' : ''}<span class="badge">${esc(cat)}</span></div>
        </div>
        <div class="card-actions">
          ${a.password ? `<button class="mini primary" data-ma-act="copy-pass" data-id="${a.id}">Copy password</button>` : `<button class="mini primary" data-ma-act="copy-name" data-id="${a.id}">Copy app name</button>`}
          ${a.emailRef ? btn('copy-email', 'Copy email') : ''}
          ${a.fullName ? btn('copy-fullname', 'Copy name') : ''}
          ${a.username ? btn('copy-user', 'Copy username') : ''}
          <button class="mini${a.pinned ? ' active-pin' : ''}" data-ma-act="pin" data-id="${a.id}">${a.pinned ? '📌 Pinned' : 'Pin'}</button>
          ${btn('download', '⬇️ Download')}
          ${btn('edit', 'Edit')}
        </div>
        ${details}
      </article>`;
    }).join('');
  }
  function onMaPassInput() {
    const pw = $('#maPass').value, s = setMeter($('#maMeter'), pw);
    $('#maStrength').textContent = pw ? s.label : '';
  }
  function openAppModal(id) {
    state.editingAppId = id || null;
    const a = id ? state.apps.find(x => x.id === id) : null;
    $('#maTitle').textContent = a ? 'Edit mobile app' : 'Add mobile app';
    const meta = $('#maAddedMeta');
    if (a) { meta.textContent = `Added to list: ${fmtDateTime(a.created)}`; show(meta, true); } else show(meta, false);
    $('#maName').value = a ? a.name : '';
    setSelectOther($('#maCat'), $('#maCatCustom'), a ? (a.category === 'Others' && a.categoryCustom ? a.categoryCustom : a.category) : 'Utility', APP_CATS, 'Others');
    $('#maUserDate').value = a ? a.userDate || '' : '';
    $('#maFullName').value = a ? a.fullName || '' : '';
    $('#maUser').value = a ? a.username || '' : '';
    $('#maEmail').value = a ? a.emailRef || '' : '';
    $('#maPass').value = a ? a.password || '' : ''; $('#maPass').type = 'password';
    $('#maPhone').value = a ? a.phone || '' : '';
    $('#maPurpose').value = a ? a.purpose || '' : '';
    $('#maNotes').value = a ? a.notes || '' : '';
    $('#maPin').checked = !!(a && a.pinned);
    $('#maCsList').innerHTML = ((a && a.customSections) || []).map(s => csBlockHtml(s.heading, s.items)).join('');
    show($('#maDelete'), !!a);
    onMaPassInput();
    $('#appModalOverlay').hidden = false;
    setTimeout(() => $('#maName').focus(), 50);
  }
  async function saveAppModal(ev) {
    ev.preventDefault();
    const name = $('#maName').value.trim(); if (!name) { $('#maName').focus(); return; }
    const wantPin = $('#maPin').checked;
    const existing = state.editingAppId ? state.apps.find(x => x.id === state.editingAppId) : null;
    if (wantPin && !(existing && existing.pinned) && pinnedCount() >= MAX_PINNED) {
      toast(`Max ${MAX_PINNED} pinned items reached. Unpin one first.`); return;
    }
    const rawCat = $('#maCat').value, categoryCustom = rawCat === 'Others' ? $('#maCatCustom').value.trim() : '';
    const now = Date.now();
    const data = {
      name, category: rawCat, categoryCustom, userDate: $('#maUserDate').value,
      fullName: $('#maFullName').value.trim(), username: $('#maUser').value.trim(),
      emailRef: $('#maEmail').value.trim(), password: $('#maPass').value,
      phone: $('#maPhone').value.trim(), purpose: $('#maPurpose').value.trim(),
      customSections: readCsBlocks($('#maCsList')), notes: $('#maNotes').value.trim(),
      pinned: wantPin, pinAt: wantPin ? (existing && existing.pinAt ? existing.pinAt : now) : 0, updated: now
    };
    if (existing) { Object.assign(existing, data); addLog('edit', 'Edited mobile app', name); }
    else { state.apps.push(Object.assign({ id: uid(), created: now, useCount: 0 }, data)); addLog('add', 'Added mobile app', `${name} (${categoryCustom || rawCat})`); }
    await persist(); $('#appModalOverlay').hidden = true; renderAll();
    toast(existing ? 'App updated' : 'App added (A–Z)');
  }
  async function deleteAppModal() {
    const a = state.apps.find(x => x.id === state.editingAppId); if (!a) return;
    const ok = await openPrompt({ title: 'Remove mobile app?', text: `"${a.name}" will be removed from your mobile apps list.`, okLabel: 'Remove' });
    if (ok === null) return;
    const idx = state.apps.indexOf(a); state.apps.splice(idx, 1); state.openAppId = null;
    addLog('remove', 'Removed mobile app', a.name);
    await persist(); $('#appModalOverlay').hidden = true; renderAll();
    toast('App removed', 'Undo', async () => {
      if (!state.unlocked || state.apps.some(x => x.id === a.id)) return;
      state.apps.splice(Math.min(idx, state.apps.length), 0, a);
      addLog('add', 'Restored mobile app', a.name); await persist(); renderAll(); toast('App restored');
    });
  }

  /* ---------------- Clipboard ---------------- */
  function legacyCopy(text) {
    try {
      const t = document.createElement('textarea'); t.value = text; t.setAttribute('readonly', '');
      t.style.cssText = 'position:fixed;opacity:0;top:0;left:0'; document.body.appendChild(t); t.select();
      const ok = document.execCommand('copy'); t.remove(); return ok;
    } catch (e) { return false; }
  }
  async function writeClipboard(text) {
    let ok = false;
    try {
      if (window.AndroidBridge && typeof window.AndroidBridge.copy === 'function') ok = !!window.AndroidBridge.copy(text);
      else if (navigator.clipboard && navigator.clipboard.writeText) { await navigator.clipboard.writeText(text); ok = true; }
    } catch (e) { ok = false; }
    return ok || legacyCopy(text);
  }
  async function copyText(text, label, itemName = '', itemRef = null) {
    if (!text) return;
    const ok = await writeClipboard(text);
    const sec = prefs.clipSec || 20;
    toast(ok ? `${label} copied. Clears in ${sec}s` : 'Could not copy');
    if (ok) {
      if (itemRef) bumpUsage(itemRef);
      addLog('copy', `Copied ${label}`, itemName || label, true);
      clearTimeout(clipTimer);
      clipTimer = setTimeout(() => writeClipboard('').catch(() => {}), sec * 1000);
    }
  }

  /* ---------------- Entry modal (Accounts) ---------------- */
  function fillSelects() {
    $('#fCategory').innerHTML = CATS.map(c => `<option value="${c[0]}">${c[1]} ${c[2]}</option>`).join('');
    $('#fMethod').innerHTML = METHODS.map(m => `<option value="${esc(m)}">${esc(m)}</option>`).join('');
    $('#emPurpose').innerHTML = EMAIL_PURPOSES.map(p => `<option value="${esc(p)}">${esc(p)}</option>`).join('');
    $('#maCat').innerHTML = APP_CATS.map(c => `<option value="${esc(c)}">${esc(c)}</option>`).join('');
  }
  function qaRow(q = '', a = '') {
    return `<div class="qa-row"><input class="qa-q" list="qList" maxlength="120" placeholder="Security question" value="${esc(q)}">
      <div class="qa-line"><div class="pw-wrap"><input class="qa-a" type="password" maxlength="120" autocomplete="off" placeholder="Answer" value="${esc(a)}"><button type="button" class="eye" data-roweye>Show</button></div>
      <button type="button" class="icon-btn" data-rm aria-label="Remove">✕</button></div></div>`;
  }
  function cfRow(l = '', v = '', sec = false) {
    return `<div class="cf-row"><input class="cf-l" maxlength="40" placeholder="Field name (e.g. Customer ID)" value="${esc(l)}">
      <div class="qa-line"><div class="pw-wrap"><input class="cf-v" type="${sec ? 'password' : 'text'}" maxlength="200" autocomplete="off" placeholder="Value" value="${esc(v)}"><button type="button" class="eye" data-roweye>${sec ? 'Show' : 'Hide'}</button></div>
      <label class="check tiny"><input type="checkbox" class="cf-s" ${sec ? 'checked' : ''}><span>Secret</span></label>
      <button type="button" class="icon-btn" data-rm aria-label="Remove">✕</button></div></div>`;
  }
  function openEntry(id) {
    state.editingId = id || null;
    const e = id ? state.entries.find(x => x.id === id) : null;
    $('#entryTitle').textContent = e ? 'Edit account' : 'Add account';
    const meta = $('#entryAddedMeta');
    if (e) { meta.textContent = `Added to list: ${fmtDateTime(e.created)} · Last updated: ${fmtDateTime(e.updated)}`; show(meta, true); }
    else show(meta, false);
    $('#fName').value = e ? e.name : '';
    const catId = e && CATS.some(c => c[0] === e.category) ? e.category : 'other';
    $('#fCategory').value = e ? catId : 'social';
    show($('#fCategoryCustom'), $('#fCategory').value === 'other');
    $('#fCategoryCustom').value = e && e.customCategory ? e.customCategory : '';
    const mVal = e ? (e.method === 'Other' ? 'Others' : e.method) : 'Email + password';
    setSelectOther($('#fMethod'), $('#fMethodCustom'), e && e.customMethod ? e.customMethod : mVal, METHODS, 'Others');

    $('#fFullName').value = e ? e.fullName || '' : '';
    $('#fEmail').value = e ? e.email || '' : '';
    $('#fUser').value = e ? e.username || '' : '';
    $('#fPhone').value = e ? e.phone || '' : '';
    $('#fPass').value = e ? e.password || '' : ''; $('#fPass').type = 'password';
    $('#fUrl').value = e ? e.url || '' : '';
    $('#fUserDate').value = e ? e.userDate || '' : '';
    $('#fRecovery').value = e ? e.recovery || '' : '';
    $('#fDob').value = e ? e.dob || '' : '';
    $('#fTotp').value = e ? e.totp || '' : '';
    $('#fNotes').value = e ? e.notes || '' : '';
    $('#fTwofa').checked = !!(e && e.twofa); $('#fFav').checked = !!(e && e.fav); $('#fPin').checked = !!(e && e.pinned);
    $('#qaList').innerHTML = ((e && e.qa) || []).map(x => qaRow(x.q, x.a)).join('');
    $('#entryCsList').innerHTML = ((e && e.customSections) || []).map(s => csBlockHtml(s.heading, s.items)).join('');
    $('#cfList').innerHTML = ((e && e.custom) || []).map(x => cfRow(x.label, x.value, x.secret)).join('');
    show($('#deleteBtn'), !!e);
    onMethodChange(); onPassInput();
    $('#entryOverlay').hidden = false;
    $('#entryForm .modal-body').scrollTop = 0;
    if (!e) setTimeout(() => $('#fName').focus(), 50);
  }
  function onMethodChange() {
    const val = $('#fMethod').value;
    show($('#fMethodCustom'), val === 'Others');
    show($('#pwField'), !NO_PASSWORD_METHODS.includes(val));
  }
  function onPassInput() {
    const pw = $('#fPass').value;
    const s = setMeter($('#fMeter'), pw);
    $('#fStrength').innerHTML = pw ? esc(s.label) : '&nbsp;';
    $('#fCrack').innerHTML = pw ? crackHtml(pw) : '&nbsp;';
    const same = state.entries.filter(e => e.password && e.password === pw && e.id !== state.editingId).map(e => e.name);
    const r = $('#fReuse'); show(r, pw && same.length > 0);
    if (same.length) r.textContent = 'You already use this password for ' + same.slice(0, 3).join(', ') + (same.length > 3 ? ' and more' : '') + '. A unique one is safer.';
  }
  async function saveEntry(ev) {
    ev.preventDefault();
    const name = $('#fName').value.trim();
    if (!name) { $('#fName').focus(); return; }
    const totpKey = $('#fTotp').value.trim();
    if (totpKey && !base32Decode(totpKey)) { toast('That authenticator key does not look valid'); $('#fTotp').focus(); return; }
    const wantPin = $('#fPin').checked;
    const existing = state.editingId ? state.entries.find(x => x.id === state.editingId) : null;
    if (wantPin && !(existing && existing.pinned) && pinnedCount() >= MAX_PINNED) {
      toast(`Maximum ${MAX_PINNED} items can be pinned. Unpin one first.`); return;
    }
    const now = Date.now();
    const password = $('#fPass').value;
    const cat = $('#fCategory').value, customCategory = cat === 'other' ? $('#fCategoryCustom').value.trim() : '';
    const method = $('#fMethod').value, customMethod = method === 'Others' ? $('#fMethodCustom').value.trim() : '';
    const qa = $$('#qaList .qa-row').map(r => ({ q: $('.qa-q', r).value.trim(), a: $('.qa-a', r).value })).filter(x => x.q || x.a);
    const customSections = readCsBlocks($('#entryCsList'));
    const custom = $$('#cfList .cf-row').map(r => ({ label: $('.cf-l', r).value.trim(), value: $('.cf-v', r).value, secret: $('.cf-s', r).checked })).filter(x => x.label || x.value);
    custom.forEach(x => { if (!x.label) x.label = 'Field'; });
    const data = {
      name, category: cat, customCategory, method, customMethod,
      fullName: $('#fFullName').value.trim(),
      email: $('#fEmail').value.trim(), username: $('#fUser').value.trim(), phone: $('#fPhone').value.trim(),
      password, url: $('#fUrl').value.trim(), userDate: $('#fUserDate').value,
      recovery: $('#fRecovery').value.trim(), dob: $('#fDob').value.trim(),
      totp: totpKey, qa, customSections, custom, notes: $('#fNotes').value.trim(),
      twofa: $('#fTwofa').checked, fav: $('#fFav').checked, pinned: wantPin,
      pinAt: wantPin ? (existing && existing.pinAt ? existing.pinAt : now) : 0, updated: now
    };
    if (existing) {
      const history = (existing.history || []).slice();
      if (existing.password && password !== existing.password) {
        history.unshift({ pw: existing.password, at: existing.pwChanged || existing.created || now });
        data.pwChanged = now;
      } else data.pwChanged = existing.pwChanged || existing.created;
      data.history = history.slice(0, 5);
      Object.assign(existing, data);
      addLog('edit', 'Updated account', name);
    } else {
      state.entries.push(Object.assign({ id: uid(), created: now, pwChanged: now, history: [], useCount: 0 }, data));
      addLog('add', 'Added account', name);
    }
    try { await persist(); } catch (e) { toast('Could not save. Storage may be full.'); return; }
    $('#entryOverlay').hidden = true; renderAll();
    toast(existing ? 'Changes saved' : 'Account added');
  }
  async function deleteEntry() {
    const e = state.entries.find(x => x.id === state.editingId); if (!e) return;
    const ok = await openPrompt({ title: 'Delete account?', text: `"${e.name}" will be removed from your vault.`, okLabel: 'Delete' });
    if (ok === null) return;
    const idx = state.entries.indexOf(e);
    state.entries.splice(idx, 1); state.openId = null;
    addLog('remove', 'Deleted account', e.name);
    await persist(); $('#entryOverlay').hidden = true; renderAll();
    toast('Account deleted', 'Undo', async () => {
      if (!state.unlocked || state.entries.some(x => x.id === e.id)) return;
      state.entries.splice(Math.min(idx, state.entries.length), 0, e);
      addLog('add', 'Restored account', e.name); await persist(); renderAll(); toast('Account restored');
    });
  }

  /* ---------------- Security report + samples + CSV ---------------- */
  function openReport() {
    computeHealth();
    const E = state.entries, withPw = E.filter(e => e.password);
    const good = withPw.filter(e => !needsAttention(e)).length;
    const score = withPw.length ? Math.round(good / withPw.length * 100) : 100;
    const groups = [
      ['Weak passwords', 'Easy to guess. Replace them with generated ones.', E.filter(e => (health.get(e.id) || {}).weak), 'bad'],
      ['Reused passwords', 'The same password on several accounts is risky. ' + reuseGroups().map(g => 'Shared by: ' + g.map(e => e.name).join(', ')).join(' | '), E.filter(e => (health.get(e.id) || {}).reused), 'warn'],
      ['Old passwords', 'Not changed in over 6 months (3 months for banking & email accounts).', E.filter(e => (health.get(e.id) || {}).old), 'warn'],
      ['No 2-step verification', 'Turn it on where the app allows it.', E.filter(e => e.password && !e.twofa && !e.totp), 'warn'],
      ['No email saved', 'Add the email so you remember which one you used.', E.filter(e => !e.email), 'warn']
    ];
    $('#reportBody').innerHTML = `<div class="report-score"><b>${score}%</b><span>of your passwords are strong, unique and recent</span></div>` +
      groups.map(([t, d, items, cls]) => `<div class="rgroup"><div class="rhead"><h4>${t}</h4><span class="badge ${items.length ? cls : 'ok'}">${items.length}</span></div>
        <p class="muted small">${items.length ? d : 'Nothing to fix here.'}</p>
        ${items.length ? `<div class="apps">${items.map(e => `<button class="app-pill" data-act="report-open" data-id="${e.id}">${esc(e.name)}</button>`).join('')}</div>` : ''}</div>`).join('');
    $('#reportOverlay').hidden = false;
  }
  async function addSamples(quiet) {
    const now = Date.now(), day = 86400000, g = () => generatePassword(16, { lower: true, upper: true, digits: true, symbols: true, easy: true });
    const mk = (o) => Object.assign({ id: uid(), created: now, updated: now, pwChanged: now, history: [], qa: [], custom: [], customSections: [], sample: true, twofa: false, fav: false, pinned: false, useCount: 0, fullName: 'Demo User', phone: '', url: '', userDate: '2023-05-12', recovery: '', dob: '', totp: '', notes: '' }, o);
    state.entries.push(
      mk({ name: 'Instagram', category: 'social', method: 'Email + password', email: 'demo.user@example.com', username: '@demo.user', password: g(), url: 'instagram.com', fav: true, pinned: true, pinAt: now, useCount: 14, twofa: true, totp: 'JBSWY3DPEHPK3PXP', recovery: 'backup.demo@example.com', dob: '14 Mar 2005' }),
      mk({ name: 'LinkedIn', category: 'work', method: 'Email + password', email: 'demo.user@example.com', username: 'demo-user', password: g(), url: 'linkedin.com', twofa: true, useCount: 8 }),
      mk({ name: 'GitHub', category: 'work', method: 'Google', email: 'demo.user@example.com', username: 'demo-user-dev', password: '', url: 'github.com', pinned: true, pinAt: now - 10, useCount: 11 }),
      mk({ name: 'SBI NetBanking', category: 'finance', method: 'Username + password', email: 'demo.bank@example.com', username: '3456789012', password: g(), url: 'onlinesbi.sbi', twofa: true, pinned: true, pinAt: now - 20, useCount: 9, notes: 'Profile password is different from login password.',
        qa: [{ q: 'What was the name of your first pet?', a: 'Tommy' }, { q: 'In which city were you born?', a: 'Pune' }],
        customSections: [{ heading: 'Branch & CIF Details', items: [{ label: 'Branch code', value: '01234', secret: false }, { label: 'Customer ID', value: 'CIF998877', secret: true }] }] }),
      mk({ name: 'Amazon', category: 'shopping', method: 'Phone + OTP', email: 'demo.shop@example.com', phone: '+91 98765 43210', url: 'amazon.in', useCount: 6 }),
      mk({ name: 'Netflix', category: 'entertainment', method: 'Email + password', email: 'demo.shop@example.com', password: 'Welcome@123', pwChanged: now - 260 * day }),
      mk({ name: 'Hotstar', category: 'entertainment', method: 'Email + password', email: 'demo.shop@example.com', password: 'Welcome@123' })
    );
    const aad = (() => { const b = '23456789012'; return b + verhoeffCheck(b); })();
    const card = (tpl, f, extra) => Object.assign({ id: uid(), tpl, f, custom: [], customSections: [], notes: '', fav: false, pinned: false, useCount: 0, userDate: '', created: now, updated: now, sample: true }, extra || {});
    state.cards.push(
      card('personal', { name: 'Demo User', father: 'Demo Father', mother: 'Demo Mother', dob: '2004-03-14', gender: 'Male', blood: 'B+', category: 'General', mobile: '9876543210', email: 'demo.user@example.com', nationality: 'Indian' }, { fav: true, pinned: true, pinAt: now - 30, useCount: 10 }),
      card('address', { l1: '12, Demo Street', l2: 'Near City Park', city: 'Jaipur', district: 'Jaipur', state: 'Rajasthan', pin: '302001', country: 'India' }, { title: 'Home' }),
      card('identity', { aadhaar: aad, pan: 'ABCDE1234F', dl: 'RJ14 20240001234', dlExp: isoDay(now + 40 * day) }, { pinned: true, pinAt: now - 40, useCount: 7 }),
      card('bank', { bank: 'State Bank of India', holder: 'Demo User', acc: '123456789012', ifsc: 'SBIN0001234', branch: 'Main Branch', type: 'Savings', upi: 'demo.user@sbi' }, { title: 'SBI Savings' }),
      card('college', { college: 'Demo Institute of Technology', university: 'Demo University', course: 'B.Tech', branch: 'CSE', batch: '2023-27', year: '3rd year', admission: 'ADM2023001', roll: '2301001', univRoll: '230100123', enroll: 'EN2023001', cemail: 'demo.user@college.example', cgpa: '8.4' })
    );
    state.emails.push(
      { id: uid(), email: 'demo.user@example.com', password: g(), purpose: 'Personal', purposeCustom: '', userDate: '2019-08-10', customSections: [], notes: 'Main email for social & personal profiles', pinned: true, pinAt: now - 50, created: now, updated: now, useCount: 12, sample: true },
      { id: uid(), email: 'demo.bank@example.com', password: g(), purpose: 'Banking / Finance', purposeCustom: '', userDate: '2021-01-15', customSections: [], notes: 'Dedicated finance email', pinned: false, created: now, updated: now, useCount: 5, sample: true },
      { id: uid(), email: 'demo.shop@example.com', password: g(), purpose: 'Shopping', purposeCustom: '', userDate: '2022-04-02', customSections: [], notes: 'Shopping & streaming', pinned: false, created: now, updated: now, useCount: 4, sample: true }
    );
    state.apps.push(
      { id: uid(), name: 'Amazon', fullName: 'Demo User', username: 'demo.shop', password: '', phone: '+91 98765 43210', category: 'Shopping', categoryCustom: '', purpose: 'Online shopping', emailRef: 'demo.shop@example.com', userDate: '2022-04-02', customSections: [], notes: '', pinned: false, created: now, updated: now, useCount: 3, sample: true },
      { id: uid(), name: 'GitHub', fullName: 'Demo User', username: 'demo-user-dev', password: '', phone: '', category: 'Work / Productivity', categoryCustom: '', purpose: 'Code hosting', emailRef: 'demo.user@example.com', userDate: '2021-07-01', customSections: [], notes: '', pinned: false, created: now, updated: now, useCount: 4, sample: true },
      { id: uid(), name: 'PhonePe', fullName: 'Demo User', username: '9876543210@ybl', password: g(), phone: '9876543210', category: 'Finance / UPI', categoryCustom: '', purpose: 'UPI payments', emailRef: 'demo.bank@example.com', userDate: '2021-02-12', customSections: [], notes: '', pinned: false, created: now, updated: now, useCount: 9, sample: true },
      { id: uid(), name: 'WhatsApp', fullName: 'Demo User', username: '+91 98765 43210', password: '', phone: '+91 98765 43210', category: 'Messaging', categoryCustom: '', purpose: 'Daily chat', emailRef: 'demo.user@example.com', userDate: '2018-09-20', customSections: [], notes: '', pinned: false, created: now, updated: now, useCount: 15, sample: true }
    );
    if (!quiet) addLog('add', 'Added sample data', 'Accounts, Info cards, Emails, Mobile Apps');
    await persist();
    if (!quiet) { renderAll(); toast('Sample data added. Remove it any time in Settings.'); }
  }
  async function toggleSamples() {
    if (hasSamples()) {
      state.entries = state.entries.filter(e => !e.sample);
      state.cards = state.cards.filter(c => !c.sample);
      state.emails = state.emails.filter(e => !e.sample);
      state.apps = state.apps.filter(a => !a.sample);
      addLog('remove', 'Removed sample data', '');
      await persist(); renderAll(); toast('Sample data removed');
    } else await addSamples();
    $('#sampleBtn').textContent = hasSamples() ? 'Remove sample data' : 'Add sample data';
  }
  async function confirmMasterPassword(title, text, okLabel = 'Confirm & download') {
    const ok = await openPrompt({
      title, text, needPassword: true, okLabel,
      validate: async pw => {
        try { await decryptBlob(JSON.parse(localStorage.getItem(storeKey())), pw); return null; }
        catch (e) { return 'That is not the right password.'; }
      }
    });
    return ok !== null;
  }
  async function exportCsv() {
    const ok = await confirmMasterPassword('Confirm password to export CSV', 'This CSV file is NOT encrypted and contains your passwords. Enter your master password to confirm downloading.', 'Export CSV');
    if (!ok) return;
    const cell = v => '"' + String(v == null ? '' : v).replace(/"/g, '""') + '"';
    const head = ['App/Website', 'Category', 'Login method', 'Name', 'Username', 'Email', 'Phone', 'Password', 'Website', 'Account Created Date', 'Added to Vault', 'Recovery email', 'Date of birth used', 'Authenticator key', 'Security questions', 'Custom fields', 'Notes'];
    const rows = state.entries.map(e => [
      e.name, accountCatLabel(e), accountMethodLabel(e), e.fullName || '', e.username, e.email, e.phone, e.password, e.url,
      e.userDate || '', fmtDateTime(e.created), e.recovery, e.dob, e.totp,
      (e.qa || []).map(x => x.q + ' => ' + x.a).join(' | '),
      [...(e.custom || []).map(x => x.label + ': ' + x.value), ...(e.customSections || []).map(s => `[${s.heading}] ` + s.items.map(i => i.label + ': ' + i.value).join(', '))].join(' | '),
      e.notes
    ].map(cell).join(','));
    await saveFile('keynest-export.csv', 'text/csv', '\uFEFF' + [head.map(cell).join(','), ...rows].join('\r\n'));
    addLog('download', 'Exported CSV', `${state.entries.length} accounts`, true);
  }

  /* =========================================================
     PURE-JS PDF (.pdf) & WORD (.docx) GENERATORS + DOWNLOAD CENTER
     ========================================================= */
  function buildStructuredExport(selection, includeSecrets = true) {
    const secs = [];
    const maskOr = (val, isSec) => (!isSec || includeSecrets) ? val : '•••••••• (hidden)';
    const pushCs = (subSecs, list) => {
      (list || []).forEach(s => {
        const rows = (s.items || []).filter(i => i.value).map(i => [i.label, maskOr(i.value, i.secret)]);
        if (rows.length) subSecs.push({ heading: s.heading, rows });
      });
    };

    if (selection.accounts.length) {
      const items = selection.accounts.map(e => {
        const rows = [
          ['Added to vault', fmtDateTime(e.created)],
          ['Account created on', e.userDate ? fmtISO(e.userDate) : ''],
          ['Category', accountCatLabel(e)],
          ['Login method', accountMethodLabel(e)],
          ['Name', e.fullName],
          ['Username / ID', e.username],
          ['Email', e.email],
          ['Phone', e.phone],
          ['Password', e.password ? maskOr(e.password, true) : ''],
          ['Website', e.url],
          ['Recovery email', e.recovery],
          ['Date of birth used', e.dob],
          ['Authenticator key', e.totp ? maskOr(e.totp, true) : ''],
          ['2-step verification', e.twofa || e.totp ? 'On' : 'Off']
        ].filter(r => r[1]);
        const subSections = [];
        if ((e.qa || []).length) subSections.push({ heading: 'Security questions', rows: e.qa.map(x => [x.q || 'Question', maskOr(x.a, true)]) });
        pushCs(subSections, e.customSections);
        if ((e.custom || []).length) subSections.push({ heading: 'More fields', rows: e.custom.filter(x => x.value).map(x => [x.label, maskOr(x.value, x.secret)]) });
        if (e.notes) rows.push(['Notes', e.notes]);
        return { title: e.name, rows, subSections };
      });
      secs.push({ title: 'Accounts & Passwords', items });
    }

    if (selection.emails.length) {
      const items = selection.emails.map(em => {
        const rows = [
          ['Added to vault', fmtDateTime(em.created)],
          ['Email created on', em.userDate ? fmtISO(em.userDate) : ''],
          ['Email address', em.email],
          ['Password', em.password ? maskOr(em.password, true) : ''],
          ['Purpose', emailPurposeLabel(em)],
          ['Notes', em.notes]
        ].filter(r => r[1]);
        const subSections = [];
        pushCs(subSections, em.customSections);
        return { title: em.email, rows, subSections };
      });
      secs.push({ title: `My Emails (${selection.emails.length})`, items });
    }

    if (selection.apps.length) {
      const items = selection.apps.slice().sort((a, b) => a.name.localeCompare(b.name)).map(a => {
        const rows = [
          ['Added to vault', fmtDateTime(a.created)],
          ['Started using on', a.userDate ? fmtISO(a.userDate) : ''],
          ['Name', a.fullName],
          ['Username / ID', a.username],
          ['Email', a.emailRef],
          ['Password', a.password ? maskOr(a.password, true) : ''],
          ['Phone', a.phone],
          ['Category', appCategoryLabel(a)],
          ['Purpose', a.purpose],
          ['Notes', a.notes]
        ].filter(r => r[1]);
        const subSections = [];
        pushCs(subSections, a.customSections);
        return { title: a.name, rows, subSections };
      });
      secs.push({ title: `Mobile Apps (${selection.apps.length}, A-Z)`, items });
    }

    if (selection.cards.length) {
      const order = id => TPL_ORDER.indexOf(id);
      const items = selection.cards.slice().sort((a, b) => order(a.tpl) - order(b.tpl)).map(c => {
        const t = TPLS[c.tpl];
        const rows = [['Added to vault', fmtDateTime(c.created)]];
        if (c.userDate) rows.push(['Created / issued on', fmtISO(c.userDate)]);
        t.fields.forEach(fd => {
          if (fd.h) return;
          const v = c.f[fd.k]; if (!v) return;
          rows.push([fd.label, maskOr(fd.type === 'date' ? fmtISO(v) : v, fd.secret)]);
          if (fd.k === 'dob' && c.tpl === 'personal' && ageText(v)) rows.push(['Age', ageText(v)]);
        });
        if (c.notes) rows.push(['Notes', c.notes]);
        const subSections = [];
        pushCs(subSections, c.customSections);
        if ((c.custom || []).length) subSections.push({ heading: 'More fields', rows: c.custom.filter(x => x.value).map(x => [x.label, maskOr(x.value, x.secret)]) });
        return { title: `${t.title}${cardTitle(c) !== t.title ? ' - ' + cardTitle(c) : ''}`, rows, subSections };
      });
      secs.push({ title: 'My Personal Info', items });
    }

    if (selection.docs.length) {
      const items = selection.docs.map(d => {
        const dt = detectDocType(d.fname, d.mime);
        const rows = [
          ['Added to vault', fmtDateTime(d.created)],
          ['Document date', d.userDate ? fmtISO(d.userDate) : ''],
          ['Category', docCategoryLabel(d)],
          ['File type', dt.label],
          ['File name', d.fname],
          ['Size used', fmtSize(d.size || 0)],
          ['Tag', d.tag],
          ['Notes', d.notes]
        ].filter(r => r[1]);
        const subSections = [];
        pushCs(subSections, d.customSections);
        return { title: d.title, rows, subSections };
      });
      secs.push({ title: 'Documents Inventory', items });
    }
    return secs;
  }

  // ---- Pure-JS Binary PDF 1.4 Generator ----
  function pdfClean(s) {
    return String(s == null ? '' : s)
      .replace(/₹/g, 'Rs. ')
      .replace(/[–—]/g, '-')
      .replace(/[•·]/g, '*')
      .replace(/[‘’]/g, "'")
      .replace(/[“”]/g, '"')
      .replace(/[^\x20-\x7E\n]/g, '')
      .trim();
  }
  function pdfEsc(s) { return s.replace(/\\/g, '\\\\').replace(/\(/g, '\\(').replace(/\)/g, '\\)'); }
  function wrapText(text, maxChars) {
    const clean = pdfClean(text);
    if (!clean) return [''];
    const out = [];
    for (const para of clean.split(/\r?\n/)) {
      const words = para.split(/\s+/).filter(Boolean);
      if (!words.length) { out.push(''); continue; }
      let line = '';
      for (const w of words) {
        if (w.length > maxChars) {
          if (line) { out.push(line); line = ''; }
          for (let i = 0; i < w.length; i += maxChars) out.push(w.slice(i, i + maxChars));
        } else if (!line) line = w;
        else if (line.length + 1 + w.length <= maxChars) line += ' ' + w;
        else { out.push(line); line = w; }
      }
      if (line) out.push(line);
    }
    return out;
  }
  function buildPdfBytes(docTitle, subtitle, secs) {
    const W = 595, H = 842, M = 44, Y_TOP = 790, Y_MIN = 58;
    const pages = [[]];
    let y = Y_TOP;
    const cur = () => pages[pages.length - 1];
    const newPage = () => { pages.push([]); y = Y_TOP; };
    const ensure = need => { if (y - need < Y_MIN) newPage(); };
    const textCmd = (x, yy, font, size, r, g, b, txt) =>
      `BT /${font} ${size} Tf ${r} ${g} ${b} rg 1 0 0 1 ${x} ${yy} Tm (${pdfEsc(txt)}) Tj ET`;
    const rectCmd = (x, yy, w, h, r, g, b) => `${r} ${g} ${b} rg ${x} ${yy} ${w} ${h} re f`;
    const lineCmd = (x1, y1, x2, y2, r, g, b) => `${r} ${g} ${b} RG 0.6 w ${x1} ${y1} m ${x2} ${y2} l S`;

    // Header
    cur().push(rectCmd(M, y - 42, W - M * 2, 54, 0.94, 0.96, 1));
    cur().push(textCmd(M + 12, y - 6, 'F2', 17, 0.06, 0.09, 0.16, pdfClean(docTitle)));
    cur().push(textCmd(M + 12, y - 24, 'F1', 9.5, 0.39, 0.45, 0.55, pdfClean(subtitle)));
    y -= 58;
    cur().push(textCmd(M, y, 'F1', 8.5, 0.85, 0.47, 0.02, 'SECURITY NOTICE: Unencrypted export. Keep private and delete when done.'));
    y -= 20;

    for (const sec of secs) {
      ensure(42);
      cur().push(textCmd(M, y, 'F2', 13, 0.14, 0.39, 0.92, pdfClean(sec.title)));
      cur().push(lineCmd(M, y - 5, W - M, y - 5, 0.14, 0.39, 0.92));
      y -= 22;
      if (!sec.items.length) {
        ensure(18);
        cur().push(textCmd(M, y, 'F1', 10, 0.4, 0.45, 0.55, '(Nothing saved)'));
        y -= 18; continue;
      }
      for (const it of sec.items) {
        ensure(32);
        cur().push(rectCmd(M, y - 5, W - M * 2, 18, 0.96, 0.97, 0.98));
        cur().push(textCmd(M + 6, y, 'F2', 11, 0.06, 0.09, 0.16, pdfClean(it.title).slice(0, 72)));
        y -= 20;
        const drawRows = rows => {
          for (const [k, v] of rows) {
            const kLines = wrapText(k, 28);
            const vLines = wrapText(v, 54);
            const lines = Math.max(kLines.length, vLines.length);
            ensure(lines * 13 + 5);
            for (let li = 0; li < lines; li++) {
              if (kLines[li]) cur().push(textCmd(M + 8, y, 'F2', 9.2, 0.38, 0.45, 0.55, kLines[li]));
              if (vLines[li]) cur().push(textCmd(M + 168, y, 'F1', 9.5, 0.06, 0.09, 0.16, vLines[li]));
              y -= 13;
            }
            cur().push(lineCmd(M + 6, y + 8, W - M - 6, y + 8, 0.91, 0.93, 0.96));
            y -= 2;
          }
        };
        drawRows(it.rows || []);
        for (const sub of (it.subSections || [])) {
          ensure(22);
          cur().push(textCmd(M + 8, y, 'F2', 9.5, 0.14, 0.39, 0.92, pdfClean(sub.heading)));
          y -= 14;
          drawRows(sub.rows || []);
        }
        y -= 8;
      }
    }

    // Add page footers & assemble PDF objects with exact byte offsets
    const total = pages.length;
    pages.forEach((p, idx) => {
      p.push(textCmd(M, 30, 'F1', 8.5, 0.45, 0.5, 0.58, `KeyNest Vault Export  |  Page ${idx + 1} of ${total}`));
    });

    const objs = [];
    const addObj = str => { objs.push(str); return objs.length; };
    const catalogId = addObj('');
    const pagesId = addObj('');
    const f1Id = addObj('<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>');
    const f2Id = addObj('<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>');
    const pageIds = [];
    for (const cmds of pages) {
      const stream = cmds.join('\n');
      const len = enc.encode(stream).length;
      const contentId = addObj(`<< /Length ${len} >>\nstream\n${stream}\nendstream`);
      const pId = addObj(`<< /Type /Page /Parent ${pagesId} 0 R /MediaBox [0 0 ${W} ${H}] /Resources << /Font << /F1 ${f1Id} 0 R /F2 ${f2Id} 0 R >> >> /Contents ${contentId} 0 R >>`);
      pageIds.push(pId);
    }
    objs[catalogId - 1] = `<< /Type /Catalog /Pages ${pagesId} 0 R >>`;
    objs[pagesId - 1] = `<< /Type /Pages /Kids [${pageIds.map(i => `${i} 0 R`).join(' ')}] /Count ${pageIds.length} >>`;

    const chunks = [];
    let offset = 0;
    const pushStr = s => { const b = enc.encode(s); chunks.push(b); offset += b.length; };
    pushStr('%PDF-1.4\n%\xE2\xE3\xCF\xD3\n');
    const offsets = [0];
    objs.forEach((body, idx) => {
      offsets.push(offset);
      pushStr(`${idx + 1} 0 obj\n${body}\nendobj\n`);
    });
    const xrefPos = offset;
    pushStr(`xref\n0 ${objs.length + 1}\n0000000000 65535 f \n`);
    for (let i = 1; i <= objs.length; i++) pushStr(`${String(offsets[i]).padStart(10, '0')} 00000 n \n`);
    pushStr(`trailer\n<< /Size ${objs.length + 1} /Root ${catalogId} 0 R >>\nstartxref\n${xrefPos}\n%%EOF`);
    const out = new Uint8Array(offset);
    let pos = 0;
    for (const c of chunks) { out.set(c, pos); pos += c.length; }
    return out;
  }

  // ---- Pure-JS Binary Word (.docx) Generator (ZIP STORE + OOXML) ----
  const CRC_TAB = (() => {
    const t = new Uint32Array(256);
    for (let i = 0; i < 256; i++) {
      let c = i;
      for (let k = 0; k < 8; k++) c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
      t[i] = c >>> 0;
    }
    return t;
  })();
  function crc32(bytes) {
    let c = 0xFFFFFFFF;
    for (let i = 0; i < bytes.length; i++) c = CRC_TAB[(c ^ bytes[i]) & 0xFF] ^ (c >>> 8);
    return (c ^ 0xFFFFFFFF) >>> 0;
  }
  function makeZip(entries) {
    const locals = [], centrals = [];
    let offset = 0;
    for (const ent of entries) {
      const nm = enc.encode(ent.name), data = ent.bytes, crc = crc32(data), sz = data.length;
      const lf = new Uint8Array(30 + nm.length);
      const lv = new DataView(lf.buffer);
      lv.setUint32(0, 0x04034B50, true); lv.setUint16(4, 20, true); lv.setUint16(6, 0x0800, true);
      lv.setUint16(8, 0, true); lv.setUint16(10, 0, true); lv.setUint16(12, 0x5421, true);
      lv.setUint32(14, crc, true); lv.setUint32(18, sz, true); lv.setUint32(22, sz, true);
      lv.setUint16(26, nm.length, true); lv.setUint16(28, 0, true);
      lf.set(nm, 30);
      locals.push(lf, data);

      const cf = new Uint8Array(46 + nm.length);
      const cv = new DataView(cf.buffer);
      cv.setUint32(0, 0x02014B50, true); cv.setUint16(4, 20, true); cv.setUint16(6, 20, true); cv.setUint16(8, 0x0800, true);
      cv.setUint16(10, 0, true); cv.setUint16(12, 0, true); cv.setUint16(14, 0x5421, true);
      cv.setUint32(16, crc, true); cv.setUint32(20, sz, true); cv.setUint32(24, sz, true);
      cv.setUint16(28, nm.length, true); cv.setUint16(30, 0, true); cv.setUint16(32, 0, true);
      cv.setUint16(34, 0, true); cv.setUint16(36, 0, true); cv.setUint32(38, 0, true);
      cv.setUint32(42, offset, true);
      cf.set(nm, 46);
      centrals.push(cf);
      offset += lf.length + sz;
    }
    const cdSize = centrals.reduce((s, c) => s + c.length, 0);
    const eocd = new Uint8Array(22);
    const ev = new DataView(eocd.buffer);
    ev.setUint32(0, 0x06054B50, true); ev.setUint16(4, 0, true); ev.setUint16(6, 0, true);
    ev.setUint16(8, entries.length, true); ev.setUint16(10, entries.length, true);
    ev.setUint32(12, cdSize, true); ev.setUint32(16, offset, true); ev.setUint16(20, 0, true);
    const total = offset + cdSize + 22;
    const out = new Uint8Array(total);
    let pos = 0;
    for (const b of locals) { out.set(b, pos); pos += b.length; }
    for (const b of centrals) { out.set(b, pos); pos += b.length; }
    out.set(eocd, pos);
    return out;
  }
  function xmlEsc(s) {
    return String(s == null ? '' : s)
      .replace(/[\x00-\x08\x0B\x0C\x0E-\x1F]/g, '')
      .replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&apos;' }[c]));
  }
  function buildDocxBytes(docTitle, subtitle, secs) {
    const p = (txt, opts = {}) => {
      const sz = (opts.size || 11) * 2;
      const col = opts.color || '0F172A';
      const bold = opts.bold ? '<w:b/>' : '';
      const sp = `<w:spacing w:before="${opts.before || 40}" w:after="${opts.after || 80}"/>`;
      const runs = String(txt == null ? '' : txt).split(/\r?\n/).map((line, i) =>
        `${i > 0 ? '<w:br/>' : ''}<w:t xml:space="preserve">${xmlEsc(line)}</w:t>`).join('');
      return `<w:p><w:pPr>${sp}</w:pPr><w:r><w:rPr>${bold}<w:color w:val="${col}"/><w:sz w:val="${sz}"/><w:szCs w:val="${sz}"/></w:rPr>${runs}</w:r></w:p>`;
    };
    const tbl = rows => {
      if (!rows.length) return '';
      const trs = rows.map(([k, v]) => `<w:tr>
        <w:tc><w:tcPr><w:tcW w:w="3200" w:type="dxa"/><w:shd w:val="clear" w:color="auto" w:fill="F8FAFC"/></w:tcPr>${p(k, { bold: true, size: 10, color: '475569', before: 20, after: 20 })}</w:tc>
        <w:tc><w:tcPr><w:tcW w:w="6100" w:type="dxa"/></w:tcPr>${p(v, { size: 10, color: '0F172A', before: 20, after: 20 })}</w:tc>
      </w:tr>`).join('');
      return `<w:tbl><w:tblPr><w:tblW w:w="9300" w:type="dxa"/><w:tblBorders>
        <w:top w:val="single" w:sz="4" w:space="0" w:color="CBD5E1"/><w:bottom w:val="single" w:sz="4" w:space="0" w:color="CBD5E1"/>
        <w:left w:val="single" w:sz="4" w:space="0" w:color="CBD5E1"/><w:right w:val="single" w:sz="4" w:space="0" w:color="CBD5E1"/>
        <w:insideH w:val="single" w:sz="4" w:space="0" w:color="E2E8F0"/><w:insideV w:val="single" w:sz="4" w:space="0" w:color="E2E8F0"/>
      </w:tblBorders></w:tblPr>${trs}</w:tbl>`;
    };

    let body = p(docTitle, { bold: true, size: 18, color: '1D4ED8', before: 0, after: 40 }) +
      p(subtitle, { size: 10, color: '64748B', before: 0, after: 100 }) +
      p('SECURITY NOTICE: This document is not encrypted. Keep it private and delete it when finished.', { bold: true, size: 9.5, color: 'B45309', before: 40, after: 160 });

    secs.forEach(sec => {
      body += p(sec.title, { bold: true, size: 14, color: '2563EB', before: 200, after: 80 });
      if (!sec.items.length) { body += p('(Nothing saved)', { size: 10, color: '64748B' }); return; }
      sec.items.forEach(it => {
        body += p(it.title, { bold: true, size: 11.5, color: '0F172A', before: 120, after: 40 });
        body += tbl(it.rows || []);
        (it.subSections || []).forEach(sub => {
          body += p(sub.heading, { bold: true, size: 10.5, color: '2563EB', before: 80, after: 30 });
          body += tbl(sub.rows || []);
        });
      });
    });

    const contentTypes = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>`;
    const rels = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>`;
    const docXml = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>${body}<w:sectPr><w:pgSz w:w="11906" w:h="16838"/><w:pgMar w:top="900" w:right="900" w:bottom="900" w:left="900"/></w:sectPr></w:body></w:document>`;
    return makeZip([
      { name: '[Content_Types].xml', bytes: enc.encode(contentTypes) },
      { name: '_rels/.rels', bytes: enc.encode(rels) },
      { name: 'word/document.xml', bytes: enc.encode(docXml) }
    ]);
  }

  /* ---------------- Download Center UI & Actions ---------------- */
  function openDownloadCenter(scope = 'all', singleItem = null) {
    dlContext = { scope, single: singleItem };
    $('#dlScope').value = scope;
    $('#dlFormat').value = 'pdf';
    show($('#dlFormatCustom'), false); $('#dlFormatCustom').value = '';
    $('#dlIncludeSecrets').checked = true;
    renderDownloadScopeUI();
    $('#downloadOverlay').hidden = false;
  }
  function renderDownloadScopeUI() {
    const scope = $('#dlScope').value;
    const singleBox = $('#dlSingleInfo'), customBox = $('#dlCustomBox');
    show(singleBox, scope === 'single');
    show(customBox, scope === 'custom');
    if (scope === 'single') {
      if (!dlContext.single) {
        const first = allItemsWithKind()[0];
        if (first) dlContext.single = { kind: first.kind, id: first.item.id, title: first.title };
      }
      singleBox.textContent = dlContext.single ? `Selected item: ${dlContext.single.title}` : 'No items in vault yet.';
      return;
    }
    if (scope === 'custom') {
      const groups = [
        ['accounts', '🔑 Accounts', state.entries.map(e => ({ id: e.id, label: e.name }))],
        ['emails', '📧 My Emails', state.emails.map(e => ({ id: e.id, label: e.email }))],
        ['apps', '📱 Mobile Apps', state.apps.slice().sort((a, b) => a.name.localeCompare(b.name)).map(a => ({ id: a.id, label: a.name }))],
        ['cards', '🪪 My Info Cards', state.cards.map(c => ({ id: c.id, label: cardTitle(c) }))],
        ['docs', '📁 Documents List', state.docs.map(d => ({ id: d.id, label: d.title }))]
      ];
      $('#dlTree').innerHTML = groups.map(([gk, gtitle, items]) => `<div class="dl-group">
        <div class="dl-group-head">
          <label class="check"><input type="checkbox" data-dlg="${gk}" ${items.length ? 'checked' : 'disabled'}><span>${esc(gtitle)} (${items.length})</span></label>
        </div>
        ${items.length ? `<div class="dl-items">${items.map(it => `<label class="check"><input type="checkbox" class="dl-cb" data-kind="${gk}" value="${it.id}" checked><span>${esc(it.label)}</span></label>`).join('')}</div>` : '<span class="tiny muted">None saved</span>'}
      </div>`).join('');
      updateDlCount();
    }
  }
  function updateDlCount() {
    const n = $$('.dl-cb:checked', $('#dlTree')).length;
    $('#dlCountText').textContent = `${n} ${n === 1 ? 'item' : 'items'} selected`;
  }
  async function executeDownload(ev) {
    ev.preventDefault();
    const scope = $('#dlScope').value;
    const includeSecrets = $('#dlIncludeSecrets').checked;
    let selection = { accounts: [], emails: [], apps: [], cards: [], docs: [] };

    if (scope === 'all') {
      selection = { accounts: state.entries, emails: state.emails, apps: state.apps, cards: state.cards, docs: state.docs };
    } else if (scope === 'single') {
      if (!dlContext.single) { toast('Nothing selected to download'); return; }
      const { kind, id } = dlContext.single;
      if (kind === 'account') selection.accounts = state.entries.filter(x => x.id === id);
      else if (kind === 'email') selection.emails = state.emails.filter(x => x.id === id);
      else if (kind === 'app') selection.apps = state.apps.filter(x => x.id === id);
      else if (kind === 'info') selection.cards = state.cards.filter(x => x.id === id);
      else if (kind === 'doc') selection.docs = state.docs.filter(x => x.id === id);
    } else {
      const checked = k => new Set($$(`.dl-cb[data-kind="${k}"]:checked`, $('#dlTree')).map(c => c.value));
      const aSet = checked('accounts'), eSet = checked('emails'), apSet = checked('apps'), cSet = checked('cards'), dSet = checked('docs');
      selection = {
        accounts: state.entries.filter(x => aSet.has(x.id)),
        emails: state.emails.filter(x => eSet.has(x.id)),
        apps: state.apps.filter(x => apSet.has(x.id)),
        cards: state.cards.filter(x => cSet.has(x.id)),
        docs: state.docs.filter(x => dSet.has(x.id))
      };
    }

    const totalSel = selection.accounts.length + selection.emails.length + selection.apps.length + selection.cards.length + selection.docs.length;
    if (!totalSel) { toast('Select at least one item to download'); return; }

    let fmt = $('#dlFormat').value;
    if (fmt === '__other__') fmt = ($('#dlFormatCustom').value.trim().toLowerCase().replace(/^\./, '') || 'txt');

    const ok = await confirmMasterPassword('Confirm master password to download', 'Enter your master password to confirm exporting this data.');
    if (!ok) return;

    const secs = buildStructuredExport(selection, includeSecrets);
    const who = prefs.name || 'My', now = new Date();
    const stamp = now.toLocaleString('en-IN', { dateStyle: 'long', timeStyle: 'short' });
    const title = scope === 'single' && dlContext.single ? `${who} - ${dlContext.single.title}` : `${who} - KeyNest Export`;
    const slug = (scope === 'single' && dlContext.single ? dlContext.single.title.replace(/[^a-z0-9]+/gi, '-').toLowerCase() : 'keynest-' + scope) + '-' + now.toISOString().slice(0, 10);

    if (fmt === 'pdf') {
      const bytes = buildPdfBytes(title, `Saved on ${stamp}`, secs);
      await saveBytes(slug + '.pdf', 'application/pdf', bytes, 'PDF downloaded (not encrypted)');
    } else if (fmt === 'docx' || fmt === 'doc' || fmt === 'word') {
      const bytes = buildDocxBytes(title, `Saved on ${stamp}`, secs);
      await saveBytes(slug + '.docx', 'application/vnd.openxmlformats-officedocument.wordprocessingml.document', bytes, 'Word document (.docx) downloaded');
    } else if (fmt === 'html') {
      const body = secs.map(s => `<h2>${esc(s.title)}</h2>` + s.items.map(it => `<section class="c"><h3>${esc(it.title)}</h3><table>${it.rows.map(r => `<tr><th>${esc(r[0])}</th><td>${esc(r[1])}</td></tr>`).join('')}</table>` +
        (it.subSections || []).map(sub => `<h4>${esc(sub.heading)}</h4><table>${sub.rows.map(r => `<tr><th>${esc(r[0])}</th><td>${esc(r[1])}</td></tr>`).join('')}</table>`).join('') + `</section>`).join('')).join('');
      const html = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(title)}</title><style>
body{font-family:system-ui,Segoe UI,Roboto,sans-serif;background:#fff;color:#0f172a;margin:0;padding:1.2rem;line-height:1.45}
main{max-width:820px;margin:0 auto}h1{margin:.2rem 0}h2{margin:1.6rem 0 .6rem;color:#2563eb;border-bottom:2px solid #cbd5e1;padding-bottom:.3rem}h4{margin:.7rem 0 .25rem;color:#2563eb}
.warn{background:#fffbeb;border:1px solid #f59e0b;color:#92400e;padding:.6rem .8rem;border-radius:10px;font-size:.9rem}.m{color:#64748b}
.c{background:#fff;border:1px solid #e2e8f0;border-radius:14px;padding:.7rem .9rem;margin:.7rem 0;break-inside:avoid}.c h3{margin:.1rem 0 .4rem}
table{width:100%;border-collapse:collapse}th{text-align:left;width:36%;color:#64748b;font-weight:600;padding:.25rem .6rem .25rem 0;vertical-align:top}td{padding:.25rem 0;word-break:break-word;white-space:pre-wrap}
</style></head><body><main><h1>${esc(title)}</h1><p class="m">Saved on ${esc(stamp)}</p><p class="warn">This file is not encrypted. Keep it private and delete it when done.</p>${body}</main></body></html>`;
      await saveFile(slug + '.html', 'text/html', html);
    } else {
      const out = [title, `Saved on ${stamp}`, 'KEEP THIS FILE PRIVATE. It is not encrypted.', ''];
      secs.forEach(s => {
        out.push('='.repeat(48), s.title.toUpperCase(), '='.repeat(48), '');
        s.items.forEach(it => {
          out.push('# ' + it.title);
          it.rows.forEach(r => out.push('  ' + r[0] + ': ' + r[1]));
          (it.subSections || []).forEach(sub => { out.push('  [' + sub.heading + ']'); sub.rows.forEach(r => out.push('    ' + r[0] + ': ' + r[1])); });
          out.push('');
        });
      });
      await saveFile(slug + '.' + (fmt.replace(/[^a-z0-9]/g, '') || 'txt'), 'text/plain', out.join('\r\n'));
    }
    addLog('download', `Downloaded ${fmt.toUpperCase()} (${scope})`, `${totalSel} item(s)`, true);
    $('#downloadOverlay').hidden = true;
  }

  /* ---------------- Generic prompt (confirm / password) ---------------- */
  let promptResolve = null, promptValidate = null;
  function openPrompt({ title, text, needPassword, okLabel, validate }) {
    return new Promise(resolve => {
      promptResolve = resolve; promptValidate = validate || null;
      $('#promptTitle').textContent = title; $('#promptText').textContent = text || '';
      show($('#promptField'), !!needPassword); $('#promptInput').value = ''; $('#promptInput').type = 'password';
      const eye = $('[data-eye="promptInput"]'); if (eye) eye.textContent = 'Show';
      $('#promptError').textContent = '';
      $('#promptOk').textContent = okLabel || 'Continue';
      $('#promptOverlay').hidden = false;
      if (needPassword) setTimeout(() => $('#promptInput').focus(), 50);
    });
  }
  function closePrompt(val) { $('#promptOverlay').hidden = true; if (promptResolve) { const r = promptResolve; promptResolve = null; r(val); } }
  async function onPromptSubmit(e) {
    e.preventDefault();
    const val = $('#promptInput').value;
    if (promptValidate) {
      const btn = $('#promptOk'); btn.disabled = true;
      const msg = await promptValidate(val); btn.disabled = false;
      if (msg) { $('#promptError').textContent = msg; return; }
    }
    closePrompt(val || true);
  }

  /* ---------------- Generator ---------------- */
  function newGenerated() {
    const phrase = $('#gPhrase').checked;
    ['gLower', 'gUpper', 'gDigits', 'gSymbols', 'gEasy'].forEach(id => { $('#' + id).disabled = phrase; });
    $('#genLenLabel').textContent = phrase ? 'Words' : 'Length';
    const pw = phrase ? generatePassphrase(Math.max(4, Math.min(10, Math.round(+$('#genLen').value / 4)))) : generatePassword(+$('#genLen').value, {
      lower: $('#gLower').checked, upper: $('#gUpper').checked, digits: $('#gDigits').checked, symbols: $('#gSymbols').checked, easy: $('#gEasy').checked
    });
    $('#genOut').textContent = pw;
    const s = setMeter($('#genMeter'), pw); $('#genStrength').textContent = s.label; $('#genCrack').innerHTML = crackHtml(pw);
  }
  function openChecker(pw) {
    $('#chkInput').value = pw || ''; $('#chkInput').type = 'text'; $('#chkEye').textContent = 'Hide';
    renderChecker(); $('#checkOverlay').hidden = false;
    if (!pw) setTimeout(() => $('#chkInput').focus(), 60);
  }
  function setupBack() {
    // One history entry is kept only while a dialog is open, so the phone Back button closes the dialog
    // instead of leaving the app. State is re-synced after every pop so quick open/close cycles cannot drift.
    let armed = false, ignore = 0;
    const vis = () => $$('.overlay').filter(o => !o.hidden);
    const arm = () => { history.pushState({ kn: 1 }, ''); armed = true; };
    new MutationObserver(() => {
      const n = vis().length;
      if (n > 0 && !armed) arm();
      else if (n === 0 && armed) { armed = false; ignore++; history.back(); }
    }).observe(document.body, { subtree: true, attributes: true, attributeFilter: ['hidden'] });
    window.addEventListener('popstate', () => {
      if (ignore > 0) {
        ignore--;
        if (ignore === 0 && vis().length > 0) arm();   // a dialog re-opened while our own back() was pending
        return;
      }
      armed = false;                                    // the user's Back consumed our entry
      const o = vis().pop(); if (!o) return;
      closeOv(o);                                       // observer re-arms if more dialogs remain
    });
  }
  function openGen(target) {
    genTarget = target; $('#genUse').textContent = (target === 'entry' || target === 'email' || target === 'app') ? 'Use this' : 'Copy';
    $('#genLenVal').textContent = $('#genLen').value; newGenerated(); $('#genOverlay').hidden = false;
  }

  /* ---------------- Settings ---------------- */
  function openSettings() {
    $('#sampleBtn').textContent = hasSamples() ? 'Remove sample data' : 'Add sample data';
    refreshStorageInfo();
    $('#sName').value = prefs.name || '';
    refreshDecoyUI();
    setSelectOther($('#sAutolock'), $('#sAutolockCustom'), String(prefs.autolock), ['1', '2', '5', '10', '30']);
    setSelectOther($('#sClip'), $('#sClipCustom'), String(prefs.clipSec), ['10', '20', '30', '60']);
    setSelectOther($('#sShakeSens'), $('#sShakeCustom'), String(prefs.shakeSensitivity || 'medium'), ['low', 'medium', 'high']);
    setSelectOther($('#sDocQuota'), $('#sDocQuotaCustom'), String(prefs.docQuotaMB || 250), ['50', '100', '250', '500', '1024']);
    $('#sLockHide').checked = !!prefs.lockHide;
    $('#sBlockScreenshots').checked = !!prefs.blockScreenshots;
    $('#sPanicShake').checked = !!prefs.panicShake;
    show($('#motionPermBtn'), typeof DeviceMotionEvent !== 'undefined' && typeof DeviceMotionEvent.requestPermission === 'function');
    updateScreenshotStatusText();
    refreshBioUI();
    $('#settingsOverlay').hidden = false;
  }

  async function saveFile(name, mime, text) {
    const bytes = enc.encode(text);
    return saveBytes(name, mime, bytes, 'File downloaded');
  }
  async function exportBackup() {
    const ok = await confirmMasterPassword('Confirm password to export backup', 'Enter your master password to confirm exporting an encrypted backup of your vault and documents.', 'Export backup');
    if (!ok) return;
    const raw = localStorage.getItem(storeKey()); if (!raw) return;
    const d = new Date(), p = n => String(n).padStart(2, '0');
    state.lastBackup = Date.now();
    addLog('download', 'Exported encrypted backup', 'Includes vault & encrypted documents');
    await persist();
    const okSave = await saveFile(`keynest-backup-${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}.json`, 'application/json', await backupText(localStorage.getItem(storeKey())));
    if (okSave) renderBackupReminder();
  }
  function validBlob(b) { return b && b.app === 'keynest' && b.salt && b.iv && b.ct && Number.isInteger(b.iter) && b.iter >= 10000 && b.iter <= 5000000; }
  let promptResult = null;
  async function onImportFile(file) {
    if (!file) return;
    let blob; try { blob = JSON.parse(await file.text()); } catch (e) { blob = null; }
    if (!validBlob(blob)) { toast('That is not a KeyNest backup'); return; }
    if (!state.unlocked) {
      if (hasVault()) { toast('Unlock first, then import from Settings'); return; }
      await restoreFresh(blob); showLock('Backup restored. Enter that backup\'s master password.'); toast('Backup restored'); return;
    }
    const ok = await openPrompt({
      title: 'Import backup', text: 'Enter the master password this backup was made with. Items you don\'t already have will be added.',
      needPassword: true, okLabel: 'Import',
      validate: async pw => { try { promptResult = await decryptBlob(blob, pw); return null; } catch (e) { return 'That is not the right password for this backup.'; } }
    });
    if (ok === null) return;
    const have = new Set(state.entries.map(e => e.id + '|' + e.name + '|' + e.email + '|' + e.username + '|' + e.password));
    let added = 0;
    (promptResult.data.entries || []).forEach(e => {
      const sig = e.id + '|' + e.name + '|' + e.email + '|' + e.username + '|' + e.password;
      if (have.has(sig) || state.entries.some(x => x.id === e.id)) return;
      state.entries.push(e); added++;
    });
    const bd = promptResult.data; promptResult = null;
    let extra = 0;
    (bd.profile || []).forEach(c => { if (c && TPLS[c.tpl] && !state.cards.some(x => x.id === c.id)) { state.cards.push(c); extra++; } });
    (bd.emails || []).forEach(em => { if (em && !state.emails.some(x => x.id === em.id)) { state.emails.push(em); extra++; } });
    (bd.apps || []).forEach(a => { if (a && !state.apps.some(x => x.id === a.id)) { state.apps.push(a); extra++; } });
    extra += await mergeDocs(bd, blob);
    addLog('add', 'Imported backup', `${added + extra} new item(s)`);
    await persist(); renderAll();
    const n = added + extra; toast(n ? `Imported ${n} ${n === 1 ? 'item' : 'items'}` : 'Nothing new to import');
  }

  async function onChangePw(e) {
    e.preventDefault();
    const err = $('#changeError'); err.textContent = '';
    const oldPw = $('#cOld').value, n1 = $('#cNew').value, n2 = $('#cNew2').value;
    if (!oldPw || !n1) { err.textContent = 'Fill in all the fields.'; return; }
    if (n1.length < 8 || strength(n1).score < 2) { err.textContent = 'The new password is too weak. Use 8+ characters with some variety.'; return; }
    if (n1 !== n2) { err.textContent = 'The new passwords do not match.'; return; }
    const btn = $('#changeSubmit'); btn.disabled = true; btn.textContent = 'Working…';
    try {
      try { await decryptBlob(JSON.parse(localStorage.getItem(storeKey())), oldPw); }
      catch (ex) { err.textContent = 'The current password is not right.'; return; }
      state.salt = crypto.getRandomValues(new Uint8Array(16)); state.iter = ITER;
      state.key = await deriveKey(n1, state.salt, state.iter);
      await updateBioSecretOnPwChange(n1);
      addLog('settings', 'Changed master password', '');
      await persist(); $('#changeOverlay').hidden = true; toast('Master password changed');
    } finally { btn.disabled = false; btn.textContent = 'Change password'; }
  }
  async function wipeAll() {
    const ok = await openPrompt({
      title: 'Erase everything?', text: 'This deletes your vault from this device for good. Enter your master password to confirm.',
      needPassword: true, okLabel: 'Erase',
      validate: async pw => { try { await decryptBlob(JSON.parse(localStorage.getItem(storeKey())), pw); return null; } catch (e) { return 'That is not the right password.'; } }
    });
    if (ok === null) return;
    if (state.decoy) {            // never touch the real vault from the decoy
      localStorage.removeItem(DECOY_KEY);
      resetStateMemory(); clearDOMSensitive();
      showLock('Vault erased. Enter your master password.');
      return;
    }
    try { await idbClear(); await bioDel(); } catch (e) { /* ignore */ }
    prefs.bioEnabled = false; savePrefs();
    localStorage.removeItem(V_KEY); localStorage.removeItem(DECOY_KEY);
    resetStateMemory(); clearDOMSensitive();
    showLock('Vault erased. You can create a new one.');
  }

  /* ---------------- Shake Panic Lock Sensor ---------------- */
  function handleMotion(ev) {
    if (!state.unlocked || !prefs.panicShake) return;
    const acc = ev.accelerationIncludingGravity || ev.acceleration;
    if (!acc || acc.x == null) return;
    if (!prevAcc) { prevAcc = { x: acc.x, y: acc.y, z: acc.z }; return; }
    const delta = Math.abs(acc.x - prevAcc.x) + Math.abs(acc.y - prevAcc.y) + Math.abs(acc.z - prevAcc.z);
    prevAcc = { x: acc.x, y: acc.y, z: acc.z };
    const sens = prefs.shakeSensitivity;
    const thresh = sens === 'high' ? 17 : sens === 'low' ? 32 : !isNaN(+sens) ? +sens : 23;
    const now = Date.now();
    if (delta > thresh) {
      if (now - lastShakeAt > 180) {
        shakeCount = (now - lastShakeAt < 900) ? shakeCount + 1 : 1;
        lastShakeAt = now;
        if (shakeCount >= 3) { shakeCount = 0; panicLock(); }
      }
    }
  }

  /* ---------------- Events ---------------- */
  function bind() {
    $('#lockForm').addEventListener('submit', onLockSubmit);
    $('#bioUnlockBtn').addEventListener('click', unlockWithBiometric);
    $('#masterInput').addEventListener('input', () => {
      if (hasVault()) return;
      const pw = $('#masterInput').value, s = setMeter($('#masterMeter'), pw);
      $('#masterHint').textContent = pw ? s.label + (s.score < 2 ? '. Add length or variety.' : '') : 'Use 8+ characters. A short sentence works well.';
    });
    $('#restoreLink').addEventListener('click', () => { guardUntil = Date.now() + 90000; $('#importInput').click(); });

    $$('[data-eye]').forEach(b => b.addEventListener('click', () => {
      const i = document.getElementById(b.dataset.eye); const t = i.type === 'password';
      i.type = t ? 'text' : 'password'; b.textContent = t ? 'Hide' : 'Show';
    }));
    $$('[data-close]').forEach(b => b.addEventListener('click', () => closeOv(document.getElementById(b.dataset.close))));
    $$('.overlay').forEach(o => o.addEventListener('click', ev => { if (ev.target === o) closeOv(o); }));
    document.addEventListener('keydown', ev => {
      // Panic lock shortcuts: Shift+Escape, Ctrl+Shift+L, Meta+Shift+L, Alt+Shift+L
      if (state.unlocked && ((ev.shiftKey && ev.key === 'Escape') || ((ev.ctrlKey || ev.metaKey || ev.altKey) && ev.shiftKey && ev.key.toLowerCase() === 'l'))) {
        ev.preventDefault(); panicLock(); return;
      }
      if (ev.key === 'Escape') {
        $$('.overlay').forEach(o => { if (!o.hidden) closeOv(o); });
        $('#themePop').hidden = true;
      }
    });

    $('#themeBtn').addEventListener('click', ev => { ev.stopPropagation(); const p = $('#themePop'); p.hidden = !p.hidden; });
    $('#themePop').addEventListener('click', ev => {
      const b = ev.target.closest('.theme-dot'); if (!b) return; applyTheme(b.dataset.theme); $('#themePop').hidden = true;
    });
    document.addEventListener('click', ev => { if (!ev.target.closest('#themePop') && !ev.target.closest('#themeBtn')) $('#themePop').hidden = true; });

    $('#settingsBtn').addEventListener('click', openSettings);
    $('#activityBtn').addEventListener('click', openActivityLog);
    $('#downloadBtn').addEventListener('click', () => openDownloadCenter('all', null));
    $('#panicBtn').addEventListener('click', panicLock);
    $('#lockBtn').addEventListener('click', () => lock('Vault locked.', 'Manual lock'));
    $('#addBtn').addEventListener('click', addForTab);
    $('#emptyAdd').addEventListener('click', addForTab);
    $('#attentionBtn').addEventListener('click', openReport);

    // Clickable summary shortcuts
    $('#statBtn1').addEventListener('click', () => { if (state.tab === 'accounts') setView('all'); });
    $('#statBtn2').addEventListener('click', () => { if (state.tab === 'accounts') setView('emails'); });
    $('#statBtn3').addEventListener('click', () => { if (state.tab === 'accounts') setView('apps'); });
    $('#statBtn4').addEventListener('click', () => { if (state.tab === 'accounts') openReport(); });

    $('#searchInput').addEventListener('input', ev => { state.q = ev.target.value; renderAll(); });
    $('#searchMode').addEventListener('change', ev => {
      state.searchMode = ev.target.value; state.smartCat = ''; state.smartCustom = ''; state.smartDate = '';
      renderAll();
    });
    $('#smartBar').addEventListener('change', ev => {
      if (ev.target.id === 'smartCatSel') { state.smartCat = ev.target.value; renderAll(); }
      if (ev.target.id === 'smartDatePick') { state.smartDate = ev.target.value; renderAll(); }
    });
    $('#smartBar').addEventListener('input', ev => {
      if (ev.target.id === 'smartCustomInp') { state.smartCustom = ev.target.value; renderAll(); }
      if (ev.target.id === 'smartDateInp') { state.smartDate = ev.target.value; renderAll(); }
    });
    $('#smartBar').addEventListener('click', ev => {
      const b = ev.target.closest('[data-scustom]');
      if (b) { state.smartCustom = state.smartCustom === b.dataset.scustom ? '' : b.dataset.scustom; renderAll(); return; }
      if (ev.target.id === 'smartCustomClr') { state.smartCustom = ''; renderAll(); }
      if (ev.target.id === 'smartDateClr') { state.smartDate = ''; renderAll(); }
    });

    $$('.seg').forEach(s => s.addEventListener('click', () => setView(s.dataset.view)));
    $('#chips').addEventListener('click', ev => {
      const c = ev.target.closest('.chip'); if (!c) return;
      if (state.tab === 'info') state.ifilter = c.dataset.filter;
      else if (state.tab === 'docs') { state.dfilter = c.dataset.filter; state.dtypeFilter = ''; }
      else state.filter = c.dataset.filter;
      renderAll();
    });

    // Pinned Top-6 Dock actions
    $('#pinnedDock').addEventListener('click', async ev => {
      const t = ev.target.closest('[data-pin-act]'); if (!t) return;
      const act = t.dataset.pinAct, id = t.dataset.id, kind = t.dataset.kind;
      if (act === 'autopin') { await autoPinMostUsed(); return; }
      if (act === 'pin' || act === 'unpin') { await togglePin(kind, id); return; }
      if (act === 'copy-pass') { const e = state.entries.find(x => x.id === id); if (e) copyText(e.password, 'Password', e.name, e); }
      else if (act === 'copy-email') { const e = state.entries.find(x => x.id === id); if (e) copyText(e.email, 'Email', e.name, e); }
      else if (act === 'copy-user') { const e = state.entries.find(x => x.id === id); if (e) copyText(e.username, 'Username', e.name, e); }
      else if (act === 'em-copy') { const em = state.emails.find(x => x.id === id); if (em) copyText(em.email, 'Email', em.email, em); }
      else if (act === 'em-pass') { const em = state.emails.find(x => x.id === id); if (em) copyText(em.password, 'Email password', em.email, em); }
      else if (act === 'info-copy') { const c = state.cards.find(x => x.id === id); if (c) copyDetails(c); }
      else if (act === 'app-copy') { const a = state.apps.find(x => x.id === id); if (a) copyText(a.name, 'App name', a.name, a); }
      else if (act === 'app-pass') { const a = state.apps.find(x => x.id === id); if (a) copyText(a.password, 'Password', a.name, a); }
      else if (act === 'app-email') { const a = state.apps.find(x => x.id === id); if (a) copyText(a.emailRef, 'Email', a.name, a); }
      else if (act === 'app-user') { const a = state.apps.find(x => x.id === id); if (a) copyText(a.username, 'Username', a.name, a); }
      else if (act === 'doc-view') { openDoc(id); }
      else if (act === 'jump') {
        state.q = ''; $('#searchInput').value = ''; state.searchMode = 'all'; $('#searchMode').value = 'all';
        if (kind === 'account') { state.tab = 'accounts'; setView('all'); state.openId = id; state.filter = 'all'; renderAll(); }
        else if (kind === 'email') { state.tab = 'accounts'; setView('emails'); state.openEmailId = id; renderAll(); }
        else if (kind === 'app') { state.tab = 'accounts'; setView('apps'); state.openAppId = id; renderAll(); }
        else if (kind === 'info') { state.tab = 'info'; state.openInfo = id; state.ifilter = 'all'; renderAll(); }
        else if (kind === 'doc') { state.tab = 'docs'; state.dfilter = 'all'; renderAll(); openDoc(id); }
        const el = document.querySelector(`.card[data-id="${id}"]`); if (el) el.scrollIntoView({ block: 'center' });
      }
    });

    $('#backupRemind').addEventListener('click', ev => { if (ev.target.id === 'remindBackupBtn') exportBackup(); });
    $('#secRemind').addEventListener('click', ev => {
      const b = ev.target.closest('[data-sr]'); if (!b) return;
      if (b.dataset.sr === 'report') openReport();
      else if (b.dataset.sr === 'hide') { state.remindHidden = true; renderSecurityReminders(); }
      else if (b.dataset.sr === 'ack') { state.unlockNotice = null; renderSecurityReminders(); }
    });

    // Accounts actions
    const onAct = async ev => {
      const t = ev.target.closest('[data-act]'); if (!t) return;
      const act = t.dataset.act, id = t.dataset.id;
      if (act === 'copy-egroup') { copyText(t.dataset.email, 'Email', t.dataset.email); return; }
      if (act === 'copy-em-pass') { const em = state.emails.find(x => x.id === id); if (em) copyText(em.password, 'Email password', em.email, em); return; }
      const e = state.entries.find(x => x.id === id); if (!e) return;
      if (act === 'toggle') { state.openId = state.openId === id ? null : id; if (state.openId) bumpUsage(e); clearRevealed(id); renderAll(); }
      else if (act === 'edit') openEntry(e.id);
      else if (act === 'pin') await togglePin('account', e.id);
      else if (act === 'download') openDownloadCenter('single', { kind: 'account', id: e.id, title: e.name });
      else if (act === 'copy-pass') copyText(e.password, 'Password', e.name, e);
      else if (act === 'copy-fullname') copyText(e.fullName, 'Name', e.name, e);
      else if (act === 'copy-user') copyText(e.username, 'Username / ID', e.name, e);
      else if (act === 'copy-email') copyText(e.email, 'Email', e.name, e);
      else if (act === 'copy-phone') copyText(e.phone, 'Phone', e.name, e);
      else if (act === 'copy-rec') copyText(e.recovery, 'Recovery email', e.name, e);
      else if (act === 'copy-dob') copyText(e.dob, 'Date of birth', e.name, e);
      else if (act === 'copy-url') copyText(e.url, 'Website URL', e.name, e);
      else if (act === 'copy-notes') copyText(e.notes, 'Notes', e.name, e);
      else if (act === 'copy-totp') { const c = await totp(e.totp); if (c) copyText(c, '2-step code', e.name, e); else toast('That authenticator key is not valid'); }
      else if (act === 'copy-qa') copyText((e.qa[+t.dataset.i] || {}).a, 'Answer', e.name, e);
      else if (act === 'copy-cf') { const x = (e.custom || [])[+t.dataset.i] || {}; copyText(x.value, x.label || 'Field', e.name, e); }
      else if (act === 'copy-old') copyText((e.history[+t.dataset.i] || {}).pw, 'Old password', e.name, e);
      else if (act === 'cs-reveal') toggleReveal(t.dataset.k);
      else if (act === 'cs-copy') { const x = ((e.customSections || [])[+t.dataset.si] || { items: [] }).items[+t.dataset.ii] || {}; copyText(x.value, x.label || 'Detail', e.name, e); }
      else if (act === 'reveal-qa' || act === 'reveal-cf' || act === 'reveal-old') {
        const k = e.id + ':' + (act === 'reveal-qa' ? 'qa' : act === 'reveal-cf' ? 'cf' : 'h') + t.dataset.i;
        toggleReveal(k);
      } else if (act === 'reveal') toggleReveal(e.id + ':pw');
      else if (act === 'open-from-email') { setView('all'); state.openId = e.id; state.q = ''; $('#searchInput').value = ''; state.filter = 'all'; renderAll(); const el = document.querySelector(`.card[data-id="${e.id}"]`); if (el) el.scrollIntoView({ block: 'center' }); }
    };
    $('#list').addEventListener('click', onAct);
    $('#emailView').addEventListener('click', onAct);

    // My Emails actions
    $('#emailsDash').addEventListener('click', ev => {
      if (ev.target.id === 'emQuickOpen') { openEmailModal(null); return; }
      const d = ev.target.closest('[data-em-discover]');
      if (d) openEmailModal(null, d.dataset.emDiscover);
    });
    $('#emailsList').addEventListener('click', async ev => {
      const t = ev.target.closest('[data-em-act]'); if (!t) return;
      const act = t.dataset.emAct, id = t.dataset.id;
      if (act === 'jump-acc') { setView('all'); state.openId = id; renderAll(); return; }
      const em = state.emails.find(x => x.id === id); if (!em) return;
      if (act === 'toggle') { state.openEmailId = state.openEmailId === id ? null : id; if (state.openEmailId) bumpUsage(em); clearRevealed(id); renderAll(); }
      else if (act === 'edit') openEmailModal(em.id);
      else if (act === 'pin') await togglePin('email', em.id);
      else if (act === 'download') openDownloadCenter('single', { kind: 'email', id: em.id, title: em.email });
      else if (act === 'copy-email') copyText(em.email, 'Email', em.email, em);
      else if (act === 'copy-pass') copyText(em.password, 'Email password', em.email, em);
      else if (act === 'copy-purpose') copyText(emailPurposeLabel(em), 'Purpose', em.email, em);
      else if (act === 'copy-notes') copyText(em.notes, 'Notes', em.email, em);
      else if (act === 'reveal') toggleReveal(em.id + ':pw');
      else if (act === 'cs-reveal') toggleReveal(t.dataset.k);
      else if (act === 'cs-copy') { const x = ((em.customSections || [])[+t.dataset.si] || { items: [] }).items[+t.dataset.ii] || {}; copyText(x.value, x.label || 'Detail', em.email, em); }
    });

    // Mobile Apps actions
    $('#appsDash').addEventListener('click', async ev => {
      if (ev.target.id !== 'syncAppsBtn') return;
      const haveLow = new Set(state.apps.map(x => x.name.trim().toLowerCase()));
      let count = 0; const now = Date.now();
      state.entries.forEach(e => {
        if (!e.name || haveLow.has(e.name.trim().toLowerCase())) return;
        haveLow.add(e.name.trim().toLowerCase());
        state.apps.push({ id: uid(), name: e.name.trim(), fullName: e.fullName || '', username: e.username || '', password: e.password || '', phone: e.phone || '', category: accountCatLabel(e), categoryCustom: '', purpose: e.url || '', emailRef: e.email || '', userDate: e.userDate || '', customSections: [], notes: '', pinned: false, created: now, updated: now, useCount: 0 });
        count++;
      });
      if (count) { addLog('add', 'Imported apps from Accounts', `${count} app(s)`); await persist(); renderAll(); toast(`Imported ${count} mobile apps (arranged A–Z)`); }
    });
    $('#appsList').addEventListener('click', async ev => {
      const t = ev.target.closest('[data-ma-act]'); if (!t) return;
      const act = t.dataset.maAct, id = t.dataset.id;
      const a = state.apps.find(x => x.id === id); if (!a) return;
      if (act === 'toggle') { state.openAppId = state.openAppId === id ? null : id; if (state.openAppId) bumpUsage(a); clearRevealed(id); renderAll(); }
      else if (act === 'edit') openAppModal(a.id);
      else if (act === 'pin') await togglePin('app', a.id);
      else if (act === 'download') openDownloadCenter('single', { kind: 'app', id: a.id, title: a.name });
      else if (act === 'copy-name') copyText(a.name, 'App name', a.name, a);
      else if (act === 'copy-fullname') copyText(a.fullName, 'Name', a.name, a);
      else if (act === 'copy-user') copyText(a.username, 'Username', a.name, a);
      else if (act === 'copy-pass') copyText(a.password, 'Password', a.name, a);
      else if (act === 'copy-phone') copyText(a.phone, 'Phone', a.name, a);
      else if (act === 'copy-purpose') copyText(a.purpose, 'Purpose', a.name, a);
      else if (act === 'copy-email') copyText(a.emailRef, 'Email', a.name, a);
      else if (act === 'copy-notes') copyText(a.notes, 'Notes', a.name, a);
      else if (act === 'reveal') toggleReveal(a.id + ':pw');
      else if (act === 'cs-reveal') toggleReveal(t.dataset.k);
      else if (act === 'cs-copy') { const x = ((a.customSections || [])[+t.dataset.si] || { items: [] }).items[+t.dataset.ii] || {}; copyText(x.value, x.label || 'Detail', a.name, a); }
    });

    // Entry/Email/App form wiring
    $('#entryForm').addEventListener('submit', saveEntry);
    $('#fCategory').addEventListener('change', () => show($('#fCategoryCustom'), $('#fCategory').value === 'other'));
    $('#fMethod').addEventListener('change', onMethodChange);
    bindSelectOther($('#emPurpose'), $('#emPurposeCustom'), 'Others');
    bindSelectOther($('#maCat'), $('#maCatCustom'), 'Others');
    $('#fPass').addEventListener('input', onPassInput);
    $('#emPass').addEventListener('input', onEmPassInput);
    $('#maPass').addEventListener('input', onMaPassInput);
    $('#deleteBtn').addEventListener('click', deleteEntry);
    $('#emailForm').addEventListener('submit', saveEmailModal);
    $('#emDelete').addEventListener('click', deleteEmailModal);
    $('#appForm').addEventListener('submit', saveAppModal);
    $('#maDelete').addEventListener('click', deleteAppModal);

    $('#genBtn').addEventListener('click', () => openGen('entry'));
    $('#emGenBtn').addEventListener('click', () => openGen('email'));
    $('#maGenBtn').addEventListener('click', () => openGen('app'));
    $('#openGenBtn').addEventListener('click', () => { $('#settingsOverlay').hidden = true; openGen('copy'); });
    $('#gPhrase').addEventListener('change', newGenerated);
    $('#checkBtn').addEventListener('click', () => openChecker(''));
    $('#fFullCheck').addEventListener('click', () => openChecker($('#fPass').value));
    $('#chkInput').addEventListener('input', renderChecker);
    $('#chkEye').addEventListener('click', () => { const i = $('#chkInput'); const h = i.type === 'text'; i.type = h ? 'password' : 'text'; $('#chkEye').textContent = h ? 'Show' : 'Hide'; });
    $('#chkClear').addEventListener('click', () => { $('#chkInput').value = ''; renderChecker(); $('#chkInput').focus(); });
    $('#chkGen').addEventListener('click', () => { $('#checkOverlay').hidden = true; openGen('copy'); });
    setupBack();
    $('#genAgain').addEventListener('click', newGenerated);
    $('#genLen').addEventListener('input', () => { $('#genLenVal').textContent = $('#genLen').value; newGenerated(); });
    ['gLower', 'gUpper', 'gDigits', 'gSymbols', 'gEasy'].forEach(id => document.getElementById(id).addEventListener('change', newGenerated));
    $('#genUse').addEventListener('click', () => {
      const pw = $('#genOut').textContent;
      if (genTarget === 'entry') { $('#fPass').value = pw; $('#fPass').type = 'text'; onPassInput(); }
      else if (genTarget === 'email') { $('#emPass').value = pw; $('#emPass').type = 'text'; onEmPassInput(); }
      else if (genTarget === 'app') { $('#maPass').value = pw; $('#maPass').type = 'text'; onMaPassInput(); }
      else copyText(pw, 'Password');
      $('#genOverlay').hidden = true;
    });

    // Settings controls + "Others" custom inputs
    let nameTimer = null;
    $('#sName').addEventListener('input', ev => {
      prefs.name = ev.target.value.trim(); savePrefs(); tick();
      clearTimeout(nameTimer); nameTimer = setTimeout(() => { if (state.unlocked) persist(); }, 600);
    });
    const bindSettingNum = (sel, inp, key, min, max, fallback, onAfter) => {
      bindSelectOther(sel, inp);
      const apply = () => {
        const raw = readSelectOther(sel, inp, String(fallback));
        let num = +raw;
        if (isNaN(num) || num < min || num > max) num = fallback;
        prefs[key] = num; savePrefs(); if (onAfter) onAfter();
      };
      sel.addEventListener('change', apply);
      inp.addEventListener('input', apply);
    };
    bindSettingNum($('#sAutolock'), $('#sAutolockCustom'), 'autolock', 1, 240, 5, resetIdle);
    bindSettingNum($('#sClip'), $('#sClipCustom'), 'clipSec', 5, 300, 20);
    bindSettingNum($('#sDocQuota'), $('#sDocQuotaCustom'), 'docQuotaMB', 10, 5120, 250, () => { if (state.tab === 'docs') renderAll(); });
    bindSelectOther($('#sShakeSens'), $('#sShakeCustom'));
    const applyShake = () => {
      prefs.shakeSensitivity = readSelectOther($('#sShakeSens'), $('#sShakeCustom'), 'medium');
      savePrefs();
    };
    $('#sShakeSens').addEventListener('change', applyShake);
    $('#sShakeCustom').addEventListener('input', applyShake);

    $('#sLockHide').addEventListener('change', ev => { prefs.lockHide = ev.target.checked; savePrefs(); });
    $('#sBlockScreenshots').addEventListener('change', ev => {
      prefs.blockScreenshots = ev.target.checked; savePrefs();
      syncScreenshotBlock(); updateScreenshotStatusText();
      addLog('settings', `Screenshot blocking ${prefs.blockScreenshots ? 'enabled' : 'disabled'}`, '', true);
    });
    $('#sPanicShake').addEventListener('change', ev => { prefs.panicShake = ev.target.checked; savePrefs(); });
    $('#bioSetupBtn').addEventListener('click', setupOrToggleBiometric);
    $('#motionPermBtn').addEventListener('click', async () => {
      try {
        const r = await DeviceMotionEvent.requestPermission();
        toast(r === 'granted' ? 'Shake sensor enabled' : 'Motion permission denied');
      } catch (e) { toast('Could not enable shake sensor'); }
    });

    $('#exportBtn').addEventListener('click', exportBackup);
    $('#importBtn').addEventListener('click', () => { if (state.decoy) { toast('Import is not available here'); return; } guardUntil = Date.now() + 90000; $('#importInput').click(); });
    $('#importInput').addEventListener('change', ev => { const f = ev.target.files && ev.target.files[0]; ev.target.value = ''; onImportFile(f); });
    $('#openDownloadCenter').addEventListener('click', () => { $('#settingsOverlay').hidden = true; openDownloadCenter('all', null); });
    $('#openLogBtn').addEventListener('click', () => { $('#settingsOverlay').hidden = true; openActivityLog(); });
    $('#changePwBtn').addEventListener('click', () => {
      $('#cOld').value = $('#cNew').value = $('#cNew2').value = ''; $('#changeError').textContent = ''; $('#cMeter').style.width = '0';
      $('#changeOverlay').hidden = false;
    });
    $('#cNew').addEventListener('input', () => setMeter($('#cMeter'), $('#cNew').value));
    $('#changeForm').addEventListener('submit', onChangePw);
    $('#wipeBtn').addEventListener('click', wipeAll);
    $('#promptForm').addEventListener('submit', onPromptSubmit);

    // Download Center events
    bindSelectOther($('#dlFormat'), $('#dlFormatCustom'));
    $('#dlScope').addEventListener('change', renderDownloadScopeUI);
    $('#dlSelAll').addEventListener('click', () => { $$('.dl-cb, [data-dlg]', $('#dlTree')).forEach(c => c.checked = true); updateDlCount(); });
    $('#dlSelNone').addEventListener('click', () => { $$('.dl-cb, [data-dlg]', $('#dlTree')).forEach(c => c.checked = false); updateDlCount(); });
    $('#dlTree').addEventListener('change', ev => {
      if (ev.target.dataset.dlg) {
        const gk = ev.target.dataset.dlg, on = ev.target.checked;
        $$(`.dl-cb[data-kind="${gk}"]`, $('#dlTree')).forEach(c => c.checked = on);
      }
      updateDlCount();
    });
    $('#downloadForm').addEventListener('submit', executeDownload);

    // Activity log events
    $('#logChips').addEventListener('click', ev => {
      const b = ev.target.closest('[data-logf]'); if (!b) return;
      state.logFilter = b.dataset.logf; renderLogs();
    });
    $('#logSearch').addEventListener('input', ev => { state.logQ = ev.target.value; renderLogs(); });
    $('#clearLogBtn').addEventListener('click', async () => {
      const ok = await openPrompt({ title: 'Clear activity log?', text: 'This will remove recorded log entries from your vault.', okLabel: 'Clear' });
      if (ok === null) return;
      state.logs = []; await persist(); renderLogs(); toast('Activity log cleared');
    });

    // Global idle, visibility & privacy shield
    ['pointerdown', 'keydown', 'scroll', 'touchstart'].forEach(t => document.addEventListener(t, resetIdle, { passive: true, capture: true }));
    document.addEventListener('visibilitychange', () => {
      if (document.hidden && state.unlocked && prefs.lockHide && Date.now() > guardUntil) lock('Locked when you left the app.', 'Locked on leaving app');
    });
    window.addEventListener('blur', () => {
      if (state.unlocked && prefs.blockScreenshots && Date.now() > guardUntil && !hasAndroidBio()) show($('#privacyVeil'), true);
    });
    window.addEventListener('focus', () => show($('#privacyVeil'), false));
    $('#privacyVeil').addEventListener('click', () => show($('#privacyVeil'), false));
    window.addEventListener('devicemotion', handleMotion);
    bindScreenshotWatch();
    bindSecurityExtras();
  }

  function bindExtras() {
    $('#addQa').addEventListener('click', () => { $('#qaList').insertAdjacentHTML('beforeend', qaRow()); const q = $$('#qaList .qa-q'); q[q.length - 1].focus(); });
    $('#addCf').addEventListener('click', () => { $('#cfList').insertAdjacentHTML('beforeend', cfRow()); const q = $$('#cfList .cf-l'); q[q.length - 1].focus(); });
    $('#addEntryCs').addEventListener('click', () => addCsBlock($('#entryCsList')));
    $('#addEmCs').addEventListener('click', () => addCsBlock($('#emCsList')));
    $('#addMaCs').addEventListener('click', () => addCsBlock($('#maCsList')));
    $('#addDocCs').addEventListener('click', () => addCsBlock($('#docCsList')));

    wireCsDelegates($('#entryForm'));
    wireCsDelegates($('#emailForm'));
    wireCsDelegates($('#appForm'));
    wireCsDelegates($('#docForm'));

    $('#sortSelect').addEventListener('change', ev => { state.sort = ev.target.value; renderAll(); });
    $('#reportBody').addEventListener('click', ev => {
      const b = ev.target.closest('[data-act="report-open"]'); if (!b) return;
      $('#reportOverlay').hidden = true; openEntry(b.dataset.id);
    });
    $('#csvBtn').addEventListener('click', exportCsv);
    $('#sampleBtn').addEventListener('click', toggleSamples);
    $('#emptySample').addEventListener('click', addSamples);
    setInterval(updateTotp, 1000);
  }

  /* =========================================================
     MY INFO + DOCUMENTS
     ========================================================= */
  const GROUPS = [['me', '🙋', 'Me'], ['ids', '🪪', 'IDs'], ['money', '🏦', 'Money'], ['edu', '🎓', 'Education'], ['life', '🧰', 'Life & work']];
  const LISTS = {
    dlStates: ['Andhra Pradesh', 'Arunachal Pradesh', 'Assam', 'Bihar', 'Chhattisgarh', 'Goa', 'Gujarat', 'Haryana', 'Himachal Pradesh', 'Jharkhand', 'Karnataka', 'Kerala', 'Madhya Pradesh', 'Maharashtra', 'Manipur', 'Meghalaya', 'Mizoram', 'Nagaland', 'Odisha', 'Punjab', 'Rajasthan', 'Sikkim', 'Tamil Nadu', 'Telangana', 'Tripura', 'Uttar Pradesh', 'Uttarakhand', 'West Bengal', 'Delhi', 'Jammu and Kashmir', 'Ladakh', 'Chandigarh', 'Puducherry', 'Others'],
    dlBanks: ['State Bank of India', 'HDFC Bank', 'ICICI Bank', 'Punjab National Bank', 'Bank of Baroda', 'Axis Bank', 'Canara Bank', 'Union Bank of India', 'Kotak Mahindra Bank', 'Bank of India', 'IDBI Bank', 'IndusInd Bank', 'Yes Bank', 'India Post Payments Bank', 'Others'],
    dlBoards: ['CBSE', 'ICSE / ISC', 'UP Board', 'State Board', 'NIOS', 'Others'],
    dlRelations: ['Father', 'Mother', 'Brother', 'Sister', 'Guardian', 'Friend', 'Relative', 'Others']
  };

  const f = (k, label, o) => Object.assign({ k, label }, o || {});
  const H = t => ({ h: t });
  const ageFrom = iso => {
    const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(iso || ''); if (!m) return null;
    const now = new Date(); let a = now.getFullYear() - (+m[1]);
    if ((now.getMonth() + 1) * 100 + now.getDate() < (+m[2]) * 100 + (+m[3])) a--;
    return a >= 0 && a < 130 ? a : null;
  };
  const ageText = iso => { const a = ageFrom(iso); return a == null ? '' : a + (a === 1 ? ' year' : ' years'); };
  const fmtISO = v => {
    const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(v || ''); if (!m) return v || '';
    return new Date(+m[1], +m[2] - 1, +m[3]).toLocaleDateString('en-IN', { day: 'numeric', month: 'short', year: 'numeric' });
  };
  const isoDay = t => new Date(t).toISOString().slice(0, 10);
  const squash = v => String(v || '').replace(/\s/g, '');
  const last4 = v => { const s = squash(v); return s ? '••' + s.slice(-4) : ''; };
  const maskVal = v => { const s = squash(v); return s.length >= 8 ? '•••• ' + s.slice(-4) : '••••••'; };
  const fmtSize = n => n < 1024 ? n + ' B' : n < 1048576 ? Math.round(n / 1024) + ' KB' : (n / 1048576).toFixed(1) + ' MB';

  function detectDocType(fname = '', mime = '') {
    const ext = (String(fname).split('.').pop() || '').toLowerCase();
    const m = String(mime || '').toLowerCase();
    if (ext === 'pdf' || m.includes('pdf')) return { key: 'pdf', label: 'PDF', icon: '📄' };
    if (ext === 'pjpeg' || m === 'image/pjpeg') return { key: 'pjpeg', label: 'PJPEG', icon: '🖼️' };
    if (ext === 'jpeg') return { key: 'jpeg', label: 'JPEG', icon: '🖼️' };
    if (ext === 'jpg' || m === 'image/jpeg') return { key: 'jpg', label: 'JPG', icon: '🖼️' };
    if (ext === 'avif' || m === 'image/avif') return { key: 'avif', label: 'AVIF', icon: '🖼️' };
    if (ext === 'doc' || ext === 'docx' || m.includes('msword') || m.includes('wordprocessingml')) return { key: 'word', label: 'Word', icon: '📝' };
    if (ext === 'ppt' || ext === 'pptx' || m.includes('powerpoint') || m.includes('presentationml')) return { key: 'ppt', label: 'PPT', icon: '📊' };
    if (ext === 'xls' || ext === 'xlsx' || ext === 'csv' || m.includes('excel') || m.includes('spreadsheetml') || m === 'text/csv') return { key: 'xlsheet', label: 'XLSheet', icon: '📈' };
    if (['png', 'webp', 'gif', 'bmp'].includes(ext) || m.startsWith('image/')) return { key: 'image', label: (ext || 'IMG').toUpperCase(), icon: '🖼️' };
    if (ext === 'txt' || m === 'text/plain') return { key: 'txt', label: 'Text', icon: '📃' };
    return { key: 'other', label: ext ? ext.toUpperCase() : 'File', icon: '📎' };
  }
  const docIcon = d => detectDocType(d.fname, d.mime).icon;
  function docCategoryLabel(d) {
    if (d.cat === 'other' && d.customCat) return d.customCat;
    const c = DCATS.find(x => x[0] === d.cat);
    return c ? c[2] : 'Others';
  }

  /* ---------- Aadhaar checksum (Verhoeff) ---------- */
  const VD = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5], [2, 3, 4, 0, 1, 7, 8, 9, 5, 6], [3, 4, 0, 1, 2, 8, 9, 5, 6, 7], [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1], [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3], [8, 7, 6, 5, 9, 3, 2, 1, 0, 4], [9, 8, 7, 6, 5, 4, 3, 2, 1, 0]];
  const VP = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4], [5, 8, 0, 3, 7, 9, 6, 1, 4, 2], [8, 9, 1, 6, 0, 4, 3, 5, 2, 7], [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1], [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8]];
  const VINV = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9];
  function verhoeffValid(num) { let c = 0; const a = num.split('').reverse().map(Number); for (let i = 0; i < a.length; i++) c = VD[c][VP[i % 8][a[i]]]; return c === 0; }
  function verhoeffCheck(num) { let c = 0; const a = num.split('').reverse().map(Number); for (let i = 0; i < a.length; i++) c = VD[c][VP[(i + 1) % 8][a[i]]]; return VINV[c]; }

  function applyFmt(fmt, v) {
    v = String(v == null ? '' : v);
    const d = /^d(\d+)$/.exec(fmt || '');
    if (d) return v.replace(/\D/g, '').slice(0, +d[1]);
    if (fmt === 'aadhaar') return v.replace(/\D/g, '').slice(0, 12).replace(/(\d{4})(?=\d)/g, '$1 ');
    if (fmt === 'pin') return v.replace(/\D/g, '').slice(0, 6);
    if (fmt === 'code') return v.toUpperCase().replace(/[^A-Z0-9]/g, '');
    if (fmt === 'upper') return v.toUpperCase();
    if (fmt === 'mmyy') { const x = v.replace(/\D/g, '').slice(0, 4); return x.length > 2 ? x.slice(0, 2) + '/' + x.slice(2) : x; }
    return v;
  }
  const rx = (re, len, hint) => v => !v ? null : re.test(v) ? ['ok', 'Looks good'] : v.length < len ? ['hint', hint] : ['bad', hint];
  const VALIDATE = {
    aadhaar: v => {
      const d = v.replace(/\D/g, ''); if (!d) return null;
      if (d.length < 12) return ['hint', d.length + ' of 12 digits'];
      return /^[2-9]/.test(d) && verhoeffValid(d) ? ['ok', 'Valid Aadhaar number'] : ['bad', 'Checksum does not match. Check the digits.'];
    },
    pan: rx(/^[A-Z]{5}[0-9]{4}[A-Z]$/, 10, 'Format: ABCDE1234F'),
    ifsc: rx(/^[A-Z]{4}0[A-Z0-9]{6}$/, 11, 'Format: SBIN0001234'),
    pin: rx(/^[1-9]\d{5}$/, 6, 'PIN code has 6 digits'),
    passport: rx(/^[A-Z][0-9]{7}$/, 8, 'Format: A1234567'),
    voter: rx(/^[A-Z]{3}[0-9]{7}$/, 10, 'Format: ABC1234567'),
    uan: rx(/^\d{12}$/, 12, 'UAN has 12 digits'),
    upi: rx(/^[\w.\-]{2,}@[A-Za-z]{2,}$/, 5, 'Format: name@bank'),
    email: rx(/^\S+@\S+\.\S+$/, 6, 'Format: name@example.com'),
    acc: v => !v ? null : /^\d{9,18}$/.test(v) ? ['ok', 'Looks good'] : v.length < 9 ? ['hint', '9 to 18 digits'] : ['bad', '9 to 18 digits'],
    mobile: v => {
      if (!v) return null;
      const d = v.replace(/\D/g, '').replace(/^(91|0)(?=\d{10}$)/, '');
      return /^[6-9]\d{9}$/.test(d) ? ['ok', 'Looks good'] : d.length < 10 ? ['hint', '10-digit mobile number'] : ['bad', 'Expected a 10-digit mobile number'];
    },
    dob: v => { if (!v) return null; const a = ageFrom(v); return a == null ? ['bad', 'Check the date'] : ['ok', 'Age: ' + ageText(v)]; }
  };

  /* ---------- Info templates (all selects include "Others" with custom input!) ---------- */
  const TPL_ORDER = ['personal', 'family', 'address', 'identity', 'email_acc', 'phone_app', 'qual', 'bank', 'college', 'school', 'exam', 'cert', 'contact', 'work', 'online', 'vehicle', 'insurance', 'custom'];
  const TPLS = {
    email_acc: {
      icon: '📧', title: 'Email & password', group: 'life', desc: 'Email address, password, name, username & purpose', nick: 'Personal Gmail, Work email…',
      auto: c => c.f.email,
      sub: c => [c.f.email, c.f.purpose].filter(Boolean).join(' · '),
      fields: [
        f('email', 'Email address', { type: 'email', v: 'email', wide: 1, ph: 'you@gmail.com' }),
        f('password', 'Email password', { secret: 1, wide: 1 }),
        f('name', 'Name (on this email)', { cap: 'words' }),
        f('username', 'Username / alias'),
        f('purpose', 'Purpose', { type: 'select', opts: ['Personal', 'Work / Office', 'Study / College', 'Banking / Finance', 'Shopping', 'Social Media', 'Recovery / Backup', 'Others'] }),
        f('provider', 'Provider', { type: 'select', opts: ['Gmail', 'Outlook / Hotmail', 'Yahoo', 'iCloud', 'Proton', 'College / Work', 'Others'] }),
        f('recovery', 'Recovery email', { type: 'email', v: 'email' }),
        f('phone', 'Recovery mobile', { type: 'tel', v: 'mobile' })
      ]
    },
    phone_app: {
      icon: '📱', title: 'Phone apps (A–Z)', group: 'life', desc: 'Track all phone apps in alphabetical order with Name, Username, Password & Email',
      fields: []
    },
    personal: {
      icon: '🙋', title: 'Personal details', group: 'me', single: true, desc: 'Name, date of birth, parents, phone',
      sub: c => [c.f.name, ageText(c.f.dob)].filter(Boolean).join(' · '),
      fields: [
        f('name', 'Full name', { wide: 1, ph: 'As on your Aadhaar / marksheet', cap: 'words' }),
        f('father', "Father's name", { cap: 'words' }), f('mother', "Mother's name", { cap: 'words' }),
        f('dob', 'Date of birth', { type: 'date', v: 'dob' }),
        f('gender', 'Gender', { type: 'select', opts: ['Male', 'Female', 'Others'] }),
        f('blood', 'Blood group', { type: 'select', opts: ['A+', 'A-', 'B+', 'B-', 'AB+', 'AB-', 'O+', 'O-', 'Others'] }),
        f('category', 'Category', { type: 'select', opts: ['General', 'OBC', 'SC', 'ST', 'EWS', 'Others'] }),
        f('mobile', 'Mobile number', { type: 'tel', v: 'mobile' }), f('alt', 'Alternate mobile', { type: 'tel', v: 'mobile' }),
        f('email', 'Email', { type: 'email', v: 'email', wide: 1 }),
        f('nationality', 'Nationality', { ph: 'Indian' }),
        H('About you'),
        f('nick', 'Nickname / pet name', { cap: 'words' }), f('birthPlace', 'Place of birth'),
        f('tongue', 'Mother tongue'), f('langs', 'Languages you know', { wide: 1, ph: 'Hindi, English…' }),
        f('height', 'Height'), f('marital', 'Marital status', { type: 'select', opts: ['Single', 'Married', 'Others'] }),
        f('religion', 'Religion'), f('identMark', 'Identification mark', { wide: 1 })
      ]
    },
    family: {
      icon: '👨‍👩‍👧', title: 'Parents & family details', group: 'me', single: true, desc: 'Father, mother, siblings, income, occupation',
      sub: c => [c.f.father, c.f.mother].filter(Boolean).join(' & '),
      fields: [
        H('Father'),
        f('father', "Father's name", { wide: 1, cap: 'words' }), f('fOcc', 'Occupation'), f('fMobile', 'Mobile', { type: 'tel', v: 'mobile' }),
        f('fEdu', 'Education'), f('fDob', 'Date of birth', { type: 'date' }),
        H('Mother'),
        f('mother', "Mother's name", { wide: 1, cap: 'words' }), f('mOcc', 'Occupation'), f('mMobile', 'Mobile', { type: 'tel', v: 'mobile' }),
        f('mEdu', 'Education'), f('mDob', 'Date of birth', { type: 'date' }),
        H('Home'),
        f('siblings', 'Brothers and sisters', { type: 'area', wide: 1, ph: 'Names, ages, what they do' }),
        f('guardian', 'Guardian (if any)', { cap: 'words' }), f('income', 'Annual family income'),
        f('native', 'Native place / village'), f('grand', "Grandparents' names", { wide: 1 })
      ]
    },
    qual: {
      icon: '📚', title: 'Education history', group: 'edu', desc: 'Each qualification: school, diploma, degree, course', nick: '10th, 12th, B.Tech, Diploma…',
      auto: c => c.f.level,
      sub: c => [c.f.level, c.f.inst, c.f.year, c.f.marks].filter(Boolean).join(' · '),
      fields: [
        f('level', 'Qualification', { type: 'select', opts: ['10th', '12th', 'Diploma', 'ITI', 'Graduation', 'Post graduation', 'PhD', 'Certificate course', 'Others'], wide: 1 }),
        f('inst', 'School / college', { wide: 1 }), f('board', 'Board / university', { list: 'dlBoards' }),
        f('field', 'Subject / stream / branch'), f('from', 'Started', { fmt: 'd4', ph: '2020' }), f('year', 'Completed / expected', { fmt: 'd4', ph: '2024' }),
        f('marks', 'Marks / % / CGPA'), f('status', 'Status', { type: 'select', opts: ['Completed', 'Pursuing', 'Left midway', 'Others'] }),
        f('roll', 'Roll / registration no.'), f('certNo', 'Certificate / marksheet no.')
      ]
    },
    cert: {
      icon: '🏅', title: 'Skills & certificates', group: 'edu', desc: 'Courses, certifications, achievements', nick: 'Course or certificate name…',
      auto: c => c.f.name,
      sub: c => [c.f.org, c.f.date && fmtISO(c.f.date)].filter(Boolean).join(' · '),
      fields: [
        f('name', 'Name of course / certificate', { wide: 1 }), f('org', 'Issued by'), f('date', 'Date', { type: 'date' }),
        f('credId', 'Credential ID'), f('link', 'Verify link', { wide: 1 }), f('skills', 'Skills learnt', { wide: 1 })
      ]
    },
    online: {
      icon: '🌐', title: 'Online profiles', group: 'life', single: true, desc: 'LinkedIn, GitHub, portfolio, coding profiles',
      sub: c => [c.f.github && 'GitHub', c.f.linkedin && 'LinkedIn', c.f.portfolio && 'Portfolio'].filter(Boolean).join(' · '),
      fields: [
        f('linkedin', 'LinkedIn', { wide: 1 }), f('github', 'GitHub', { wide: 1 }), f('portfolio', 'Portfolio / website', { wide: 1 }),
        f('leetcode', 'LeetCode / HackerRank / Codeforces'), f('insta', 'Instagram'), f('resume', 'Resume link', { wide: 1 })
      ]
    },
    address: {
      icon: '🏠', title: 'Address', group: 'me', desc: 'Home, hostel or permanent address with PIN', nick: 'Home, Hostel, Permanent…',
      sub: c => [c.f.city, c.f.state].filter(Boolean).join(', ') + (c.f.pin ? ' – ' + c.f.pin : ''),
      copy: c => [c.f.l1, c.f.l2, c.f.city, c.f.district, [c.f.state, c.f.pin].filter(Boolean).join(' – '), c.f.country].filter(Boolean).join('\n'),
      fields: [
        f('l1', 'House / flat / street', { wide: 1 }), f('l2', 'Area / locality / landmark', { wide: 1 }),
        f('city', 'City / town'), f('district', 'District'),
        f('state', 'State', { list: 'dlStates' }), f('pin', 'PIN code', { fmt: 'pin', v: 'pin', ph: '6 digits' }),
        f('country', 'Country', { def: 'India' })
      ]
    },
    identity: {
      icon: '🪪', title: 'Government IDs', group: 'ids', single: true, desc: 'Aadhaar, PAN, voter ID, licence, passport',
      note: 'These numbers are hidden by default. Tap Show on the card to see them.',
      sub: c => [c.f.aadhaar && 'Aadhaar ' + last4(c.f.aadhaar), c.f.pan && 'PAN ' + last4(c.f.pan)].filter(Boolean).join(' · '),
      fields: [
        f('aadhaar', 'Aadhaar number', { secret: 1, fmt: 'aadhaar', v: 'aadhaar', ph: '1234 5678 9012' }),
        f('pan', 'PAN number', { secret: 1, fmt: 'code', v: 'pan', ph: 'ABCDE1234F', max: 10 }),
        f('voter', 'Voter ID (EPIC)', { secret: 1, fmt: 'code', v: 'voter', max: 10 }),
        f('passport', 'Passport number', { secret: 1, fmt: 'code', v: 'passport', max: 8 }),
        f('ppExp', 'Passport expiry', { type: 'date', exp: 1 }),
        f('dl', 'Driving licence no.', { fmt: 'upper', ph: 'UP15 20240001234' }),
        f('dlExp', 'Licence valid till', { type: 'date', exp: 1 }),
        f('abc', 'ABC ID (Academic Bank of Credits)'), f('apaar', 'APAAR ID')
      ]
    },
    bank: {
      icon: '🏦', title: 'Bank account', group: 'money', desc: 'Account number, IFSC, UPI, card', nick: 'SBI Savings, HDFC…',
      note: 'Tip: never store your CVV or ATM PIN here. Account numbers are hidden by default.',
      auto: c => c.f.bank,
      sub: c => [c.f.bank, c.f.acc && last4(c.f.acc)].filter(Boolean).join(' · '),
      fields: [
        f('bank', 'Bank name', { list: 'dlBanks', wide: 1 }), f('holder', 'Account holder name', { wide: 1, cap: 'words' }),
        f('acc', 'Account number', { secret: 1, fmt: 'd18', v: 'acc', max: 18 }), f('ifsc', 'IFSC code', { fmt: 'code', v: 'ifsc', ph: 'SBIN0001234', max: 11 }),
        f('branch', 'Branch'), f('type', 'Account type', { type: 'select', opts: ['Savings', 'Current', 'Salary', 'Student', 'Others'] }),
        f('cif', 'Customer ID / CIF', { secret: 1 }), f('upi', 'UPI ID', { v: 'upi', ph: 'name@bank' }),
        f('mobile', 'Linked mobile', { type: 'tel', v: 'mobile' }),
        f('card', 'Debit card: last 4 digits', { fmt: 'd4', ph: '1234' }), f('cardExp', 'Card expiry', { fmt: 'mmyy', exp: 'mmyy', ph: 'MM/YY' })
      ]
    },
    college: {
      icon: '🎓', title: 'College details', group: 'edu', single: true, desc: 'Admission no., roll no., enrollment, batch',
      sub: c => [[c.f.course, c.f.branch].filter(Boolean).join(' '), c.f.college].filter(Boolean).join(' · '),
      fields: [
        f('college', 'College name', { wide: 1 }), f('university', 'University', { wide: 1 }),
        f('course', 'Course', { ph: 'B.Tech' }), f('branch', 'Branch / stream', { ph: 'CSE' }),
        f('batch', 'Batch', { ph: '2023-27' }), f('year', 'Current year / semester'),
        H('Your numbers'),
        f('admission', 'Admission number'), f('roll', 'College roll number'),
        f('univRoll', 'University roll number'), f('enroll', 'Enrollment / registration no.'),
        f('studentId', 'Student ID'), f('section', 'Section'),
        f('library', 'Library card no.'), f('hostel', 'Hostel / room'),
        H('More'),
        f('cemail', 'College email', { type: 'email', v: 'email' }), f('cgpa', 'Current CGPA / %')
      ]
    },
    school: {
      icon: '🏫', title: 'School (10th & 12th)', group: 'edu', single: true, desc: 'Board, roll numbers, years, marks',
      sub: c => [c.f.m10 && '10th ' + c.f.m10, c.f.m12 && '12th ' + c.f.m12].filter(Boolean).join(' · '),
      fields: [
        H('Class 10'),
        f('s10', 'School', { wide: 1 }), f('b10', 'Board', { list: 'dlBoards' }), f('r10', 'Roll number'),
        f('y10', 'Passing year', { fmt: 'd4', ph: '2020' }), f('m10', 'Percentage / CGPA'),
        H('Class 12'),
        f('s12', 'School', { wide: 1 }), f('b12', 'Board', { list: 'dlBoards' }), f('r12', 'Roll number'),
        f('y12', 'Passing year', { fmt: 'd4', ph: '2022' }), f('m12', 'Percentage / CGPA'), f('stream', 'Stream', { ph: 'PCM' })
      ]
    },
    exam: {
      icon: '📊', title: 'Entrance exam', group: 'edu', desc: 'JEE, CUET, GATE and other scorecards', nick: 'JEE Main 2024…',
      auto: c => c.f.exam,
      sub: c => [c.f.exam, c.f.year, c.f.rank && 'Rank ' + c.f.rank].filter(Boolean).join(' · '),
      fields: [
        f('exam', 'Exam', { ph: 'JEE Main, CUET, GATE…' }), f('year', 'Year', { fmt: 'd4' }),
        f('appNo', 'Application number', { secret: 1 }), f('roll', 'Roll number'),
        f('score', 'Score / percentile'), f('rank', 'Rank'), f('catRank', 'Category rank')
      ]
    },
    contact: {
      icon: '👪', title: 'Family & emergency', group: 'me', desc: 'Parents, guardian, emergency contacts', nick: 'Dad, Mom, Guardian…',
      auto: c => c.f.name,
      sub: c => [c.f.relation, c.f.mobile].filter(Boolean).join(' · '),
      fields: [
        f('name', 'Name', { wide: 1, cap: 'words' }), f('relation', 'Relation', { list: 'dlRelations' }),
        f('mobile', 'Mobile', { type: 'tel', v: 'mobile' }), f('alt', 'Alternate mobile', { type: 'tel', v: 'mobile' }),
        f('email', 'Email', { type: 'email', v: 'email' }), f('occ', 'Occupation'),
        f('addr', 'Address', { type: 'area', wide: 1 })
      ]
    },
    work: {
      icon: '💼', title: 'Work / internship', group: 'life', desc: 'Employer, employee ID, UAN', nick: 'Company name…',
      auto: c => c.f.company,
      sub: c => [c.f.role, c.f.company].filter(Boolean).join(' · '),
      fields: [
        f('company', 'Company', { wide: 1 }), f('role', 'Role / designation'), f('empId', 'Employee / intern ID'),
        f('wemail', 'Work email', { type: 'email', v: 'email' }), f('uan', 'UAN (PF number)', { secret: 1, fmt: 'd12', v: 'uan', max: 12 }),
        f('joined', 'Joined on', { type: 'date' }), f('ended', 'Till', { type: 'date' }), f('manager', 'Manager / HR contact')
      ]
    },
    vehicle: {
      icon: '🚗', title: 'Vehicle', group: 'life', desc: 'Registration, insurance and PUC dates', nick: 'Bike, Car…',
      auto: c => c.f.model || c.f.reg,
      sub: c => [c.f.reg, c.f.model].filter(Boolean).join(' · '),
      fields: [
        f('model', 'Vehicle name / model'), f('reg', 'Registration number', { fmt: 'upper', ph: 'UP15 AB 1234' }),
        f('kind', 'Type', { type: 'select', opts: ['Bike', 'Scooter', 'Car', 'Cycle', 'Others'] }), f('owner', 'Owner name', { cap: 'words' }),
        f('insurer', 'Insurance company'), f('policy', 'Insurance policy no.'),
        f('insExp', 'Insurance valid till', { type: 'date', exp: 1 }), f('pucExp', 'PUC valid till', { type: 'date', exp: 1 })
      ]
    },
    insurance: {
      icon: '🛡️', title: 'Insurance', group: 'money', desc: 'Health, life or travel policies', nick: 'Health policy…',
      auto: c => c.f.name,
      sub: c => [c.f.insurer, c.f.expiry && 'till ' + fmtISO(c.f.expiry)].filter(Boolean).join(' · '),
      fields: [
        f('name', 'Policy name', { wide: 1 }), f('insurer', 'Insurance company'), f('number', 'Policy number', { secret: 1 }),
        f('holder', 'Insured person', { cap: 'words' }), f('cover', 'Cover / sum insured'),
        f('start', 'Start date', { type: 'date' }), f('expiry', 'Valid till', { type: 'date', exp: 1 }), f('helpline', 'Helpline / agent contact')
      ]
    },
    custom: {
      icon: '📌', title: 'Anything else', group: 'life', desc: 'Your own fields: Wi-Fi, library, club and more', nick: 'What is this card about?',
      sub: c => (c.custom || []).filter(x => !x.secret && x.value).slice(0, 2).map(x => x.label + ': ' + x.value).join(' · '),
      fields: []
    }
  };
  const fieldDef = (c, k) => (TPLS[c.tpl].fields.find(fd => fd.k === k) || null);
  const cardTitle = c => { const t = TPLS[c.tpl]; return c.title || (t.auto && t.auto(c)) || t.title; };
  const cardSub = c => { const t = TPLS[c.tpl]; return (t.sub && t.sub(c)) || ''; };

  function expiryOf(c) {
    const t = TPLS[c.tpl], out = [], t0 = new Date(); t0.setHours(0, 0, 0, 0);
    t.fields.forEach(fd => {
      if (!fd.exp) return; const v = c.f[fd.k]; if (!v) return;
      let d = null, m;
      if (fd.exp === 'mmyy') { m = /^(\d{2})\/(\d{2})$/.exec(v); if (m && +m[1] >= 1 && +m[1] <= 12) d = new Date(2000 + (+m[2]), +m[1], 0); }
      else { m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(v); if (m) d = new Date(+m[1], +m[2] - 1, +m[3]); }
      if (d) out.push({ label: fd.label, days: Math.round((d - t0) / 86400000) });
    });
    return out;
  }

  /* ---------- Encrypted file store (IndexedDB v2: files + bio) ---------- */
  let dbPromise = null;
  function idb() {
    if (!dbPromise) dbPromise = new Promise((res, rej) => {
      if (!window.indexedDB) { rej(new Error('no indexedDB')); return; }
      const r = indexedDB.open(DB_NAME, 2);
      r.onupgradeneeded = () => {
        const db = r.result;
        if (!db.objectStoreNames.contains(DB_STORE)) db.createObjectStore(DB_STORE, { keyPath: 'id' });
        if (!db.objectStoreNames.contains(BIO_STORE)) db.createObjectStore(BIO_STORE, { keyPath: 'id' });
      };
      r.onsuccess = () => res(r.result);
      r.onerror = () => { dbPromise = null; rej(r.error); };
    });
    return dbPromise;
  }
  function idbTx(mode, fn) {
    return idb().then(d => new Promise((res, rej) => {
      const t = d.transaction(DB_STORE, mode); let req;
      try { req = fn(t.objectStore(DB_STORE)); } catch (e) { rej(e); return; }
      t.oncomplete = () => res(req && 'result' in req ? req.result : undefined);
      t.onerror = () => rej(t.error); t.onabort = () => rej(t.error);
    }));
  }
  const idbPut = rec => idbTx('readwrite', s => s.put(rec));
  const idbGet = id => idbTx('readonly', s => s.get(id));
  const idbDel = id => idbTx('readwrite', s => s.delete(id));
  const idbAll = () => idbTx('readonly', s => s.getAll());
  const idbClear = () => idbTx('readwrite', s => s.clear());

  async function initData(data) {
    state.entries = data.entries || [];
    state.cards = data.profile || [];
    state.docs = data.docs || [];
    state.emails = data.emails || [];
    state.apps = data.apps || [];
    state.logs = data.logs || [];
    state.lastBackup = data.lastBackup || 0;
    let raw = null, fresh = false;
    try { raw = data.dek ? b64d(data.dek) : null; } catch (e) { raw = null; }
    if (!raw || raw.length !== 32) { raw = crypto.getRandomValues(new Uint8Array(32)); fresh = true; }
    state.dekB64 = b64e(raw);
    state.dek = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
    return fresh;
  }
  async function sealBytes(buf, id) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(id) }, state.dek, buf);
    return { iv, ct };
  }
  async function readDoc(d) {
    const rec = await idbGet(d.id);
    if (!rec) { const e = new Error('missing'); e.missing = true; throw e; }
    return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: rec.iv, additionalData: enc.encode(d.id) }, state.dek, rec.ct));
  }
  function guessMime(name) {
    const e = (name.split('.').pop() || '').toLowerCase();
    return ({
      pdf: 'application/pdf', jpg: 'image/jpeg', jpeg: 'image/jpeg', pjpeg: 'image/pjpeg',
      avif: 'image/avif', png: 'image/png', webp: 'image/webp', gif: 'image/gif',
      txt: 'text/plain', csv: 'text/csv',
      doc: 'application/msword', docx: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
      ppt: 'application/vnd.ms-powerpoint', pptx: 'application/vnd.openxmlformats-officedocument.presentationml.presentation',
      xls: 'application/vnd.ms-excel', xlsx: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
    })[e] || 'application/octet-stream';
  }
  async function prepFile(file) {
    let blob = file, mime = file.type || guessMime(file.name), name = file.name || 'file';
    // Only compress oversized non-AVIF raster images (> 1.5 MB); keep AVIF & compact JPEG/PJPEG intact
    if (/^image\/(jpeg|pjpeg|png|webp|bmp)$/.test(mime) && file.size > 1.5 * 1048576 && window.createImageBitmap) {
      try {
        const bmp = await createImageBitmap(file), sc = Math.min(1, 2400 / Math.max(bmp.width, bmp.height));
        const c = document.createElement('canvas'); c.width = Math.max(1, Math.round(bmp.width * sc)); c.height = Math.max(1, Math.round(bmp.height * sc));
        const ctx = c.getContext('2d'); ctx.fillStyle = '#fff'; ctx.fillRect(0, 0, c.width, c.height); ctx.drawImage(bmp, 0, 0, c.width, c.height);
        if (bmp.close) bmp.close();
        const out = await new Promise(r => c.toBlob(r, 'image/jpeg', 0.86));
        if (out && out.size < file.size) { blob = out; mime = 'image/jpeg'; name = name.replace(/\.[^.]+$/, '') + '.jpg'; }
      } catch (e) { /* keep original */ }
    }
    return { buf: await blob.arrayBuffer(), mime, size: blob.size, name };
  }
  async function saveBytes(name, mime, bytes, okMsg) {
    if (window.AndroidBridge && typeof window.AndroidBridge.save === 'function') {
      let ok = false; try { ok = !!window.AndroidBridge.save(name, mime, b64e(bytes)); } catch (e) { ok = false; }
      toast(ok ? 'Saved to Downloads/KeyNest' : 'Could not save the file'); return ok;
    }
    const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([bytes], { type: mime })); a.download = name;
    document.body.appendChild(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 3000);
    toast(okMsg || 'Saved. This copy is not encrypted.'); return true;
  }

  /* ---------- Backup helpers ---------- */
  async function backupText(raw) {
    const out = JSON.parse(raw);
    try {
      const ids = new Set(state.docs.map(d => d.id));
      const docs = (await idbAll()).filter(r => ids.has(r.id)).map(r => ({ id: r.id, iv: b64e(r.iv), d: b64e(r.ct) }));
      if (docs.length) { out.v = 2; out.docs = docs; }
    } catch (e) { toast('Documents could not be added to the backup'); }
    return JSON.stringify(out);
  }
  async function restoreFresh(blob) {
    const docs = Array.isArray(blob.docs) ? blob.docs : [];
    const clean = Object.assign({}, blob); delete clean.docs;
    localStorage.setItem(V_KEY, JSON.stringify(clean));
    try {
      await idbClear();
      for (const x of docs) if (x && typeof x.id === 'string') await idbPut({ id: x.id, iv: b64d(x.iv), ct: b64d(x.d).buffer });
    } catch (e) { toast('Backup restored, but documents could not be stored'); }
  }
  async function mergeDocs(bd, blob) {
    const list = bd.docs || [], files = new Map((blob.docs || []).map(x => [x.id, x]));
    if (!list.length || !bd.dek) return 0;
    let n = 0;
    const theirs = await crypto.subtle.importKey('raw', b64d(bd.dek), 'AES-GCM', false, ['decrypt']);
    for (const d of list) {
      if (state.docs.some(x => x.id === d.id)) continue;
      const x = files.get(d.id); if (!x) continue;
      try {
        const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64d(x.iv), additionalData: enc.encode(d.id) }, theirs, b64d(x.d));
        const s = await sealBytes(plain, d.id);
        await idbPut({ id: d.id, iv: s.iv, ct: s.ct }); state.docs.push(d); n++;
      } catch (e) { /* skip */ }
    }
    return n;
  }
  async function refreshStorageInfo() {
    const n = state.docs.length, total = state.docs.reduce((s, d) => s + (d.size || 0), 0);
    const quota = (prefs.docQuotaMB || 250) * 1048576;
    const rem = Math.max(0, quota - total);
    let txt = `${n} ${n === 1 ? 'document' : 'documents'} · ${fmtSize(total)} used of ${fmtSize(quota)} allotted (${fmtSize(rem)} remaining).`;
    $('#storageInfo').textContent = txt;
    try {
      if (navigator.storage && navigator.storage.estimate) {
        const e = await navigator.storage.estimate();
        if (e && e.quota) $('#storageInfo').textContent = txt + ` Browser space: ${fmtSize(e.usage || 0)} of ${fmtSize(e.quota)}.`;
      }
    } catch (err) { /* ignore */ }
  }

  /* ---------- Tabs, viewbar, chips ---------- */
  function renderOtherChips() {
    const info = state.tab === 'info', cur = info ? state.ifilter : state.dfilter;
    const chips = [['all', 'All'], ['fav', '★ Pinned'], ...(info ? GROUPS : DCATS).map(g => [g[0], `${g[1]} ${g[2]}`])];
    $('#chips').innerHTML = chips.map(([id, label]) => `<button class="chip${cur === id ? ' active' : ''}" data-filter="${id}">${esc(label)}</button>`).join('');
  }
  function applyTabChrome() {
    const t = state.tab;
    $$('#mainTabs .tab').forEach(b => { const on = b.dataset.tab === t; b.classList.toggle('active', on); b.setAttribute('aria-current', on ? 'page' : 'false'); });
    if (t === 'accounts') {
      if (state.view === 'emails') { $('#addBtn').textContent = '+ Add email'; $('#searchInput').placeholder = 'Smart search emails & purpose…'; }
      else if (state.view === 'apps') { $('#addBtn').textContent = '+ Add app'; $('#searchInput').placeholder = 'Smart search mobile apps…'; }
      else { $('#addBtn').textContent = '+ Add account'; $('#searchInput').placeholder = 'Smart search (cat:, custom:, date:)…'; }
    } else if (t === 'info') {
      $('#addBtn').textContent = '+ Add info'; $('#searchInput').placeholder = 'Smart search your info…';
    } else {
      $('#addBtn').textContent = '+ Add file'; $('#searchInput').placeholder = 'Smart search documents…';
    }
    show($('#viewbar'), t === 'accounts');
    show($('#sortSelect'), t === 'accounts' && (state.view === 'all' || state.view === 'email'));
  }
  function setView(v) {
    state.view = v;
    $$('.seg').forEach(s => s.classList.toggle('active', s.dataset.view === v));
    if ($('#app') && !$('#app').hidden) renderAll();
  }
  function setTab(t) {
    if (state.tab === t) return;
    state.tab = t; state.q = ''; $('#searchInput').value = '';
    state.smartCat = ''; state.smartCustom = ''; state.smartDate = '';
    renderAll(); window.scrollTo({ top: 0 });
  }
  function addForTab() {
    if (state.tab === 'info') openTplPicker();
    else if (state.tab === 'docs') openDocForm(null);
    else if (state.view === 'emails') openEmailModal(null);
    else if (state.view === 'apps') openAppModal(null);
    else openEntry(null);
  }
  function setEmpty(hasAny, art, title, text, addLabel, sample) {
    $('#emptyArt').textContent = hasAny ? '🔎' : art;
    $('#emptyTitle').textContent = hasAny ? 'Nothing matches' : title;
    $('#emptyText').textContent = hasAny ? 'Try a different smart search or filter.' : text;
    $('#emptyAdd').textContent = addLabel; show($('#emptyAdd'), !hasAny); show($('#emptySample'), !hasAny && sample);
  }
  function hasSamples() { return state.entries.some(e => e.sample) || state.cards.some(c => c.sample) || state.emails.some(e => e.sample) || state.apps.some(a => a.sample); }
  function closeOv(o) {
    if (o.id === 'promptOverlay') closePrompt(null);
    else { o.hidden = true; if (o.id === 'viewOverlay') releaseView(); }
  }
  function clearRevealed(id) { [...state.revealed].forEach(k => { if (k.startsWith(id + ':')) state.revealed.delete(k); }); }
  function toggleReveal(k) { state.revealed.has(k) ? state.revealed.delete(k) : state.revealed.add(k); renderAll(); }

  /* ---------- Info: list ---------- */
  function visibleCards() {
    const gi = id => GROUPS.findIndex(g => g[0] === TPLS[id].group);
    return state.cards.filter(c => {
      const t = TPLS[c.tpl]; if (!t) return false;
      if (state.ifilter === 'fav' && !c.fav && !c.pinned) return false;
      if (GROUPS.some(g => g[0] === state.ifilter) && t.group !== state.ifilter) return false;
      const gName = (GROUPS.find(g => g[0] === t.group) || [])[2] || '';
      const customText = collectCustomSearchText(c);
      const dateText = collectDateSearchText(c);
      const parts = [cardTitle(c), t.title, gName, c.notes, customText, dateText];
      t.fields.forEach(fd => { if (!fd.h && !fd.secret && c.f[fd.k]) parts.push(fd.label, c.f[fd.k]); });
      return smartMatch(state.q, { catText: gName + ' ' + t.title, customText, dateText, allText: parts.join(' '), emailText: [c.f.email, c.f.cemail, c.f.wemail].filter(Boolean).join(' ') });
    }).sort((a, b) => (b.pinned || b.fav ? 1 : 0) - (a.pinned || a.fav ? 1 : 0) || gi(a.tpl) - gi(b.tpl) || cardTitle(a).localeCompare(cardTitle(b)));
  }
  function irow(c, fd, v) {
    const key = c.id + ':' + fd.k, shown = !fd.secret || state.revealed.has(key);
    const disp = fd.type === 'date' ? fmtISO(v) : fd.fmt === 'aadhaar' ? applyFmt('aadhaar', v) : v;
    return `<div class="irow"><span class="ik">${esc(fd.label)}</span><span class="iv"><span class="ival${fd.secret ? ' mono' : ''}">${shown ? esc(disp) : maskVal(v)}</span>` +
      `<span class="ibtns">${fd.secret ? `<button class="mini" data-act="ireveal" data-id="${c.id}" data-k="${fd.k}">${shown ? 'Hide' : 'Show'}</button>` : ''}` +
      `<button class="mini" data-act="icopy" data-id="${c.id}" data-k="${fd.k}">Copy</button></span></span></div>`;
  }
  function infoDetails(c) {
    const t = TPLS[c.tpl], rows = []; let head = null;
    rows.push(`<div class="irow ifull"><span class="ik">Added to list</span><span class="iv"><span class="ival">${esc(fmtDateTime(c.created))}</span></span></div>`);
    if (c.userDate) rows.push(`<div class="irow ifull"><span class="ik">Created / issued on (you)</span><span class="iv"><span class="ival">${esc(fmtISO(c.userDate))}</span></span></div>`);
    t.fields.forEach(fd => {
      if (fd.h) { head = fd.h; return; }
      const v = c.f[fd.k]; if (!v) return;
      if (head) { rows.push(`<div class="sub-title ifull">${esc(head)}</div>`); head = null; }
      rows.push(irow(c, fd, v));
      if (fd.k === 'dob' && c.tpl === 'personal' && ageText(v)) {
        const aTxt = ageText(v);
        rows.push(`<div class="irow"><span class="ik">Age</span><span class="iv"><span class="ival">${esc(aTxt)}</span><span class="ibtns"><button class="mini" data-act="icopy-raw" data-id="${c.id}" data-label="Age" data-val="${esc(aTxt)}">Copy</button></span></span></div>`);
      }
    });
    (c.customSections || []).forEach((sec, si) => {
      rows.push(`<div class="sub-title ifull">${esc(sec.heading)}</div>`);
      (sec.items || []).forEach((x, ii) => {
        const k = `${c.id}:ics_${si}_${ii}`, shown = !x.secret || state.revealed.has(k);
        rows.push(`<div class="irow"><span class="ik">${esc(x.label)}</span><span class="iv"><span class="ival${x.secret ? ' mono' : ''}">${shown ? esc(x.value) : maskVal(x.value)}</span><span class="ibtns">` +
          (x.secret ? `<button class="mini" data-act="ireveal-cs" data-id="${c.id}" data-k="${k}">${shown ? 'Hide' : 'Show'}</button>` : '') +
          `<button class="mini" data-act="icopy-cs" data-id="${c.id}" data-si="${si}" data-ii="${ii}">Copy</button></span></span></div>`);
      });
    });
    const custom = (c.custom || []);
    if (custom.length) {
      rows.push('<div class="sub-title ifull">More fields</div>');
      custom.forEach((x, i) => {
        const shown = !x.secret || state.revealed.has(c.id + ':cf' + i);
        rows.push(`<div class="irow"><span class="ik">${esc(x.label)}</span><span class="iv"><span class="ival${x.secret ? ' mono' : ''}">${shown ? esc(x.value) : maskVal(x.value)}</span><span class="ibtns">` +
          (x.secret ? `<button class="mini" data-act="ireveal-cf" data-id="${c.id}" data-i="${i}">${shown ? 'Hide' : 'Show'}</button>` : '') +
          `<button class="mini" data-act="icopy-cf" data-id="${c.id}" data-i="${i}">Copy</button></span></span></div>`);
      });
    }
    if (c.notes) rows.push(`<div class="notes ifull"><span class="notes-text">${esc(c.notes)}</span><button class="mini" data-act="icopy-raw" data-id="${c.id}" data-label="Notes" data-val="${esc(c.notes)}">Copy</button></div>`);
    rows.push(`<div class="irow ifull"><span class="ik">Last changed</span><span class="iv"><span class="ival">${esc(fmtDateTime(c.updated))}</span></span></div>`);
    return `<div class="idetails">${rows.join('')}</div>`;
  }
  function infoCardHtml(c) {
    const t = TPLS[c.tpl], open = state.openInfo === c.id;
    const ex = expiryOf(c).filter(x => x.days <= 60).sort((a, b) => a.days - b.days)[0];
    let badges = '';
    if (c.pinned) badges += '<span class="badge pin">📌 Pinned</span>';
    if (ex) badges += `<span class="badge ${ex.days < 0 ? 'bad' : 'warn'}">${ex.days < 0 ? 'Expired' : ex.days === 0 ? 'Due today' : 'Due in ' + ex.days + 'd'}</span>`;
    badges += `<span class="badge">${esc((GROUPS.find(g => g[0] === t.group) || [])[2] || '')}</span>`;
    // Quick copy IDs on collapsed info card
    const quickIdKeys = ['aadhaar', 'pan', 'passport', 'voter', 'dl', 'acc', 'ifsc', 'upi', 'roll', 'admission', 'univRoll', 'enroll', 'studentId', 'empId', 'uan', 'email', 'cemail', 'wemail', 'mobile'];
    const quickBtns = quickIdKeys.filter(k => c.f[k]).slice(0, 3).map(k => {
      const fd = fieldDef(c, k);
      return `<button class="mini" data-act="icopy" data-id="${c.id}" data-k="${k}">Copy ${esc(fd ? fd.label.split(' ')[0] : k)}</button>`;
    }).join('');
    return `<article class="card glass" data-id="${c.id}">
      <div class="card-added"><span>Added: <b>${esc(fmtDateTime(c.created))}</b></span>${c.userDate ? `<span>Date: <b>${esc(fmtISO(c.userDate))}</b></span>` : ''}</div>
      <div class="card-main" data-act="itoggle" data-id="${c.id}">
        <div class="avatar" style="${avatarStyle(t.title)}">${t.icon}</div>
        <div class="card-info"><h3>${c.fav ? '★ ' : ''}${esc(cardTitle(c))}</h3><p>${esc(cardSub(c)) || '&nbsp;'}</p></div>
        <div class="badges">${badges}</div>
      </div>
      <div class="card-actions">
        <button class="mini primary" data-act="icopyall" data-id="${c.id}">Copy details</button>
        ${quickBtns}
        <button class="mini${c.pinned ? ' active-pin' : ''}" data-act="ipin" data-id="${c.id}">${c.pinned ? '📌 Pinned' : 'Pin'}</button>
        <button class="mini" data-act="idownload" data-id="${c.id}">⬇️ Download</button>
        <button class="mini" data-act="iedit" data-id="${c.id}">Edit</button>
      </div>
      ${open ? infoDetails(c) : ''}
    </article>`;
  }
  function renderInfoAlert() {
    const items = [];
    state.cards.forEach(c => { if (TPLS[c.tpl]) expiryOf(c).forEach(x => { if (x.days <= 60) items.push({ c, x }); }); });
    const box = $('#infoAlert'); show(box, items.length > 0 && state.tab === 'info');
    if (!items.length) return;
    items.sort((a, b) => a.x.days - b.x.days);
    box.innerHTML = `<b>⏰ ${items.length} ${items.length === 1 ? 'thing needs' : 'things need'} renewing soon</b><div class="apps">` +
      items.slice(0, 8).map(({ c, x }) => `<button class="app-pill" data-act="iopen" data-id="${c.id}">${esc(cardTitle(c))}: ${esc(x.label)} <small>${x.days < 0 ? 'expired ' + (-x.days) + 'd ago' : x.days === 0 ? 'today' : 'in ' + x.days + 'd'}</small></button>`).join('') + '</div>';
  }
  function renderInfo() {
    const list = visibleCards(), none = list.length === 0;
    show($('#list'), false); show($('#emailView'), false); show($('#docList'), false); show($('#docStorageDash'), false);
    show($('#emailsDash'), false); show($('#emailsList'), false); show($('#appsDash'), false); show($('#appsList'), false);
    show($('#infoList'), !none); show($('#empty'), none);
    if (none) setEmpty(state.cards.length > 0, '🪪', 'Your details, in one safe place', 'Add your personal details, IDs, bank accounts, college numbers and more, so you never have to hunt for them again.', 'Add your first card', true);
    else $('#infoList').innerHTML = list.map(infoCardHtml).join('');
    renderInfoAlert();
  }
  function copyDetails(c) {
    const t = TPLS[c.tpl]; let text, skipped = false;
    if (t.copy) text = t.copy(c);
    else {
      const lines = [];
      t.fields.forEach(fd => {
        if (fd.h) return; const v = c.f[fd.k]; if (!v) return;
        if (fd.secret) { skipped = true; return; }
        lines.push(fd.label + ': ' + (fd.type === 'date' ? fmtISO(v) : v));
      });
      (c.customSections || []).forEach(sec => sec.items.forEach(x => { if (x.secret) skipped = true; else if (x.value) lines.push(`${sec.heading} - ${x.label}: ${x.value}`); }));
      (c.custom || []).forEach(x => { if (x.secret) skipped = true; else if (x.value) lines.push(x.label + ': ' + x.value); });
      text = lines.join('\n');
    }
    if (!text) { toast('Nothing to copy yet'); return; }
    copyText(text, skipped ? 'Details (secret fields left out)' : 'Details', cardTitle(c), c);
  }
  async function onInfoAct(ev) {
    const t = ev.target.closest('[data-act]'); if (!t) return;
    const c = state.cards.find(x => x.id === t.dataset.id), act = t.dataset.act; if (!c) return;
    const k = t.dataset.k, i = +t.dataset.i;
    if (act === 'itoggle') { state.openInfo = state.openInfo === c.id ? null : c.id; if (state.openInfo) bumpUsage(c); clearRevealed(c.id); renderAll(); }
    else if (act === 'iopen') {
      state.ifilter = 'all'; state.q = ''; $('#searchInput').value = ''; state.openInfo = c.id; renderAll();
      const el = document.querySelector(`.card[data-id="${c.id}"]`); if (el) el.scrollIntoView({ block: 'center' });
    }
    else if (act === 'iedit') openInfo(c.id);
    else if (act === 'ipin') await togglePin('info', c.id);
    else if (act === 'idownload') openDownloadCenter('single', { kind: 'info', id: c.id, title: cardTitle(c) });
    else if (act === 'icopyall') copyDetails(c);
    else if (act === 'ireveal') toggleReveal(c.id + ':' + k);
    else if (act === 'icopy') { const fd = fieldDef(c, k); copyText(c.f[k], fd ? fd.label : 'Value', cardTitle(c), c); }
    else if (act === 'icopy-raw') copyText(t.dataset.val, t.dataset.label || 'Value', cardTitle(c), c);
    else if (act === 'ireveal-cf') toggleReveal(c.id + ':cf' + i);
    else if (act === 'icopy-cf') { const x = (c.custom || [])[i] || {}; copyText(x.value, x.label || 'Value', cardTitle(c), c); }
    else if (act === 'ireveal-cs') toggleReveal(t.dataset.k);
    else if (act === 'icopy-cs') { const x = ((c.customSections || [])[+t.dataset.si] || { items: [] }).items[+t.dataset.ii] || {}; copyText(x.value, x.label || 'Detail', cardTitle(c), c); }
  }

  /* ---------- Info: add / edit ---------- */
  function openTplPicker() {
    $('#tplGrid').innerHTML = TPL_ORDER.map(id => {
      const t = TPLS[id], done = t.single && state.cards.some(c => c.tpl === id);
      return `<button type="button" class="tpl-tile${done ? ' done' : ''}" data-tpl="${id}"><span class="ti">${t.icon}</span><b>${esc(t.title)}</b><small>${done ? 'Already added. Tap to edit.' : esc(t.desc)}</small></button>`;
    }).join('');
    $('#tplOverlay').hidden = false;
  }
  function fieldHtml(fd, v) {
    const id = 'if_' + fd.k, dv = v == null ? '' : (fd.fmt ? applyFmt(fd.fmt, String(v)) : String(v));
    const inm = /^(d\d+|aadhaar|pin|mmyy)$/.test(fd.fmt || '') ? ' inputmode="numeric"' : '';
    const common = `id="${id}" data-k="${fd.k}"${fd.v ? ` data-v="${fd.v}"` : ''}${fd.fmt ? ` data-fmt="${fd.fmt}"` : ''} autocomplete="off" spellcheck="false"`;
    let input;
    if (fd.type === 'select') {
      const opts = fd.opts.includes('Others') ? fd.opts : fd.opts.concat('Others');
      const isCustom = !!(dv && !opts.filter(o => o !== 'Others').includes(dv));
      input = `<select ${common} data-has-other="1"><option value="">Select…</option>${opts.map(o => {
        const val = o === 'Others' ? '__other__' : o;
        const sel = (o === 'Others' && isCustom) || (!isCustom && o === dv);
        return `<option value="${esc(val)}"${sel ? ' selected' : ''}>${esc(o)}</option>`;
      }).join('')}</select>` +
      `<input id="${id}_other" class="other-input" type="text" maxlength="60" placeholder="Type your own…" value="${esc(isCustom ? dv : '')}" ${isCustom ? '' : 'hidden'}>`;
    } else if (fd.type === 'area') {
      input = `<textarea ${common} rows="2" maxlength="300" placeholder="${esc(fd.ph || '')}">${esc(dv)}</textarea>`;
    } else if (fd.secret) {
      input = `<div class="pw-wrap"><input ${common} type="password"${inm} maxlength="${fd.max || 60}" autocapitalize="off" placeholder="${esc(fd.ph || '')}" value="${esc(dv)}"><button type="button" class="eye" data-roweye>Show</button></div>`;
    } else {
      const type = fd.type || 'text', cap = fd.cap || (fd.fmt ? 'characters' : 'sentences');
      input = `<input ${common} type="${type}"${inm}${fd.list ? ` list="${fd.list}"` : ''} maxlength="${fd.max || 80}" autocapitalize="${cap}" placeholder="${esc(fd.ph || '')}" value="${esc(dv)}">`;
    }
    return `<div class="field${fd.wide ? ' wide' : ''}"><label for="${id}">${esc(fd.label)}</label>${input}<p class="hint fhint" data-hint="${fd.k}"></p></div>`;
  }
  function buildInfoBody(tpl, c) {
    let html = '', grid = '';
    const flush = () => { if (grid) html += `<div class="fgrid">${grid}</div>`; grid = ''; };
    if (c) html += `<p class="added-meta">Added to list: ${esc(fmtDateTime(c.created))} · Last updated: ${esc(fmtDateTime(c.updated))}</p>`;
    if (tpl.note) html += `<p class="notice">${esc(tpl.note)}</p>`;
    if (!tpl.single) html += `<div class="field"><label for="iTitle">Name this card <span class="opt">(optional)</span></label><input id="iTitle" type="text" maxlength="40" placeholder="${esc(tpl.nick || tpl.title)}" value="${esc(c ? c.title || '' : '')}"></div>`;
    tpl.fields.forEach(fd => {
      if (fd.h) { flush(); html += `<h4 class="section-title">${esc(fd.h)}</h4>`; return; }
      grid += fieldHtml(fd, c ? c.f[fd.k] : fd.def);
    });
    flush();
    html += `<div class="field"><label for="iUserDate">Created / issued on <span class="opt">(by you, optional)</span></label><input id="iUserDate" type="date" value="${esc(c ? c.userDate || '' : '')}"></div>` +
      `<h4 class="section-title">Custom details with headings</h4><div class="rows" id="iCsList">${((c && c.customSections) || []).map(s => csBlockHtml(s.heading, s.items)).join('')}</div>` +
      `<button type="button" class="link-btn" id="iAddCs">+ Add field with heading</button>` +
      `<h4 class="section-title">${tpl.fields.length ? 'More quick fields' : 'Your fields'}</h4><div class="rows" id="iCustom">${((c && c.custom) || []).map(x => cfRow(x.label, x.value, x.secret)).join('')}</div>` +
      `<button type="button" class="link-btn" id="iAddCf">+ Add a single field</button>` +
      `<div class="field"><label for="iNotes">Notes <span class="opt">(optional)</span></label><textarea id="iNotes" rows="2" maxlength="400" placeholder="Anything else to remember…">${esc(c ? c.notes || '' : '')}</textarea></div>` +
      `<div class="checks"><label class="check"><input type="checkbox" id="iFav"${c && c.fav ? ' checked' : ''}><span>Favorite</span></label>` +
      `<label class="check"><input type="checkbox" id="iPin"${c && c.pinned ? ' checked' : ''}><span>📌 Pin to top of home screen</span></label></div>`;
    return html;
  }
  function openInfo(id, tplId) {
    const c = id ? state.cards.find(x => x.id === id) : null;
    const tpl = TPLS[c ? c.tpl : tplId]; if (!tpl) return;
    state.infoEdit = { id: c ? c.id : null, tpl: c ? c.tpl : tplId };
    $('#infoTitle').textContent = (c ? 'Edit: ' : 'Add: ') + tpl.title;
    $('#infoBody').innerHTML = buildInfoBody(tpl, c);
    show($('#iDelete'), !!c);
    $$('#infoBody [data-v]').forEach(runHint);
    $('#infoOverlay').hidden = false; $('#infoBody').scrollTop = 0;
  }
  function fmtInput(el) {
    const caret = el.selectionStart == null ? el.value.length : el.selectionStart;
    const keep = el.value.slice(0, caret).replace(/[^A-Za-z0-9]/g, '').length;
    const nv = applyFmt(el.dataset.fmt, el.value);
    if (nv === el.value) return;
    el.value = nv;
    let n = 0, pos = keep === 0 ? 0 : nv.length;
    if (keep > 0) for (let i = 0; i < nv.length; i++) { if (/[A-Za-z0-9]/.test(nv[i])) n++; if (n === keep) { pos = i + 1; break; } }
    try { el.setSelectionRange(pos, pos); } catch (e) { /* ignore */ }
  }
  function runHint(el) {
    const fn = VALIDATE[el.dataset.v], p = $(`.fhint[data-hint="${el.dataset.k}"]`, $('#infoBody')); if (!fn || !p) return;
    const r = fn(el.value.trim());
    p.textContent = r ? r[1] : ''; p.className = 'hint fhint' + (r && r[0] === 'ok' ? ' ok' : r && r[0] === 'bad' ? ' bad' : '');
  }
  async function saveInfo(ev) {
    ev.preventDefault();
    const ed = state.infoEdit; if (!ed) return;
    const tpl = TPLS[ed.tpl], fvals = {};
    tpl.fields.forEach(fd => {
      if (fd.h) return; const el = document.getElementById('if_' + fd.k); if (!el) return;
      let v = el.value.trim();
      if (el.dataset.hasOther && v === '__other__') {
        const oth = document.getElementById('if_' + fd.k + '_other');
        v = oth ? oth.value.trim() : '';
      }
      if (fd.fmt === 'aadhaar') v = v.replace(/\D/g, '');
      if (v) fvals[fd.k] = v;
    });
    const customSections = readCsBlocks($('#iCsList'));
    const custom = $$('#iCustom .cf-row').map(r => ({ label: $('.cf-l', r).value.trim(), value: $('.cf-v', r).value, secret: $('.cf-s', r).checked })).filter(x => x.label || x.value);
    custom.forEach(x => { if (!x.label) x.label = 'Field'; });
    const notes = $('#iNotes').value.trim(), title = $('#iTitle') ? $('#iTitle').value.trim() : '', userDate = $('#iUserDate') ? $('#iUserDate').value : '';
    if (!Object.keys(fvals).length && !custom.length && !customSections.length && !notes && !title) { toast('Fill in at least one field'); return; }
    const now = Date.now(), fav = $('#iFav').checked, wantPin = $('#iPin').checked;
    let card = ed.id ? state.cards.find(x => x.id === ed.id) : null;
    if (wantPin && !(card && card.pinned) && pinnedCount() >= MAX_PINNED) {
      toast(`Maximum ${MAX_PINNED} items can be pinned. Unpin one first.`); return;
    }
    const existing = !!card;
    if (card) {
      Object.assign(card, { title, f: fvals, custom, customSections, notes, userDate, fav, pinned: wantPin, pinAt: wantPin ? (card.pinAt || now) : 0, updated: now });
      addLog('edit', 'Updated info card', cardTitle(card));
    } else {
      card = { id: uid(), tpl: ed.tpl, title, f: fvals, custom, customSections, notes, userDate, fav, pinned: wantPin, pinAt: wantPin ? now : 0, created: now, updated: now, useCount: 0 };
      state.cards.push(card);
      addLog('add', 'Added info card', cardTitle(card));
    }
    try { await persist(); } catch (e) { toast('Could not save. Storage may be full.'); return; }
    state.openInfo = card.id; $('#infoOverlay').hidden = true; renderAll();
    toast(existing ? 'Changes saved' : 'Saved');
  }
  async function deleteInfo() {
    const ed = state.infoEdit, c = ed && state.cards.find(x => x.id === ed.id); if (!c) return;
    const ok = await openPrompt({ title: 'Delete this card?', text: `"${cardTitle(c)}" will be removed from your vault.`, okLabel: 'Delete' });
    if (ok === null) return;
    const idx = state.cards.indexOf(c);
    state.cards.splice(idx, 1); state.openInfo = null;
    addLog('remove', 'Deleted info card', cardTitle(c));
    await persist(); $('#infoOverlay').hidden = true; renderAll();
    toast('Card deleted', 'Undo', async () => {
      if (!state.unlocked || state.cards.some(x => x.id === c.id)) return;
      state.cards.splice(Math.min(idx, state.cards.length), 0, c);
      addLog('add', 'Restored info card', cardTitle(c)); await persist(); renderAll(); toast('Card restored');
    });
  }

  /* ---------- Documents & Storage Analytics ---------- */
  let docPending = [], docEditing = null, viewUrl = null, viewData = null;
  function visibleDocs() {
    return state.docs.filter(d => {
      if (state.dfilter === 'fav' && !d.fav && !d.pinned) return false;
      if (DCATS.some(c => c[0] === state.dfilter) && d.cat !== state.dfilter) return false;
      const dt = detectDocType(d.fname, d.mime);
      if (state.dtypeFilter && dt.key !== state.dtypeFilter) return false;
      const cat = docCategoryLabel(d);
      const customText = collectCustomSearchText(d);
      const dateText = collectDateSearchText(d);
      const allText = [d.title, d.tag, d.notes, d.fname, cat, dt.label, customText, dateText].join(' ');
      return smartMatch(state.q, { catText: cat, customText, dateText, typeText: dt.label + ' ' + dt.key, allText });
    }).sort((a, b) => (b.pinned || b.fav ? 1 : 0) - (a.pinned || a.fav ? 1 : 0) || (b.created || 0) - (a.created || 0));
  }
  function renderDocStorageDash() {
    const dash = $('#docStorageDash');
    if (state.tab !== 'docs') { show(dash, false); return; }
    show(dash, true);
    const quota = (prefs.docQuotaMB || 250) * 1048576;
    const used = state.docs.reduce((s, d) => s + (d.size || 0), 0);
    const rem = Math.max(0, quota - used);
    const pct = Math.min(100, quota ? Math.round(used / quota * 100) : 0);
    const barCls = pct >= 90 ? 'bad' : pct >= 70 ? 'warn' : '';

    // Type-wise aggregation
    const byType = new Map();
    state.docs.forEach(d => {
      const dt = detectDocType(d.fname, d.mime);
      if (!byType.has(dt.key)) byType.set(dt.key, { key: dt.key, label: dt.label, icon: dt.icon, count: 0, size: 0 });
      const rec = byType.get(dt.key); rec.count++; rec.size += (d.size || 0);
    });
    const typeRows = [...byType.values()].sort((a, b) => b.size - a.size);

    // Category-wise aggregation
    const byCat = new Map();
    state.docs.forEach(d => {
      const cat = docCategoryLabel(d);
      if (!byCat.has(cat)) byCat.set(cat, { label: cat, count: 0, size: 0 });
      const rec = byCat.get(cat); rec.count++; rec.size += (d.size || 0);
    });
    const catRows = [...byCat.values()].sort((a, b) => b.size - a.size);

    const makeBars = (rows, clickableType) => rows.length ? rows.map(r => {
      const rp = used ? Math.max(3, Math.round(r.size / used * 100)) : 0;
      const active = clickableType && state.dtypeFilter === r.key;
      return `<div class="breakdown-row"${clickableType ? ` data-dtype="${r.key}" style="cursor:pointer;${active ? 'color:var(--accent)' : ''}"` : ''}>
        <div class="row-between"><span>${r.icon ? r.icon + ' ' : ''}${esc(r.label)} (${r.count})</span><b>${fmtSize(r.size)} · ${used ? Math.round(r.size / used * 100) : 0}%</b></div>
        <div class="bar-track"><span class="bar-fill" style="width:${rp}%"></span></div>
      </div>`;
    }).join('') : '<p class="muted tiny">No files uploaded yet.</p>';

    dash.innerHTML = `<div class="storage-top">
        <h3>💾 Document Space &amp; Breakdown</h3>
        <span class="badge ${barCls || 'ok'}">${pct}% used${state.dtypeFilter ? ` · Filtered: ${state.dtypeFilter.toUpperCase()} ✕` : ''}</span>
      </div>
      <div class="storage-nums">
        <div class="snum"><small>Total Allotted Space</small><b>${fmtSize(quota)}</b></div>
        <div class="snum"><small>Total Space Used</small><b>${fmtSize(used)}</b></div>
        <div class="snum"><small>Space Remaining</small><b>${fmtSize(rem)}</b></div>
      </div>
      <div class="storage-bar"><span class="${barCls}" style="width:${pct}%"></span></div>
      <div class="storage-cols">
        <div class="breakdown-box"><h4>By File Type (tap to filter)</h4>${makeBars(typeRows, true)}</div>
        <div class="breakdown-box"><h4>By Category</h4>${makeBars(catRows, false)}</div>
      </div>`;
  }
  function docCardHtml(d) {
    const dt = detectDocType(d.fname, d.mime);
    const catLabel = docCategoryLabel(d);
    const b = (act, txt, cls) => `<button class="mini${cls || ''}" data-act="${act}" data-id="${d.id}">${txt}</button>`;
    const cs = renderCsDetails(d.customSections, d.id, 'dcs');
    return `<article class="card glass dcard" data-id="${d.id}">
      <div class="card-added"><span>Added: <b>${esc(fmtDateTime(d.created))}</b></span>${d.userDate ? `<span>Date: <b>${esc(fmtISO(d.userDate))}</b></span>` : ''}</div>
      <div class="card-main" data-act="dview" data-id="${d.id}">
        <div class="dicon" aria-hidden="true">${dt.icon}</div>
        <div class="card-info"><h3>${d.fav ? '★ ' : ''}${esc(d.title)}</h3><p>${esc(catLabel)} · ${esc(dt.label)} · ${fmtSize(d.size || 0)}</p></div>
        <div class="badges">${d.pinned ? '<span class="badge pin">📌 Pinned</span>' : ''}<span class="badge">${esc(dt.label)}</span>${d.tag ? `<span class="badge">${esc(d.tag)}</span>` : ''}</div>
      </div>
      ${cs ? `<div class="details">${cs}</div>` : ''}
      ${d.notes ? `<div class="notes"><span class="notes-text">${esc(d.notes)}</span></div>` : ''}
      <div class="card-actions">
        ${b('dview', 'View', ' primary')}
        ${b('dsave', 'Save a copy')}
        <button class="mini${d.pinned ? ' active-pin' : ''}" data-act="dpin" data-id="${d.id}">${d.pinned ? '📌 Pinned' : 'Pin'}</button>
        ${b('ddownload', '⬇️ Details')}
        ${b('dedit', 'Edit')}
      </div>
    </article>`;
  }
  function renderDocs() {
    renderDocStorageDash();
    const list = visibleDocs(), none = list.length === 0;
    show($('#list'), false); show($('#emailView'), false); show($('#infoList'), false); show($('#infoAlert'), false);
    show($('#emailsDash'), false); show($('#emailsList'), false); show($('#appsDash'), false); show($('#appsList'), false);
    show($('#docList'), !none); show($('#empty'), none);
    if (none) setEmpty(state.docs.length > 0, '📁', 'No documents yet', 'Keep PDFs, JPEG, JPG, PJPEG, AVIF, Word, PPT and XLSheet files safely encrypted on this device.', 'Add your first document', false);
    else $('#docList').innerHTML = list.map(docCardHtml).join('');
  }
  function renderPicked() {
    $('#dPicked').innerHTML = docPending.map((fl, i) => {
      const dt = detectDocType(fl.name, fl.type);
      return `<div class="pick-item"><span class="pname">${dt.icon} ${esc(fl.name)} <small class="muted">(${esc(dt.label)})</small></span><span class="pmeta">${fmtSize(fl.size)} <button type="button" class="link-btn" data-pickrm="${i}">Remove</button></span></div>`;
    }).join('');
    show($('#dTitleField'), !!docEditing || docPending.length <= 1);
  }
  function openDocForm(id) {
    docEditing = id || null; docPending = [];
    const d = id ? state.docs.find(x => x.id === id) : null;
    $('#docHead').textContent = d ? 'Edit document' : 'Add document';
    const meta = $('#docAddedMeta');
    if (d) { meta.textContent = `Added to list: ${fmtDateTime(d.created)}`; show(meta, true); } else show(meta, false);
    $('#dCat').innerHTML = DCATS.map(c => `<option value="${c[0]}">${c[1]} ${c[2]}</option>`).join('');
    const catId = d && DCATS.some(c => c[0] === d.cat) ? d.cat : (d ? 'other' : (DCATS.some(c => c[0] === state.dfilter) ? state.dfilter : 'marksheet'));
    $('#dCat').value = catId;
    show($('#dCatCustom'), catId === 'other');
    $('#dCatCustom').value = d && d.customCat ? d.customCat : '';
    $('#dTitle').value = d ? d.title : ''; $('#dTag').value = d ? d.tag || '' : ''; $('#dUserDate').value = d ? d.userDate || '' : '';
    $('#dNotes').value = d ? d.notes || '' : '';
    $('#dFav').checked = !!(d && d.fav); $('#dPin').checked = !!(d && d.pinned);
    $('#docCsList').innerHTML = ((d && d.customSections) || []).map(s => csBlockHtml(s.heading, s.items)).join('');
    show($('#dFileBlock'), !d); show($('#dFileInfo'), !!d);
    if (d) {
      const dt = detectDocType(d.fname, d.mime);
      $('#dFileInfo').textContent = `${d.fname} · ${dt.label} · ${fmtSize(d.size || 0)}. To replace the file, delete this one and add it again.`;
    }
    show($('#dDelete'), !!d); renderPicked();
    $('#docSave').textContent = d ? 'Save' : 'Encrypt & save';
    $('#docOverlay').hidden = false; $('#docBody').scrollTop = 0;
  }
  async function saveDoc(ev) {
    ev.preventDefault();
    const cat = $('#dCat').value, customCat = cat === 'other' ? $('#dCatCustom').value.trim() : '';
    const wantPin = $('#dPin').checked;
    const customSections = readCsBlocks($('#docCsList'));
    const base = { cat, customCat, tag: $('#dTag').value.trim(), userDate: $('#dUserDate').value, customSections, notes: $('#dNotes').value.trim(), fav: $('#dFav').checked, pinned: wantPin };
    if (docEditing) {
      const d = state.docs.find(x => x.id === docEditing); if (!d) return;
      if (wantPin && !d.pinned && pinnedCount() >= MAX_PINNED) { toast(`Max ${MAX_PINNED} pinned items reached.`); return; }
      Object.assign(d, base, { title: $('#dTitle').value.trim() || d.title, pinAt: wantPin ? (d.pinAt || Date.now()) : 0, updated: Date.now() });
      addLog('edit', 'Updated document details', d.title);
      try { await persist(); } catch (e) { toast('Could not save'); return; }
      $('#docOverlay').hidden = true; renderAll(); toast('Changes saved'); return;
    }
    if (!docPending.length) { toast('Choose a file first'); return; }
    if (wantPin && docPending.length === 1 && pinnedCount() >= MAX_PINNED) { toast(`Max ${MAX_PINNED} pinned items reached.`); return; }
    const btn = $('#docSave'), label = btn.textContent, single = docPending.length === 1;
    const quota = (prefs.docQuotaMB || 250) * 1048576;
    let curUsed = state.docs.reduce((s, d) => s + (d.size || 0), 0);
    let added = 0, failed = 0, tooBig = 0, overQuota = 0;
    btn.disabled = true;
    try {
      for (let i = 0; i < docPending.length; i++) {
        btn.textContent = `Encrypting ${i + 1} of ${docPending.length}…`;
        const file = docPending[i];
        try {
          const p = await prepFile(file);
          if (p.size > MAX_DOC) { tooBig++; continue; }
          if (curUsed + p.size > quota) { overQuota++; continue; }
          const id = uid(), s = await sealBytes(p.buf, id);
          await idbPut({ id, iv: s.iv, ct: s.ct });
          const dt = detectDocType(p.name, p.mime);
          const docTitle = (single && $('#dTitle').value.trim()) || file.name.replace(/\.[^.]+$/, '') || 'Document';
          const now = Date.now();
          state.docs.push(Object.assign({ id, title: docTitle, fname: p.name, mime: p.mime, docType: dt.key, size: p.size, created: now, updated: now, pinAt: wantPin ? now : 0, useCount: 0 }, base, { pinned: single ? wantPin : false }));
          curUsed += p.size;
          addLog('add', 'Added document', `${docTitle} (${dt.label}, ${fmtSize(p.size)})`);
          added++;
        } catch (e) { failed++; }
      }
      if (added) await persist();
    } catch (e) { toast('Could not save. Storage may be full.'); }
    finally { btn.disabled = false; btn.textContent = label; }
    if (added) {
      docPending = []; $('#docOverlay').hidden = true; renderAll();
      toast(`${added} ${added === 1 ? 'document' : 'documents'} added` + (failed + tooBig + overQuota ? `, ${failed + tooBig + overQuota} skipped` : ''));
    } else if (overQuota) toast('Not enough allotted document space. Raise quota in Settings.');
    else if (tooBig) toast('That file is over 15 MB. Try a smaller scan.');
    else toast('Could not store the file on this device');
  }
  async function deleteDoc(id) {
    const d = state.docs.find(x => x.id === id); if (!d) return;
    const ok = await openPrompt({ title: 'Delete document?', text: `"${d.title}" and its stored file will be removed from this device.`, okLabel: 'Delete' });
    if (ok === null) return;
    let rec = null; try { rec = await idbGet(id); } catch (e) { /* ignore */ }
    const idx = state.docs.indexOf(d);
    state.docs.splice(idx, 1);
    try { await idbDel(id); } catch (e) { /* ignore */ }
    addLog('remove', 'Deleted document', `${d.title} (${d.fname})`);
    await persist(); $('#docOverlay').hidden = true; renderAll();
    toast('Document deleted', 'Undo', async () => {
      if (!state.unlocked || state.docs.some(x => x.id === id)) return;
      if (rec) { try { await idbPut(rec); } catch (e) { /* ignore */ } }
      state.docs.splice(Math.min(idx, state.docs.length), 0, d);
      addLog('add', 'Restored document', d.title); await persist(); renderAll(); toast('Document restored');
    });
  }
  function releaseView() {
    if (viewUrl) { URL.revokeObjectURL(viewUrl); viewUrl = null; }
    viewData = null; const b = $('#viewBody'); if (b) b.innerHTML = '';
  }
  async function openDoc(id) {
    const d = state.docs.find(x => x.id === id); if (!d) return;
    let bytes;
    try { bytes = await readDoc(d); } catch (e) { toast(e && e.missing ? 'This file is not stored on this device' : 'Could not open the file'); return; }
    bumpUsage(d);
    releaseView();
    viewUrl = URL.createObjectURL(new Blob([bytes], { type: d.mime || 'application/octet-stream' })); viewData = { d, bytes };
    const dt = detectDocType(d.fname, d.mime);
    const img = (/^image\//.test(d.mime) && !/svg/.test(d.mime)) || ['jpeg', 'jpg', 'pjpeg', 'avif', 'image'].includes(dt.key);
    const pdf = dt.key === 'pdf' || /pdf/.test(d.mime);
    $('#viewTitle').textContent = d.title;
    $('#viewBody').innerHTML = img ? `<img src="${viewUrl}" alt="${esc(d.title)}">`
      : pdf ? `<iframe class="pdf-frame" src="${viewUrl}" title="${esc(d.title)}"></iframe><p class="hint">PDF (${fmtSize(d.size || 0)}) · Added ${esc(fmtDateTime(d.created))}</p>`
      : `<div class="filecard"><div class="big">${dt.icon}</div><b>${esc(d.fname)}</b><span class="muted small">${esc(dt.label)} · ${fmtSize(d.size || 0)} · preview not available in browser</span></div>`;
    show($('#viewOpen'), !window.AndroidBridge && (img || pdf));
    $('#viewOverlay').hidden = false;
  }
  async function saveDocCopy(d, bytesOpt) {
    const ok = await confirmMasterPassword('Confirm password to download file', `Enter your master password to save an unencrypted copy of "${d.title}".`, 'Save copy');
    if (!ok) return;
    try {
      const bytes = bytesOpt || await readDoc(d);
      await saveBytes(d.fname, d.mime, bytes);
      addLog('download', 'Saved document copy', `${d.title} (${d.fname})`, true);
    } catch (e) {
      toast(e && e.missing ? 'This file is not stored on this device' : 'Could not read the file');
    }
  }
  async function onDocAct(ev) {
    const t = ev.target.closest('[data-act]'); if (!t) return;
    const d = state.docs.find(x => x.id === t.dataset.id), act = t.dataset.act; if (!d) return;
    if (act === 'dview') openDoc(d.id);
    else if (act === 'dedit') openDocForm(d.id);
    else if (act === 'dpin') await togglePin('doc', d.id);
    else if (act === 'ddownload') openDownloadCenter('single', { kind: 'doc', id: d.id, title: d.title });
    else if (act === 'dsave') await saveDocCopy(d);
    else if (act === 'cs-reveal') toggleReveal(t.dataset.k);
    else if (act === 'cs-copy') { const x = ((d.customSections || [])[+t.dataset.si] || { items: [] }).items[+t.dataset.ii] || {}; copyText(x.value, x.label || 'Detail', d.title, d); }
  }

  /* ---------- Wiring for Info + Documents ---------- */
  function buildLists() {
    $('#dlHolder').innerHTML = Object.entries(LISTS).map(([id, arr]) => `<datalist id="${id}">${arr.map(v => `<option value="${esc(v)}">`).join('')}</datalist>`).join('');
  }
  function bindNew() {
    $$('#mainTabs .tab').forEach(b => b.addEventListener('click', () => setTab(b.dataset.tab)));
    $('#infoList').addEventListener('click', onInfoAct);
    $('#infoAlert').addEventListener('click', onInfoAct);
    $('#docList').addEventListener('click', onDocAct);
    $('#docStorageDash').addEventListener('click', ev => {
      const r = ev.target.closest('[data-dtype]'); if (!r) return;
      state.dtypeFilter = state.dtypeFilter === r.dataset.dtype ? '' : r.dataset.dtype;
      renderAll();
    });

    $('#tplGrid').addEventListener('click', ev => {
      const b = ev.target.closest('[data-tpl]'); if (!b) return;
      $('#tplOverlay').hidden = true;
      if (b.dataset.tpl === 'phone_app') {
        state.tab = 'accounts'; setView('apps'); openAppModal(null); return;
      }
      const ex = TPLS[b.dataset.tpl].single ? state.cards.find(c => c.tpl === b.dataset.tpl) : null;
      openInfo(ex ? ex.id : null, b.dataset.tpl);
    });
    const form = $('#infoForm');
    form.addEventListener('submit', saveInfo);
    $('#iDelete').addEventListener('click', deleteInfo);
    form.addEventListener('input', ev => { const el = ev.target; if (!el.dataset) return; if (el.dataset.fmt) fmtInput(el); if (el.dataset.v) runHint(el); });
    form.addEventListener('change', ev => {
      const el = ev.target;
      if (el.dataset && el.dataset.v) runHint(el);
      if (el.dataset && el.dataset.hasOther) {
        const oth = document.getElementById(el.id + '_other');
        if (oth) { const on = el.value === '__other__'; show(oth, on); if (on) oth.focus(); }
      }
    });
    form.addEventListener('click', ev => {
      if (ev.target.closest('#iAddCf')) { $('#iCustom').insertAdjacentHTML('beforeend', cfRow()); const q = $$('#iCustom .cf-l'); q[q.length - 1].focus(); return; }
      if (ev.target.closest('#iAddCs')) { addCsBlock($('#iCsList')); return; }
    });
    wireCsDelegates(form);

    $('#dCat').addEventListener('change', () => show($('#dCatCustom'), $('#dCat').value === 'other'));
    $('#dPick').addEventListener('click', () => { guardUntil = Date.now() + 90000; $('#dFile').click(); });
    $('#dCam').addEventListener('click', () => { guardUntil = Date.now() + 90000; $('#dCamFile').click(); });
    const onPick = ev => {
      const files = Array.from(ev.target.files || []); ev.target.value = '';
      files.forEach(fl => { if (docPending.length < 10) docPending.push(fl); });
      if (docPending.length === 1 && !$('#dTitle').value.trim()) $('#dTitle').value = docPending[0].name.replace(/\.[^.]+$/, '');
      renderPicked();
    };
    $('#dFile').addEventListener('change', onPick); $('#dCamFile').addEventListener('change', onPick);
    $('#dPicked').addEventListener('click', ev => { const b = ev.target.closest('[data-pickrm]'); if (b) { docPending.splice(+b.dataset.pickrm, 1); renderPicked(); } });
    $('#docForm').addEventListener('submit', saveDoc);
    $('#dDelete').addEventListener('click', () => deleteDoc(docEditing));
    $('#viewSave').addEventListener('click', () => { if (viewData) saveDocCopy(viewData.d, viewData.bytes); });
    $('#viewOpen').addEventListener('click', () => { if (viewUrl) { guardUntil = Date.now() + 120000; window.open(viewUrl, '_blank'); } });
  }

  /* ---------------- Init ---------------- */
  function init() {
    buildThemePop(); fillSelects(); buildLists(); applyTheme(prefs.theme); bind(); bindExtras(); bindNew();
    syncScreenshotBlock();
    showLock('');
    if (!(window.crypto && crypto.subtle)) $('#lockError').textContent = 'Secure storage is not available here. Open KeyNest from the app or a secure page.';
    setInterval(tick, 15000);
  }
  init();
})();
