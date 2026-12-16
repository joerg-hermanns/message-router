'use strict';
// Message Router web admin - plain JavaScript, no external files. All text goes through textContent (no innerHTML).
//
// Architecture (single page app, no framework, no build step; served as an embedded resource by WebAdmin.cs):
//   - h(tag, attrs, ...children) creates DOM elements; every page is built from h() calls. Text is always added
//     as text nodes, so server data can never inject markup (and the strict CSP forbids inline script anyway).
//   - api(method, path, body) is the only way to talk to the server (JSON API under /api, see WebAdmin.cs).
//     It adds the anti-CSRF header X-MessageRouter and turns error responses into exceptions.
//   - pages: one async function per page, keyed by the URL hash (#overview, #registrations, ...). A page
//     function loads its data, builds its DOM and calls render() to replace the content of <main>.
//   - route() runs on every hash change: highlights the nav link, resets the leave guard, calls the page.
//   - guarded(fn, button) runs an action, disables the button meanwhile and shows errors as a toast.
//   - Pages with editable lists keep a local copy, a "dirty" flag and set leaveGuard, so leaving the page or
//     closing the tab asks before unsaved changes are lost.
//   - Small UI state (filters, checkboxes) is kept in sessionStorage so it survives page switches and reloads.
// Windows logon is done by the browser (Negotiate) before this script is even loaded.

// ------------------------------------------------------------------------------------------------ helpers
/**
 * Creates a DOM element.
 * @param {string} tag element name
 * @param {object} [attrs] attributes; "onX" keys add event listeners, "class" / "value" / "checked" set the
 *   property; null, undefined and false are skipped (handy for optional attributes), true sets an empty attribute
 * @param {...*} children nodes or values (become text nodes); arrays are flattened, null / undefined / false skipped
 * @returns {HTMLElement}
 */
function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'class') el.className = v;
    else if (k === 'value') el.value = v;
    else if (k === 'checked') el.checked = !!v;
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const c of children.flat(Infinity)) {
    if (c === null || c === undefined || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

/**
 * Calls the server API.
 * @param {string} method HTTP method
 * @param {string} path path below /api, with query string
 * @param {*} [body] sent as JSON; a Blob / File is sent as is (alarm sound upload)
 * @param {object} [headers] extra request headers
 * @returns {Promise<*>} the parsed JSON (or text) response
 * @throws {Error} with the server's { error } text, the plain text body, or "HTTP nnn"
 */
async function api(method, path, body, headers) {
  // X-MessageRouter: the server refuses changing requests without it (anti-CSRF, see WebAdmin.Gate)
  const opt = { method, headers: { 'X-MessageRouter': '1', ...(headers || {}) }, credentials: 'same-origin' };
  if (body instanceof Blob) opt.body = body;
  else if (body !== undefined) { opt.body = JSON.stringify(body); opt.headers['Content-Type'] = 'application/json'; }
  const r = await fetch('/api' + path, opt);
  const type = r.headers.get('Content-Type') || '';
  const data = type.includes('json') ? await r.json() : await r.text();
  if (!r.ok) throw new Error((data && data.error) || (typeof data === 'string' && data) || `HTTP ${r.status}`);
  return data;
}

let toastTimer;
/**
 * Shows a short message at the bottom right; a new toast replaces the previous one.
 * @param {string} msg text
 * @param {boolean} [error] red and shown longer (8 s instead of 3.5 s)
 */
function toast(msg, error) {
  const t = document.getElementById('toast');
  t.textContent = msg;
  t.className = 'toast' + (error ? ' error' : '');
  t.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { t.hidden = true; }, error ? 8000 : 3500);
}

const pad = n => String(n).padStart(2, '0');
/** Unix time in ms -> "yyyy-MM-dd HH:mm:ss" in the browser's time zone; a dash for 0 / null. */
function fmt(ms) {
  if (!ms) return '–';
  const d = new Date(ms);
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}
/** Unix time in ms -> "12 s ago", "5 min ago", "3 h ago", "2 d ago"; a dash for 0 / null. */
function ago(ms) {
  if (!ms) return '–';
  const s = Math.round((Date.now() - ms) / 1000);
  if (s < 60) return `${Math.max(s, 0)} s ago`;
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  if (s < 86400) return `${Math.round(s / 3600)} h ago`;
  return `${Math.round(s / 86400)} d ago`;
}
/** Coloured status pill; cls is a CSS class of app.css (.st.pending, .st.approved, ...), text defaults to cls. */
const st = (cls, text) => h('span', { class: 'st ' + cls }, text || cls);
/** Severity badge (LOW, MEDIUM, HIGH, CRITICAL - also the CSS class). */
const sev = s => h('span', { class: 'sev ' + s }, s);
/** Sets inline CSS properties through the DOM (the CSP blocks style="" attributes, not el.style); returns the element. */
const css = (el, props) => { Object.assign(el.style, props); return el; };

// ------------------------------------------------------------------------------------------------ dialogs
/**
 * Opens a modal dialog (native <dialog>): title, content and buttons at the bottom. Escape, the ✕ and a click
 * beside the dialog close it; it is removed from the page when closed, and route() closes open dialogs.
 * Close it with dlg.closeModal() and run code after closing with dlg.onClosed(fn) - not with the dialog's own
 * close() / "close" event, which some embedded browsers do not fire.
 * @param {string} title heading of the dialog
 * @param {Node|Array} content body
 * @param {Array<Node>} [actions] buttons at the bottom right
 * @param {string} [cls] extra class, e.g. 'wide'
 * @returns {HTMLDialogElement}
 */
function modal(title, content, actions, cls) {
  const dlg = h('dialog', { class: 'modal' + (cls ? ' ' + cls : '') },
    h('div', { class: 'modal-box' },
      h('div', { class: 'modal-head' }, h('h2', {}, title),
        h('button', { class: 'icon-btn', type: 'button', 'aria-label': 'Close', onclick: () => close() }, '✕')),
      h('div', { class: 'modal-body' }, content),
      actions && actions.length ? h('div', { class: 'modal-foot' }, actions) : null));
  const after = [];
  let closed = false;
  function close() {
    if (closed) return;
    closed = true;
    if (dlg.open) dlg.close();
    dlg.remove();
    after.forEach(fn => fn());
  }
  dlg.closeModal = close;
  dlg.onClosed = fn => after.push(fn);
  dlg.addEventListener('close', close);
  dlg.addEventListener('cancel', e => { e.preventDefault(); close(); });
  dlg.addEventListener('keydown', e => { if (e.key === 'Escape') { e.preventDefault(); close(); } });
  // a click on the backdrop has the dialog itself as target (the box covers the dialog's whole area)
  dlg.addEventListener('click', e => { if (e.target === dlg) close(); });
  document.body.append(dlg);
  dlg.showModal();
  return dlg;
}
/**
 * Asks for a confirmation in a styled dialog instead of the browser's confirm().
 * @param {string|Node|Array} text question
 * @param {string} [ok] label of the confirming button
 * @param {string} [cls] class of the confirming button: primary, danger, ok
 * @returns {Promise<boolean>} true when confirmed
 */
function ask(text, ok = 'OK', cls = 'primary') {
  return new Promise(resolve => {
    let yes = false;
    const okBtn = h('button', { class: cls, type: 'button', onclick: () => { yes = true; d.closeModal(); } }, ok);
    const d = modal('Please confirm', h('div', { class: 'ask' }, text), [h('button', { type: 'button', onclick: () => d.closeModal() }, 'Cancel'), okBtn]);
    d.onClosed(() => resolve(yes));
    okBtn.focus();
  });
}
/**
 * "⋯" menu of a table row: a <details> with buttons; a click elsewhere closes it (document listener below).
 * @param {Array} items [label, async handler, cls] - null entries are skipped
 */
function rowMenu(items) {
  const d = h('details', { class: 'menu' }, h('summary', { title: 'More actions', 'aria-label': 'More actions' }, '⋯'),
    h('div', { class: 'menu-list' }, items.filter(Boolean).map(([label, fn, cls]) =>
      h('button', { type: 'button', class: cls || null, onclick: e => { d.open = false; guarded(fn, e.target); } }, label))));
  // the list is placed fixed on the screen (below or above the ⋯ button), so the scrolling table frame does not cut it off
  d.addEventListener('toggle', () => {
    if (!d.open) return;
    const list = d.querySelector('.menu-list'), r = d.querySelector('summary').getBoundingClientRect();
    const below = window.innerHeight - r.bottom > list.offsetHeight + 12;
    css(list, { position: 'fixed', right: (document.documentElement.clientWidth - r.right) + 'px',
      top: below ? (r.bottom + 4) + 'px' : 'auto', bottom: below ? 'auto' : (window.innerHeight - r.top + 4) + 'px' });
  });
  return d;
}
document.addEventListener('click', e => {
  document.querySelectorAll('details.menu[open]').forEach(d => { if (!d.contains(e.target)) d.open = false; });
});
// an open row menu closes when the page or the table scrolls (it would stay where it was placed)
document.addEventListener('scroll', () => document.querySelectorAll('details.menu[open]').forEach(d => { d.open = false; }), true);
/**
 * Table in a horizontally scrolling wrapper.
 * @param {Array} heads column headings
 * @param {HTMLElement|Array} rows a ready tbody element (kept, so the caller can refill it later) or an array of tr elements
 */
const table = (heads, rows) => h('div', { class: 'scroll' }, h('table', {}, h('thead', {}, h('tr', {}, heads.map(x => h('th', {}, x)))), rows instanceof Node && rows.tagName === 'TBODY' ? rows : h('tbody', {}, rows)));
const main = () => document.getElementById('main');
/**
 * Sections as a menu on the left (narrow windows: tabs on top), one section shown at a time - the settings layout
 * of MailRouter. The chosen section is kept in sessionStorage, so it survives a reload after saving.
 * All sections stay in the DOM: values typed into a hidden section are kept.
 * @param {string} key sessionStorage key for the chosen section
 * @param {Array} sections [id, title, content] - content: node(s) shown in a card under the title
 */
function sideTabs(key, sections) {
  let cur = sessionStorage.getItem(key);
  if (!sections.some(x => x[0] === cur)) cur = sections[0][0];
  const links = sections.map(([id, title]) => h('a', { href: '#', 'data-tab': id, onclick: e => { e.preventDefault(); show(id); } }, title));
  const panels = sections.map(([id, title, content]) => h('section', { class: 'panel', 'data-tab': id }, h('h2', {}, title), content));
  function show(id) {
    sessionStorage.setItem(key, id);
    links.forEach(a => a.classList.toggle('current', a.dataset.tab === id));
    panels.forEach(p => { p.hidden = p.dataset.tab !== id; });
  }
  show(cur);
  return h('div', { class: 'side-tabs' }, h('nav', { class: 'tabs', 'aria-label': 'Sections' }, links), h('div', { class: 'tab-panels' }, panels));
}
/** Replaces the page content (main) with the given nodes; null / undefined / false entries are skipped. */
function render(...nodes) { main().replaceChildren(...nodes.flat(Infinity).filter(n => n !== null && n !== undefined && n !== false)); }
/**
 * Runs a (usually async) action and shows a failure as a red toast instead of an unhandled rejection.
 * @param {Function} fn the action
 * @param {HTMLButtonElement} [button] disabled while the action runs (prevents double clicks)
 */
async function guarded(fn, button) {
  if (button) button.disabled = true;
  try { await fn(); } catch (e) { toast(e.message, true); } finally { if (button) button.disabled = false; }
}

// ------------------------------------------------------------------------------------------------ routing
let me = null;           // GET /api/me: logged-on user and server facts, loaded once at start
let leaveGuard = null;   // returns true when the current page has unsaved changes
const pages = {};        // page name (URL hash without #) -> async page function

/**
 * Shows the page named by the URL hash ("#groups" -> pages.groups; unknown or empty -> overview).
 * Also used as "reload the current page" after a save. Errors of the page function replace the page content.
 */
async function route() {
  // "#page/extra" -> "page"
  const page = (location.hash || '#overview').slice(1).split('/')[0];
  const fn = pages[page] || pages.overview;
  document.querySelectorAll('#nav a').forEach(a => a.classList.toggle('active', a.dataset.page === page));
  // top bar: name of the page (as in the menu); the menu of narrow windows closes
  const link = document.querySelector(`#nav a[data-page="${pages[page] ? page : 'overview'}"] .nav-text`);
  document.getElementById('topbar-title').textContent = link ? link.textContent : '';
  setNav(false);
  document.querySelectorAll('dialog.modal').forEach(d => d.closeModal());
  // the new page sets its own guard if it has editable state
  leaveGuard = null;
  try { await fn(); } catch (e) { render(h('div', { class: 'notice bad' }, e.message)); }
  refreshBadge();
}

window.addEventListener('hashchange', route);
// leave guard: closing / reloading the tab shows the browser's own "leave site?" prompt ...
window.addEventListener('beforeunload', e => { if (leaveGuard && leaveGuard()) { e.preventDefault(); e.returnValue = ''; } });
// ... and a click on a nav link asks first; preventDefault keeps the hash, so route() does not run.
// (Links inside the page and the browser's back button are not guarded.)
document.addEventListener('click', e => {
  const a = e.target.closest('#nav a');
  if (a && leaveGuard && leaveGuard() && !confirm('Discard unsaved changes?')) e.preventDefault();
});

/**
 * Updates the counter of waiting registrations next to "Approvals" and the status pill in the top bar
 * (after every page change).
 */
async function refreshBadge() {
  try {
    const regs = await api('GET', '/registrations?status=pending');
    const b = document.getElementById('badge-pending');
    b.textContent = regs.length;
    b.hidden = regs.length === 0;
    const pill = document.getElementById('status-pill');
    pill.className = 'svc-pill ' + (regs.length ? 'warn' : 'ok');
    pill.title = regs.length ? 'Open the approvals' : 'Server running, nothing waiting for approval';
    document.getElementById('status-text').textContent = regs.length ? `${regs.length} waiting for approval` : 'Running';
    pill.hidden = false;
  } catch { /* ignore */ }
}

// ------------------------------------------------------------------------------------------------ appearance, menu
// Appearance: automatic (follows Windows), light or dark - kept in localStorage, applied as <html data-theme>.
const THEMES = { auto: 'automatic', light: 'light', dark: 'dark' };
/** Applies the stored appearance and updates the button tooltip. */
function applyTheme() {
  const t = localStorage.getItem('mrTheme') || 'auto';
  document.documentElement.dataset.theme = t;
  const b = document.getElementById('theme-btn');
  if (b) b.title = `Appearance: ${THEMES[t]} – click to switch (automatic → light → dark)`;
}
applyTheme();
document.getElementById('theme-btn').addEventListener('click', () => {
  const next = { auto: 'light', light: 'dark', dark: 'auto' }[localStorage.getItem('mrTheme') || 'auto'];
  localStorage.setItem('mrTheme', next);
  applyTheme();
});
// Narrow windows: the side menu slides in with the menu button and closes on a click outside or on a link.
function setNav(open) {
  document.body.classList.toggle('nav-open', open);
  document.getElementById('nav-toggle').setAttribute('aria-expanded', open ? 'true' : 'false');
}
document.getElementById('nav-toggle').addEventListener('click', () => setNav(!document.body.classList.contains('nav-open')));
document.getElementById('sidebar-backdrop').addEventListener('click', () => setNav(false));

// ------------------------------------------------------------------------------------------------ overview
/** Overview: counter cards (each links to its page), warnings (groups.json error, access list off) and server facts. */
pages.overview = async () => {
  const days = +(sessionStorage.getItem('dashDays') || 14);
  const [o, d] = await Promise.all([api('GET', '/overview'), api('GET', '/dashboard?days=' + days)]);
  const s = me.server;
  // card(value, label, link, highlight)
  const card = (v, l, href, alert) => h('a', { class: 'card' + (alert ? ' alert' : ''), href: href || null }, h('div', { class: 'l' }, l), h('div', { class: 'v' }, v));
  const older = d.versions.filter(v => v.older).reduce((n, v) => n + v.count, 0);
  const missed = d.states.timeout + d.states.expired;

  // status band: everything that needs attention, or one green line
  const issues = [
    o.pending ? ['warn', `${o.pending} registration(s) waiting for approval`, '#registrations'] : null,
    o.groupsError ? ['bad', 'groups.json has an error: ' + o.groupsError, '#groups'] : null,
    o.accessActive ? null : ['warn', 'The access list is off – the web admin can be reached from every address', '#access'],
    older ? ['warn', `${older} client(s) online run an older version`, '#online'] : null,
    missed ? ['info', `${missed} recipient(s) did not get or did not confirm a message in the last ${d.days} days`, '#messages'] : null,
  ].filter(Boolean);
  const band = issues.some(i => i[0] !== 'info')
    ? h('div', { class: 'status-band warn' }, h('div', { class: 'sb-title' }, 'Needs attention'),
        h('ul', {}, issues.map(([cls, text, href]) => h('li', { class: cls }, h('a', { href }, text)))))
    : h('div', { class: 'status-band ok' }, h('div', { class: 'sb-title' }, 'All good'),
        h('div', {}, `${o.sessionsOnline} client(s) online · server ${d.serverVersion}`,
          issues.length ? [' · ', h('a', { href: issues[0][2] }, issues[0][1])] : null));

  // messages per day: stacked bars by severity
  const max = Math.max(1, ...d.perDay.map(x => x.low + x.medium + x.high + x.critical));
  const sevs = [['critical', 'CRITICAL'], ['high', 'HIGH'], ['medium', 'MEDIUM'], ['low', 'LOW']];
  const bars = h('div', { class: 'bars' + (d.perDay.length > 31 ? ' dense' : '') }, d.perDay.map((x, i) => {
    const total = x.low + x.medium + x.high + x.critical;
    const dt = new Date(x.day + 'T00:00:00');
    const we = dt.getDay() === 0 || dt.getDay() === 6;
    // with many days only every 7th date is written under the bars
    const showLabel = d.perDay.length <= 31 || (d.perDay.length - 1 - i) % 7 === 0;
    return h('div', { class: 'bar-col', title: `${x.day}: ${total} message(s)` + (total ? ' – ' + sevs.filter(([k]) => x[k]).map(([k, n]) => `${x[k]} ${n}`).join(', ') : '') },
      h('div', { class: 'bar-n' }, total && d.perDay.length <= 31 ? String(total) : ''),
      css(h('div', { class: 'bar' }, sevs.map(([k, n]) => x[k] ? css(h('div', { class: 'seg ' + n }), { flexGrow: x[k] }) : null)), { height: (total / max * 100) + '%' }),
      h('div', { class: 'bar-x' + (we ? ' we' : '') }, showLabel ? `${pad(dt.getDate())}.${pad(dt.getMonth() + 1)}.` : ''));
  }));
  const range = h('select', { class: 'small-select', 'aria-label': 'Period', onchange: e => { sessionStorage.setItem('dashDays', e.target.value); route(); } },
    [7, 14, 30, 90].map(n => h('option', { value: n, selected: n === days || null }, `last ${n} days`)));

  // delivery: share of the recipient states
  const parts = [['confirmed', 'confirmed', d.states.confirmed], ['received', 'shown, not confirmed yet', d.states.received],
    ['pending', 'waiting (user offline)', d.states.pending], ['timeout', 'not confirmed (timeout)', d.states.timeout],
    ['expired', 'not delivered', d.states.expired]];
  const finished = d.states.confirmed + d.states.timeout + d.states.expired;
  const rate = finished ? Math.round(d.states.confirmed / finished * 100) : null;
  const dur = ms => ms == null ? '–' : ms < 60000 ? Math.round(ms / 1000) + ' s' : ms < 3600000 ? Math.round(ms / 60000) + ' min' : (ms / 3600000).toFixed(1) + ' h';
  const delivery = h('div', {},
    h('div', { class: 'kpis' },
      h('div', {}, h('div', { class: 'l' }, 'confirmed'), h('div', { class: 'v' + (rate != null && rate < 90 ? ' warn' : '') }, rate == null ? '–' : rate + ' %')),
      h('div', {}, h('div', { class: 'l' }, 'median to confirm'), h('div', { class: 'v' }, dur(d.confirmMedianMs))),
      h('div', {}, h('div', { class: 'l' }, 'messages / recipients'), h('div', { class: 'v' }, `${d.messages} / ${d.recipients}`))),
    d.recipients ? h('div', { class: 'stack' }, parts.map(([k, l, n]) => n ? css(h('div', { class: 'seg ' + k, title: `${l}: ${n}` }), { flexGrow: n }) : null)) : null,
    h('ul', { class: 'legend col' }, parts.map(([k, l, n]) => h('li', {}, h('span', { class: 'sw ' + k }), h('span', { class: 'grow' }, l), h('b', {}, String(n))))));

  // small ranked lists; a click opens the Messages page with that filter
  const filterLink = (label, filter) => h('a', { href: '#messages', title: label, onclick: () => sessionStorage.setItem('msgFilter', JSON.stringify(filter)) }, label);
  const senders = d.topSenders.length
    ? h('ul', { class: 'ranked' }, d.topSenders.map(x => h('li', {}, filterLink(x.sender, { sender: x.sender }), h('span', { class: 'n' }, String(x.count)))))
    : h('div', { class: 'empty' }, 'no messages');
  const missedList = d.missed.length
    ? h('ul', { class: 'ranked' }, d.missed.map(x => h('li', {}, filterLink(x.upn, { user: x.upn }),
        h('span', { class: 'n' }, [x.timeout ? x.timeout + ' timeout' : '', x.expired ? x.expired + ' not delivered' : ''].filter(Boolean).join(' · ')))))
    : h('div', { class: 'empty' }, 'Everybody got and confirmed their messages.');
  const versions = d.versions.length
    ? h('ul', { class: 'ranked' }, d.versions.map(v => h('li', {}, h('a', { href: '#online', class: 'mono' }, v.version),
        h('span', { class: 'n' }, `${v.count} `, v.older ? st('pending', 'older') : st('approved', 'current')))))
    : h('div', { class: 'empty' }, 'no client online');

  render(
    h('h1', {}, 'Overview'),
    band,
    h('div', { class: 'cards' },
      card(o.pending, 'waiting for approval', '#registrations', o.pending > 0),
      card(o.usersOnline, 'users online', '#online'),
      card(o.sessionsOnline, 'clients online', '#online'),
      card(o.clients, 'approved clients', '#registrations'),
      card(o.senders, 'approved senders', '#registrations'),
      card(o.messages24h, 'messages (24 h)', '#messages'),
      card(o.groups, 'groups', '#groups'),
      card(o.sound ? 'yes' : 'no', 'alarm sound set', '#settings')),
    h('div', { class: 'dash-grid' },
      h('section', { class: 'panel' }, h('div', { class: 'panel-head' }, h('h2', {}, 'Messages per day'), range),
        d.messages ? bars : h('div', { class: 'empty' }, `No messages in the last ${d.days} days.`),
        h('ul', { class: 'legend' }, sevs.slice().reverse().map(([, n]) => h('li', {}, h('span', { class: 'sw ' + n }), n)))),
      h('section', { class: 'panel' }, h('div', { class: 'panel-head' }, h('h2', {}, 'Delivery'), h('span', { class: 'muted small' }, `last ${d.days} days`)), delivery)),
    h('div', { class: 'dash-grid three' },
      h('section', { class: 'panel' }, h('h2', {}, 'Top senders'), senders),
      h('section', { class: 'panel' }, h('h2', {}, 'Missed by user'), missedList),
      h('section', { class: 'panel' }, h('h2', {}, 'Client versions online'), versions)),
    h('section', { class: 'panel' }, h('h2', {}, 'Server'),
      h('table', { class: 'kv' }, h('tbody', {},
        [['Computer', s.machine], ['Version', s.version], ['UDP port (clients, senders)', s.udpPort], ['Web admin port (HTTPS)', s.webPort],
         ['Server key fingerprint', h('span', { class: 'mono' }, s.fingerprint)],
         ['Web certificate (SHA-256)', h('span', { class: 'mono' }, s.certificate || '–')],
         ['Data folder', h('span', { class: 'mono' }, s.dataDir)]]
          .map(([k, v]) => h('tr', {}, h('td', {}, k), h('td', {}, v)))))));
};

// ------------------------------------------------------------------------------------------------ registrations
/**
 * Approvals: registered client / sender keys with approve, reject and delete. The status filter reloads from
 * the server; the text filter only filters the loaded list in the browser.
 */
pages.registrations = async () => {
  const status = sessionStorage.getItem('regFilter') || 'pending';
  const filter = h('select', { 'aria-label': 'Status', onchange: e => { sessionStorage.setItem('regFilter', e.target.value); route(); } },
    ['pending', 'approved', 'rejected', 'all'].map(x => h('option', { value: x, selected: x === status || null }, x)));
  const search = h('input', { type: 'search', placeholder: 'Filter (name, computer, ID) …', value: sessionStorage.getItem('regSearch') || '' });
  const regs = await api('GET', '/registrations?status=' + status);
  const body = h('tbody');
  const selected = new Set();
  let shown = [];
  const all = h('input', { type: 'checkbox', title: 'Select all shown', 'aria-label': 'Select all shown' });
  const bulkInfo = h('span', { class: 'bulk-n' });
  // bulk action on the selected registrations, after a confirmation that lists them
  const runBulk = (action, btn) => guarded(async () => {
    const list = regs.filter(r => selected.has(r.keyId));
    const verb = { approve: 'Approve', reject: 'Reject', delete: 'Delete' }[action];
    if (!await ask([h('p', {}, `${verb} ${list.length} registration(s)?`),
        h('ul', { class: 'ask-list' }, list.slice(0, 12).map(r => h('li', {}, `${r.identity} (${r.machine})`)),
          list.length > 12 ? h('li', { class: 'muted' }, `… and ${list.length - 12} more`) : null),
        action === 'delete' ? h('p', { class: 'muted' }, 'A deleted client that registers again must be approved again.') : null],
      verb, action === 'approve' ? 'ok' : action === 'delete' ? 'danger' : 'primary')) return;
    const r = await api('POST', '/registrations/bulk', { action, keyIds: list.map(x => x.keyId) });
    toast(`${r.done} registration(s) ${action === 'approve' ? 'approved' : action === 'reject' ? 'rejected' : 'deleted'}`);
    route();
  }, btn);
  const bulk = h('div', { class: 'bulk-bar', hidden: true }, bulkInfo,
    h('button', { class: 'ok', onclick: e => runBulk('approve', e.target) }, 'Approve'),
    h('button', { onclick: e => runBulk('reject', e.target) }, 'Reject'),
    h('button', { class: 'danger', onclick: e => runBulk('delete', e.target) }, 'Delete'),
    h('span', { class: 'grow' }),
    h('button', { class: 'mini', onclick: () => { selected.clear(); fill(); } }, 'Clear selection'));
  const sync = () => {
    bulk.hidden = selected.size === 0;
    bulkInfo.textContent = `${selected.size} selected`;
    all.checked = shown.length > 0 && shown.every(r => selected.has(r.keyId));
    all.indeterminate = !all.checked && shown.some(r => selected.has(r.keyId));
  };
  all.addEventListener('change', () => { const on = all.checked; shown.forEach(r => on ? selected.add(r.keyId) : selected.delete(r.keyId)); fill(); });
  // single actions
  const decide = (r, a) => async () => { await api('POST', `/registrations/${r.keyId}/${a}`); toast(`${r.identity}: ${a === 'approve' ? 'approved' : 'rejected'}`); route(); };
  const remove = r => async () => {
    if (!await ask(`Delete the registration of ${r.identity} (${r.machine})? If this client registers again, it must be approved again.`, 'Delete', 'danger')) return;
    await api('DELETE', `/registrations/${r.keyId}`); toast('deleted'); route();
  };
  // compare the key fingerprint with the one the client shows, then decide
  const compare = r => {
    const d = modal('Compare the key fingerprint', [
      h('table', { class: 'kv' }, h('tbody', {},
        [['Identity', r.identity], ['Type', r.kind], ['Computer', r.machine], ['Windows user', r.osUser || '–'], ['ID', h('span', { class: 'mono' }, r.shortId)],
         ['Status', st(r.status)], ['Registered', fmt(r.createdAt)], ['Last address', r.lastAddress || '–']].map(([k, v]) => h('tr', {}, h('td', {}, k), h('td', {}, v))))),
      h('div', { class: 'fp-big' }, String(r.fingerprint || '').split(/\s+/).filter(Boolean).map(g => h('span', {}, g))),
      h('p', { class: 'muted small' }, r.kind === 'sender'
        ? 'On the sending computer: "mrsend info" shows the fingerprint (mrsend also prints it while it waits for the approval).'
        : 'On the client: right-click the tray icon → About. All groups must match – otherwise the request does not come from this computer.')],
      [h('button', { class: 'danger', onclick: () => { d.closeModal(); guarded(decide(r, 'reject')); } }, 'Does not match – reject'),
       r.status !== 'approved' ? h('button', { class: 'ok', onclick: () => { d.closeModal(); guarded(decide(r, 'approve')); } }, 'Matches – approve')
         : h('button', { onclick: () => d.closeModal() }, 'Close')]);
  };
  // (re)fills the table from regs with the text filter applied; runs on every keystroke
  const fill = () => {
    const q = search.value.trim().toLowerCase();
    sessionStorage.setItem('regSearch', search.value);
    shown = regs.filter(r => !q || [r.identity, r.machine, r.osUser, r.shortId, r.lastAddress].join(' ').toLowerCase().includes(q));
    body.replaceChildren(...shown.map(r => {
      const tr = h('tr', { class: selected.has(r.keyId) ? 'sel' : null });
      const box = h('input', { type: 'checkbox', 'aria-label': 'Select ' + r.identity, checked: selected.has(r.keyId),
        onchange: e => { e.target.checked ? selected.add(r.keyId) : selected.delete(r.keyId); tr.classList.toggle('sel', e.target.checked); sync(); } });
      tr.append(
        h('td', { class: 'chk' }, box),
        h('td', {}, st(r.status)),
        h('td', {}, r.kind),
        h('td', {}, h('span', { class: 'dot' + (r.online ? ' on' : ''), title: r.online ? 'online' : 'offline' }), ' ', r.identity),
        h('td', {}, r.machine, h('div', { class: 'small muted' }, r.osUser)),
        h('td', { class: 'mono' }, r.shortId, h('div', { class: 'fp', title: 'key fingerprint' }, r.fingerprint)),
        h('td', { class: 'nowrap' }, fmt(r.createdAt)),
        h('td', { class: 'nowrap' }, ago(r.lastSeen), h('div', { class: 'small muted' }, r.lastAddress || '')),
        h('td', { class: 'nowrap actions' },
          r.status === 'pending' ? h('button', { class: 'mini ok', onclick: e => guarded(decide(r, 'approve'), e.target) }, 'Approve') : null,
          rowMenu([
            ['Compare fingerprint …', async () => compare(r)],
            r.status === 'rejected' ? ['Approve', decide(r, 'approve')] : null,
            r.status !== 'rejected' ? ['Reject', decide(r, 'reject')] : null,
            ['Delete …', remove(r), 'danger']])));
      return tr;
    }));
    if (!shown.length) body.append(h('tr', {}, h('td', { colspan: 9, class: 'empty' },
      q ? 'Nothing matches the filter.' : status === 'pending' ? 'No registration is waiting for approval.' : 'none')));
    sync();
  };
  search.addEventListener('input', fill);
  render(
    h('h1', {}, 'Approvals'),
    h('p', { class: 'muted' }, 'New clients and senders register with their own key and must be approved before they receive or send messages. ',
      'If in doubt, compare the key fingerprint (⋯ → Compare fingerprint) with the one the client shows. Tick several rows to decide on them at once.'),
    h('div', { class: 'toolbar' }, filter, search, h('span', { class: 'grow' }), h('button', { onclick: route }, 'Refresh')),
    bulk,
    h('div', { class: 'scroll' }, h('table', {},
      h('thead', {}, h('tr', {}, h('th', { class: 'chk' }, all), ['Status', 'Type', 'Identity', 'Computer / Windows user', 'ID / key', 'Registered', 'Last seen', ''].map(x => h('th', {}, x)))),
      body)));
  fill();
};

// ------------------------------------------------------------------------------------------------ online
let onlineTimer;   // auto refresh interval of the online page (module level, so a new visit can stop the old one)
/**
 * Clients online: running client instances with address, version and last report; optionally offline ones too,
 * and an optional auto refresh every 5 seconds.
 */
pages.online = async () => {
  const all = sessionStorage.getItem('sesAll') === '1';
  const auto = h('input', { type: 'checkbox', checked: sessionStorage.getItem('sesAuto') === '1',
    onchange: e => sessionStorage.setItem('sesAuto', e.target.checked ? '1' : '') });
  const count = h('span', { class: 'muted' });
  const body = h('tbody', {});
  // the address the client talks from (IP:port as the server sees it); the addresses the client reports
  // for itself only on hover over the (i), or with a click on it
  // an IPv6 address may break once, after the colon nearest its middle - only when the column is too narrow
  // (returns [first half, <wbr>, second half]; an IPv4 address is returned unchanged)
  const splitMid = a => {
    if ((a.match(/:/g) || []).length < 2) return [a];
    let best = -1;
    for (let i = a.indexOf(':'); i >= 0; i = a.indexOf(':', i + 1))
      if (best < 0 || Math.abs(i + 1 - a.length / 2) < Math.abs(best + 1 - a.length / 2)) best = i;
    return [a.slice(0, best + 1), h('wbr'), a.slice(best + 1)];
  };
  const openAddr = new Set();   // lists opened with (i) stay open across refreshes
  // shown: the observed address (as the server sees it, NAT included), else the client's first own address
  const addrCell = s => {
    const own = s.addresses || [];
    const shown = s.observed || (own.length ? `${own[0]}:${s.port}` : '–');
    const tip = own.length ? 'Addresses of the computer:\n' + own.join('\n') + `\n\nListening port: ${s.port}` : `Listening port: ${s.port}`;
    const list = h('div', { class: 'addrlist muted', hidden: !openAddr.has(s.instanceId) }, own.map(a => h('div', {}, splitMid(a))));
    const info = h('button', { type: 'button', class: 'info', title: tip, 'aria-label': 'all addresses',
      onclick: () => { list.hidden = !list.hidden; if (list.hidden) openAddr.delete(s.instanceId); else openAddr.add(s.instanceId); } }, 'i');
    return h('td', { class: 'mono small' }, h('span', { class: 'nowrap' }, shown, ' ', info), list);
  };
  // reloads only the table body, so the toolbar (checkboxes) keeps its state during auto refresh
  const load = async () => {
    const list = await api('GET', '/sessions' + (all ? '?all=true' : ''));
    count.textContent = `${list.length} client(s)`;
    body.replaceChildren(...(list.length ? list.map(s => h('tr', {},
      all ? h('td', {}, st(s.online ? 'online' : 'offline')) : null,
      h('td', { class: 'nowrap' }, s.upn), h('td', { class: 'nowrap' }, s.machine),
      addrCell(s),
      h('td', { class: 'nowrap' }, s.version),
      h('td', {}, h('span', { class: 'nowrap' }, fmt(s.startedAt).slice(0, 10)), ' ', h('span', { class: 'nowrap' }, fmt(s.startedAt).slice(11))),
      h('td', { class: 'nowrap' }, ago(s.lastSeen))))
      : [h('tr', {}, h('td', { colspan: all ? 7 : 6, class: 'muted' }, all ? 'no clients' : 'no clients online'))]));
  };
  // auto refresh: one interval at a time (the old one is stopped on every visit). It stops itself once another
  // page is shown, and skips ticks while the box is unchecked or the browser tab is hidden.
  clearInterval(onlineTimer);
  onlineTimer = setInterval(() => {
    if (location.hash !== '#online') clearInterval(onlineTimer);
    else if (auto.checked && !document.hidden) guarded(load);
  }, 5000);
  render(
    h('h1', {}, 'Clients online'),
    h('div', { class: 'toolbar' },
      h('label', {}, h('input', { type: 'checkbox', checked: all, onchange: e => { sessionStorage.setItem('sesAll', e.target.checked ? '1' : ''); route(); } }), ' show offline clients too'),
      h('label', {}, auto, ' refresh automatically (5 s)'),
      h('span', { class: 'grow' }), count, h('button', { onclick: e => guarded(load, e.target) }, 'Refresh')),
    table([all ? '' : null, 'User (UPN)', 'Computer', 'Address', 'Version', 'Online since', 'Last report'].filter(x => x !== null), body));
  await load();
};

// ------------------------------------------------------------------------------------------------ messages
// display texts for the recipient states and the reasons a pop-up was closed on one client
const stateLabel = { pending: 'open', received: 'received', confirmed: 'confirmed', timeout: 'timeout', expired: 'not delivered' };
const reasonLabel = { confirmed: 'confirmed', timeout: 'timeout', dismissed: 'confirmed elsewhere' };

/** Messages: the history in pages of 50 with search and filters (severity, state, sender, user); a click on a row opens its details. */
pages.messages = async () => {
  // filters live in sessionStorage (msgFilter); the Overview links set sender or user there before opening this page
  let f = {};
  try { f = JSON.parse(sessionStorage.getItem('msgFilter') || '{}') || {}; } catch { f = {}; }
  const old = sessionStorage.getItem('msgUser');   // filter key of version 1.5.8 and older
  if (old && !f.user) f.user = old;
  sessionStorage.removeItem('msgUser');
  let offset = 0;
  const pageSize = 50;
  const q = h('input', { type: 'search', class: 'search-wide', placeholder: 'Search title, text, recipients, sender …', value: f.q || '' });
  const severity = h('select', { 'aria-label': 'Severity' }, h('option', { value: '' }, 'all severities'),
    ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'].map(x => h('option', { value: x, selected: x === f.severity || null }, x)));
  const state = h('select', { 'aria-label': 'State' }, [['', 'all states'], ['open', 'not confirmed yet'], ['confirmed', 'all confirmed'],
    ['timeout', 'with timeout'], ['expired', 'with not delivered']].map(([v, l]) => h('option', { value: v, selected: v === (f.state || '') || null }, l)));
  const sender = h('select', { 'aria-label': 'Sender' }, h('option', { value: '' }, 'all senders'));
  const user = h('input', { type: 'search', placeholder: 'to user (UPN)', value: f.user || '' });
  const reset = h('button', { class: 'mini', onclick: () => { sessionStorage.removeItem('msgFilter'); route(); } }, 'Reset filters');
  const body = h('tbody');
  const info = h('span', { class: 'muted' });
  const prev = h('button', { onclick: () => { offset = Math.max(0, offset - pageSize); guarded(load); } }, '‹ Newer');
  const next = h('button', { onclick: () => { offset += pageSize; guarded(load); } }, 'Older ›');
  let sendersLoaded = false;
  const current = () => ({ q: q.value.trim(), severity: severity.value, state: state.value,
    sender: sendersLoaded ? sender.value : f.sender || '', user: user.value.trim() });
  async function load() {
    const c = current();
    sessionStorage.setItem('msgFilter', JSON.stringify(c));
    const qs = new URLSearchParams({ ...Object.fromEntries(Object.entries(c).filter(([, v]) => v)), offset, limit: pageSize });
    const r = await api('GET', '/messages/search?' + qs);
    if (!sendersLoaded) {
      sendersLoaded = true;
      sender.append(...r.senders.map(x => h('option', { value: x.sender, selected: x.sender === c.sender || null }, `${x.sender} (${x.count})`)));
      if (c.sender && !r.senders.some(x => x.sender === c.sender)) sender.append(h('option', { value: c.sender, selected: true }, c.sender));
    }
    const filtered = Object.values(c).some(Boolean);
    reset.hidden = !filtered;
    body.replaceChildren(...(r.items.length ? r.items.map(m => h('tr', { class: 'click', onclick: () => guarded(() => showMessage(m.id)) },
        h('td', { class: 'nowrap' }, fmt(m.createdAt)), h('td', {}, sev(m.severity)),
        h('td', {}, m.fromLabel || m.sender, m.fromLabel ? h('div', { class: 'small muted' }, m.sender) : null),
        h('td', {}, m.targets),
        h('td', {}, h('b', {}, m.title || ''), h('div', { class: 'small muted' }, m.preview)),
        h('td', { class: 'nowrap' }, deliveryPill(m),
          h('div', { class: 'small muted' }, [m.received ? `${m.received} received` : '', m.pending ? `${m.pending} open` : '',
            m.timeouts ? `${m.timeouts} timeout` : '', m.expired ? `${m.expired} not delivered` : ''].filter(Boolean).join(' · ')))))
      : [h('tr', {}, h('td', { colspan: 6, class: 'empty' }, filtered ? 'No message matches the filters.' : 'No messages yet. ',
          filtered ? null : h('a', { href: '#send' }, 'Send one')))]));
    info.textContent = r.total ? `${r.offset + 1}–${r.offset + r.items.length} of ${r.total}` : '';
    prev.disabled = r.offset === 0;
    next.disabled = r.offset + r.items.length >= r.total;
  }
  let timer = null;
  const reload = () => { offset = 0; guarded(load); };
  q.addEventListener('input', () => { clearTimeout(timer); timer = setTimeout(reload, 300); });
  user.addEventListener('change', reload);
  [severity, state, sender].forEach(x => x.addEventListener('change', reload));
  render(h('div', { class: 'page-head' }, h('h1', {}, 'Messages'), h('a', { class: 'button primary', href: '#send' }, 'Send message')),
    h('div', { class: 'toolbar filters' }, q, severity, state, sender, user, reset, h('span', { class: 'grow' }), h('button', { onclick: () => guarded(load) }, 'Refresh')),
    table(['Sent', 'Severity', 'From', 'To', 'Title / text', 'Status'], body),
    h('div', { class: 'pager' }, info, h('span', { class: 'grow' }), prev, next));
  await load();
};
/** Delivery state of a history row as one pill: green when all confirmed, red with timeouts or not delivered, else yellow. */
function deliveryPill(m) {
  const text = `${m.confirmed}/${m.recipients} confirmed`;
  if (m.recipients && m.confirmed === m.recipients) return st('confirmed', text);
  if (m.timeouts || m.expired) return st('rejected', text);
  return st('pending', text);
}

/**
 * Shows one message in a dialog: its text and the delivery state per recipient and per client.
 * @param {string} id message id
 */
async function showMessage(id) {
  const m = await api('GET', '/messages/' + encodeURIComponent(id));
  modal(m.title || '(no title)', [
    h('div', { class: 'msg-meta' }, sev(m.severity),
      h('span', {}, fmt(m.createdAt)),
      h('span', {}, 'from ', h('b', {}, m.fromLabel || m.sender), m.fromLabel ? ` (${m.sender})` : ''),
      h('span', {}, 'to ', h('b', {}, m.targets)),
      h('span', {}, m.timeout ? `display time ${m.timeout} s` : 'shown until confirmed'),
      h('span', {}, `delivery until ${fmt(m.expiresAt)}`)),
    h('pre', { class: 'text' }, m.text),
    h('h3', {}, 'Recipients'),
    table(['User', 'State', 'Received', 'Confirmed', 'Clients'], m.recipients.map(r => h('tr', {},
      h('td', {}, r.upn), h('td', {}, st(r.state, stateLabel[r.state])),
      h('td', { class: 'nowrap' }, fmt(r.receivedAt)), h('td', { class: 'nowrap' }, fmt(r.confirmedAt)),
      h('td', { class: 'small' }, r.clients.length ? r.clients.map(c => h('div', {},
        h('b', {}, c.machine), ': sent ', fmt(c.sentAt), ' · received ', fmt(c.receivedAt),
        c.closedAt ? ` · closed ${fmt(c.closedAt)} (${reasonLabel[c.closeReason] || c.closeReason})` : '')) : h('span', { class: 'muted' }, 'not sent yet (offline)'))))),
    h('div', { class: 'small muted' }, 'ID ', h('span', { class: 'mono' }, m.id))],
    [h('button', { onclick: e => e.target.closest('dialog').closeModal() }, 'Close')], 'wide');
}

// ------------------------------------------------------------------------------------------------ send
/** Send message: form for a message from the web admin; "To" suggests @groups and known UPNs (datalist). */
pages.send = async () => {
  const g = await api('GET', '/groups');
  const options = h('datalist', { id: 'targets' }, g.groups.map(x => h('option', { value: '@' + x.name })), g.known.map(u => h('option', { value: u })));
  const to = h('input', { type: 'text', list: 'targets', placeholder: 'user@domain, @group, …', autocomplete: 'off' });
  const title = h('input', { type: 'text', maxlength: 200, placeholder: 'shown in the title bar of the pop-up' });
  const text = h('textarea', { rows: 9, placeholder: 'Text (several lines possible)' });
  const severity = h('select', {}, ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'].map(s => h('option', { value: s, selected: s === 'MEDIUM' || null }, s)));
  const timeout = h('input', { type: 'number', min: 0, max: 604800, value: 0 });
  const format = h('select', {}, h('option', { value: 'markup' }, 'formatted (markup)'), h('option', { value: 'plain' }, 'plain text'));
  const from = h('input', { type: 'text', maxlength: 100, placeholder: 'optional, e.g. IT department' });
  const result = h('div');
  const send = h('button', { class: 'primary', onclick: e => guarded(async () => {
    if (severity.value === 'CRITICAL' && !confirm('Send as CRITICAL? The pop-up plays the alarm sound until confirmed.')) return;
    const r = await api('POST', '/send', { to: to.value, title: title.value, text: text.value, severity: severity.value,
      timeout: parseInt(timeout.value || '0', 10), format: format.value, from: from.value });
    result.replaceChildren(h('div', { class: 'notice info' }, `Message ${r.id} sent to ${r.recipients.length} user(s), ${r.online} client(s) online.`,
      r.unknown.length ? h('div', {}, 'Never seen (no approved client yet): ' + r.unknown.join(', ')) : null,
      h('div', {}, h('a', { href: '#messages' }, 'Show in messages'))));
    toast('sent');
  }, e.target) }, 'Send');
  // form row: bold label, input, optional hint below
  const field = (label, el, hint) => h('label', { class: 'field' }, h('span', {}, label), el, hint ? h('div', { class: 'small muted' }, hint) : null);
  render(h('h1', {}, 'Send message'), options,
    h('div', { class: 'panel' },
      field('To', to, 'UPNs and @groups, separated by commas. Senders from the web admin appear as "web:' + me.user + '".'),
      field('Title', title),
      field('Text', text, 'Formatting: **bold** *italic* __underlined__ ~~struck~~ `code`, # heading, - list, --- line, [red]…[/red] (red, green, blue, orange, gray, purple)'),
      h('div', { class: 'row' }, field('Severity', severity), field('Display time (seconds)', timeout, '0 = until the user confirms'), field('Format', format), field('From (label)', from)),
      send),
    result);
};

// ------------------------------------------------------------------------------------------------ groups
/**
 * Groups: edit groups.json as cards (name, member chips, add field). All edits stay local until "Save", which
 * sends the complete list; the leave guard protects unsaved edits.
 */
pages.groups = async () => {
  const data = await api('GET', '/groups');
  // local working copy; orig = the saved name, so the server's "resolves to" is only shown for unrenamed groups
  let groups = data.groups.map(g => ({ name: g.name, members: [...g.members], resolved: g.resolved, orig: g.name }));
  let dirty = false;
  leaveGuard = () => dirty;
  const state = h('span', { class: 'dirty' });
  const setDirty = () => { dirty = true; state.textContent = 'unsaved changes'; };
  const list = h('div');
  const datalist = h('datalist', { id: 'members' });

  // suggestions for the add fields: the current (also unsaved) group names and all known UPNs
  const fillDatalist = () => datalist.replaceChildren(
    ...groups.filter(g => g.name).map(g => h('option', { value: '@' + g.name })), ...data.known.map(u => h('option', { value: u })));

  // rebuilds all cards from the working copy; called after every structural change
  const draw = () => {
    fillDatalist();
    list.replaceChildren(...groups.map((g, i) => {
      const add = h('input', { type: 'text', list: 'members', placeholder: 'user@domain, *@domain or @group', autocomplete: 'off' });
      // several members at once: separated by comma, semicolon or white space; duplicates (any case) are skipped
      const addMember = () => {
        const vals = add.value.split(/[,;\s]+/).map(v => v.trim()).filter(Boolean);
        if (!vals.length) return;
        for (const v of vals) if (!g.members.some(m => m.toLowerCase() === v.toLowerCase())) g.members.push(v);
        setDirty(); draw();
      };
      add.addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); addMember(); } });
      return h('div', { class: 'group-card' },
        h('div', { class: 'head' }, h('b', {}, '@'),
          // renaming does not redraw (the input would lose focus), it only refreshes the suggestions
          h('input', { type: 'text', value: g.name, placeholder: 'group name', oninput: e => { g.name = e.target.value.trim(); setDirty(); fillDatalist(); } }),
          h('span', { class: 'muted' }, `${g.members.length} member(s)`),
          h('span', { class: 'grow', style: null }),
          h('button', { class: 'mini danger', onclick: () => {
            if (!confirm(`Delete group @${g.name || '(new)'}?`)) return;
            groups.splice(i, 1); setDirty(); draw();
          } }, 'Delete group')),
        h('div', { class: 'chips' }, g.members.length ? g.members.map((m, j) => h('span', { class: 'chip' + (m.startsWith('@') ? ' group' : '') }, m,
          h('button', { title: 'remove', onclick: () => { g.members.splice(j, 1); setDirty(); draw(); } }, '×'))) : h('span', { class: 'muted' }, 'no members')),
        h('div', { class: 'add' }, add, h('button', { onclick: addMember }, 'Add')),
        g.resolved && g.orig === g.name
          ? h('div', { class: 'resolved' }, `Resolves to ${g.resolved.length} user(s)` + (g.resolved.length ? ': ' + g.resolved.join(', ') : '') + (dirty ? ' (as saved)' : ''))
          : null);
    }));
  };

  const save = h('button', { class: 'primary', onclick: e => guarded(async () => {
    await api('PUT', '/groups', { groups: groups.map(g => ({ name: g.name, members: g.members })) });
    dirty = false; toast('Groups saved – they apply immediately'); route();
  }, e.target) }, 'Save');
  render(h('h1', {}, 'Groups'),
    data.error ? h('div', { class: 'notice bad' }, data.error) : null,
    h('p', { class: 'muted' }, 'Senders address a group as @name. Members: UPNs (user@domain), patterns with * (match the UPNs of approved clients, e.g. *@hego.de) or other groups (@name). ',
      'Saved to groups.json; changes apply immediately. Comments in groups.json are replaced by a standard header.'),
    datalist,
    h('div', { class: 'toolbar' },
      h('button', { onclick: () => { groups.push({ name: '', members: [] }); setDirty(); draw(); list.lastChild?.querySelector('input')?.focus(); } }, '+ New group'),
      save, h('button', { onclick: () => { if (!dirty || confirm('Discard changes?')) { dirty = false; route(); } } }, 'Discard'), state),
    list);
  draw();
};

// ------------------------------------------------------------------------------------------------ client sending
/**
 * Client sending: rules of client-send.json (who may send from the tray client, to which groups), edited like
 * the groups page, plus a "Check a user" box that asks the server about the saved rules.
 */
pages.sendrights = async () => {
  const data = await api('GET', '/sendrights');
  // saved: false once a rule's "who" changed - its server-resolved sender list is then hidden as outdated
  let rules = data.rules.map(r => ({ who: [...r.who], groups: [...r.groups], senders: r.senders, saved: true }));
  let dirty = false;
  leaveGuard = () => dirty;
  const state = h('span', { class: 'dirty' });
  const setDirty = () => { dirty = true; state.textContent = 'unsaved changes'; };
  const list = h('div');
  const whoList = h('datalist', { id: 'who' }, ...data.groups.map(g => h('option', { value: '@' + g })), ...data.known.map(u => h('option', { value: u })));

  // removable chips for the values of arr; cls(v) true -> group colour; prefix is put before each value
  const chips = (arr, cls, prefix) => h('div', { class: 'chips' }, arr.length
    ? arr.map((v, j) => h('span', { class: 'chip' + (cls(v) ? ' group' : '') }, prefix + v,
        h('button', { title: 'remove', onclick: () => { arr.splice(j, 1); setDirty(); draw(); } }, '×')))
    : h('span', { class: 'muted' }, 'none'));

  const draw = () => list.replaceChildren(...(rules.length ? rules.map((r, i) => {
    const who = h('input', { type: 'text', list: 'who', placeholder: 'user@domain, *@domain or @group', autocomplete: 'off' });
    const addWho = () => {
      for (const v of who.value.split(/[,;\s]+/).map(x => x.trim()).filter(Boolean))
        if (!r.who.some(x => x.toLowerCase() === v.toLowerCase())) r.who.push(v);
      r.saved = false; setDirty(); draw();
    };
    who.addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); addWho(); } });
    // the select offers only the groups not yet in this rule
    const free = data.groups.filter(g => !r.groups.some(x => x.toLowerCase() === g.toLowerCase()));
    const grp = h('select', {}, h('option', { value: '' }, free.length ? 'add a group …' : 'all groups added'), ...free.map(g => h('option', { value: g }, '@' + g)));
    grp.addEventListener('change', () => { if (grp.value) { r.groups.push(grp.value); setDirty(); draw(); } });
    return h('div', { class: 'group-card' },
      h('div', { class: 'head' }, h('b', {}, `Rule ${i + 1}`), h('span', { class: 'grow', style: null }),
        h('button', { class: 'mini danger', onclick: () => { rules.splice(i, 1); setDirty(); draw(); } }, 'Delete rule')),
      h('div', { class: 'small muted' }, 'Who may send (logged-on users):'),
      chips(r.who, v => v.startsWith('@'), ''),
      h('div', { class: 'add' }, who, h('button', { onclick: addWho }, 'Add')),
      h('div', { class: 'small muted', style: null }, 'May send to these groups – and to single members of them:'),
      chips(r.groups, () => true, '@'),
      h('div', { class: 'add' }, grp),
      r.saved && r.senders ? h('div', { class: 'resolved' }, `Applies to ${r.senders.length} known user(s)` + (r.senders.length ? ': ' + r.senders.join(', ') : '')) : null);
  }) : [h('p', { class: 'muted' }, 'No rules – nobody can send from the client.')]));

  // what may one user do?
  const upn = h('input', { type: 'text', list: 'who', size: 32, placeholder: 'user@domain', autocomplete: 'off' });
  const result = h('div', { class: 'small' });
  const check = () => guarded(async () => {
    const r = await api('GET', '/sendrights/check?upn=' + encodeURIComponent(upn.value.trim()));
    result.replaceChildren(r.canSend
      ? h('span', {}, st('approved', 'may send'), ` to ${r.groups.map(g => '@' + g).join(', ')} and to ${r.users.length} single user(s): ${r.users.join(', ')}`)
      : st('off', 'may not send from the client'));
  });
  upn.addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); check(); } });

  const save = h('button', { class: 'primary', onclick: e => guarded(async () => {
    await api('PUT', '/sendrights', { rules: rules.map(r => ({ who: r.who, groups: r.groups })) });
    dirty = false; toast('Saved – applies immediately; clients show the menu item within one heartbeat'); route();
  }, e.target) }, 'Save');

  render(h('h1', {}, 'Client sending'),
    data.error ? h('div', { class: 'notice bad' }, data.error) : null,
    h('p', { class: 'muted' }, 'Users who match a rule get "Send message …" in the tray menu of their client. ',
      'They can send to the groups of their rules, or to single users who are members of these groups – never to anybody else. ',
      'Who: UPNs, patterns (*@domain) or @groups (see Groups). Stored in client-send.json; applies immediately.'),
    whoList,
    h('div', { class: 'toolbar' },
      h('button', { onclick: () => { rules.push({ who: [], groups: [], saved: false }); setDirty(); draw(); } }, '+ New rule'),
      save, h('button', { onclick: () => { if (!dirty || confirm('Discard changes?')) { dirty = false; route(); } } }, 'Discard'), state),
    list,
    h('h2', {}, 'Check a user'),
    h('div', { class: 'toolbar' }, upn, h('button', { onclick: check }, 'Check'), h('span', { class: 'small muted' }, '(as saved)')),
    result);
  draw();
};

// ------------------------------------------------------------------------------------------------ access list
/**
 * Access list: edit access.txt (IP addresses, networks, DNS names) with notes. DNS entries show what they
 * resolve to (from the server; cleared locally once the value is edited). The server refuses a list that
 * would lock out the caller's own address.
 */
pages.access = async () => {
  const a = await api('GET', '/access');
  let entries = a.entries.map(e => ({ value: e.value, note: e.note, dns: e.dns, ips: e.ips, error: e.error }));
  let enabled = a.enabled;
  let dirty = false;
  leaveGuard = () => dirty;
  const state = h('span', { class: 'dirty' });
  const setDirty = () => { dirty = true; state.textContent = 'unsaved changes'; };
  const body = h('tbody');
  const draw = () => body.replaceChildren(...(entries.length ? entries.map((e, i) => h('tr', {},
    h('td', {}, h('input', { type: 'text', value: e.value, size: 32, oninput: ev => { e.value = ev.target.value; e.ips = null; setDirty(); } })),
    h('td', {}, h('input', { type: 'text', value: e.note, size: 32, oninput: ev => { e.note = ev.target.value; setDirty(); } })),
    h('td', { class: 'small mono' }, e.dns ? (e.error ? h('span', { class: 'st off' }, e.error) : (e.ips || []).join(', ')) : ''),
    h('td', {}, h('button', { class: 'mini danger', onclick: () => { entries.splice(i, 1); setDirty(); draw(); } }, 'Remove'))))
    : [h('tr', {}, h('td', { colspan: 4, class: 'muted' }, 'no entries – no restriction'))]));
  const add = (value, note) => { entries.push({ value, note: note || '', dns: false }); setDirty(); draw(); };
  // empty rows are dropped on save
  render(h('h1', {}, 'Access list'),
    h('p', { class: 'muted' }, 'The web admin may only be used from these computers: IP addresses, networks (CIDR, e.g. 192.168.10.0/24) or DNS names ',
      '(resolved every minute, so dynamic addresses work). Everybody else gets "access denied" before logging on. ',
      'Stored in ', h('span', { class: 'mono' }, a.file), ' – if you lock yourself out, edit that file on the server (changes apply within seconds).'),
    a.problems.length ? h('div', { class: 'notice bad' }, 'Invalid lines in the file (ignored): ', a.problems.join('; ')) : null,
    h('div', { class: 'toolbar' },
      h('label', {}, h('input', { type: 'checkbox', checked: enabled, onchange: e => { enabled = e.target.checked; setDirty(); } }), ' access list enabled'),
      h('span', { class: 'muted' }, 'Your address: ', h('span', { class: 'mono' }, a.myAddress || '?'))),
    table(['IP address / network / DNS name', 'Note', 'Resolves to', ''], body),
    h('div', { class: 'toolbar', style: null },
      h('span', {}, ''),
      h('button', { onclick: () => add('') }, '+ Entry'),
      h('button', { onclick: () => add(a.myAddress, 'added from the web admin') }, '+ My address'),
      h('button', { class: 'primary', onclick: e => guarded(async () => {
        await api('PUT', '/access', { enabled, entries: entries.filter(x => x.value.trim()).map(x => ({ value: x.value.trim(), note: x.note })) });
        dirty = false; toast('Access list saved'); route();
      }, e.target) }, 'Save'), state));
  draw();
};

// ------------------------------------------------------------------------------------------------ admins
// display texts for the account types of WebAdmin.LookupSid
const typeLabel = { user: 'user', group: 'group', computer: 'computer', other: 'account', unknown: 'unknown' };

/**
 * Admins: edit web.admins (Windows accounts / groups allowed to use the web admin), with AD search while typing
 * and quick-add buttons for the own account and groups. Save is disabled while no entry includes the caller.
 */
pages.admins = async () => {
  const data = await api('GET', '/admins');
  let entries = data.entries.slice();
  let dirty = false;
  leaveGuard = () => dirty;
  const state = h('span', { class: 'dirty' });
  const setDirty = () => { dirty = true; state.textContent = 'unsaved changes'; };
  const body = h('tbody');
  const draw = () => {
    body.replaceChildren(...(entries.length ? entries.map((e, i) => h('tr', {},
      h('td', {}, h('b', {}, e.value)),
      h('td', {}, e.sid ? [st(e.type === 'unknown' ? 'off' : 'received', typeLabel[e.type] || e.type), ' ', e.account || ''] : st('off', 'not found')),
      h('td', { class: 'mono small' }, e.sid || ''),
      h('td', {}, e.you ? st('approved', 'includes you') : ''),
      h('td', {}, h('button', { class: 'mini danger', onclick: () => { entries.splice(i, 1); setDirty(); draw(); } }, 'Remove'))))
      : [h('tr', {}, h('td', { colspan: 5, class: 'muted' }, 'no entries'))]));
    // self lock-out protection in the UI (the server checks the same again); save and lockHint are
    // declared further down - fine, draw() first runs after they exist
    save.disabled = !entries.some(e => e.you);
    lockHint.hidden = entries.some(e => e.you);
  };

  // adds an entry after the server resolved it (unknown names fail with a toast)
  const add = async (name) => {
    name = (name || '').trim();
    if (!name) return;
    if (entries.some(e => e.value.toLowerCase() === name.toLowerCase())) { toast('already in the list', true); return; }
    const info = await api('GET', '/admins/check?name=' + encodeURIComponent(name));
    entries.push(info);
    input.value = '';
    result.replaceChildren();
    setDirty(); draw();
  };

  // account search in Active Directory while typing
  const list = h('datalist', { id: 'ad-accounts' });
  const input = h('input', { type: 'text', list: 'ad-accounts', size: 40, autocomplete: 'off', placeholder: 'DOMAIN\\group, DOMAIN\\user or SID – type to search AD' });
  const result = h('div', { class: 'small muted' });
  // debounce: search 350 ms after the last keystroke, and not again for the same text
  let timer, lastQ = '';
  input.addEventListener('input', () => {
    clearTimeout(timer);
    const q = input.value.trim();
    if (q.length < 2 || q === lastQ) return;
    timer = setTimeout(async () => {
      lastQ = q;
      try {
        const r = await api('GET', '/admins/search?q=' + encodeURIComponent(q));
        list.replaceChildren(...r.results.map(x => h('option', { value: x.name }, `${x.display || ''} (${typeLabel[x.type] || x.type})`)));
        result.textContent = r.error || (r.results.length ? `${r.results.length} match(es) in Active Directory` : 'no match in Active Directory');
      } catch (e) { result.textContent = e.message; }
    }, 350);
  });
  input.addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); guarded(() => add(input.value)); } });

  const save = h('button', { class: 'primary', onclick: e => guarded(async () => {
    await api('PUT', '/admins', { entries: entries.map(x => x.value) });
    dirty = false; toast('Admins saved – they apply immediately'); route();
  }, e.target) }, 'Save');
  const lockHint = h('div', { class: 'notice warn' }, 'No entry includes your own account – saving would lock you out. Add your account or one of your groups.');

  render(h('h1', {}, 'Admins'),
    h('p', { class: 'muted' }, 'Windows accounts and groups that may use the web admin (server.json → web.admins). ',
      'A user may use it when the account itself or one of its groups (also nested) is in the list. ',
      'Tip: one AD group (e.g. HEGO\\MessageRouter-Admins) here, and manage its members in Active Directory. ',
      'Changes apply immediately; new group memberships count after the user logs on to Windows again.'),
    list,
    table(['Entry', 'Resolves to', 'SID', '', ''], body),
    lockHint,
    h('div', { class: 'toolbar', style: null },
      input,
      h('button', { onclick: e => guarded(() => add(input.value), e.target) }, 'Add'),
      h('button', { onclick: () => guarded(() => add('BUILTIN\\Administrators')) }, '+ local Administrators'),
      save, state),
    result,
    h('h2', {}, 'Your account'),
    h('div', { class: 'panel' },
      h('div', {}, h('b', {}, data.me.user), ' ', h('span', { class: 'mono small muted' }, data.me.sid || ''),
        ' ', h('button', { class: 'mini', onclick: () => guarded(() => add(data.me.user)) }, '+ add')),
      h('div', { class: 'small muted', style: null }, 'Your groups – add one of them to allow everybody in it:'),
      h('div', { class: 'chips' }, data.me.groups.map(g => h('span', { class: 'chip group' }, g.account || g.value,
        h('button', { title: 'add to the admins', onclick: () => guarded(() => add(g.account || g.value)) }, '+'))))));
  draw();
};

// ------------------------------------------------------------------------------------------------ settings
/**
 * Settings: several independent panels, each with its own Save - inactive clients, support mail account,
 * daily report (reportPanel), client update status, alarm sound, and server.json as text with
 * "Save" / "Save and restart". Only the server.json editor sets the leave guard.
 */
pages.settings = async () => {
  const cfg = await api('GET', '/config');
  const snd = await api('GET', '/sound');
  const text = h('textarea', { class: 'code', spellcheck: 'false' });
  text.value = cfg.text;
  let dirty = false;
  leaveGuard = () => dirty;
  text.addEventListener('input', () => { dirty = true; });
  // saveCfg(apply) returns the click handler; apply = restart the server after saving
  const saveCfg = apply => async e => guarded(async () => {
    if (apply && !confirm('Save and restart the server now? Clients reconnect by themselves within a few seconds.')) return;
    const r = await api('PUT', '/config', { text: text.value, apply });
    dirty = false;
    if (!r.restarting) { toast('Saved – applies at the next restart'); return; }
    toast('Saved – the server restarts …');
    // a new web port: this page cannot reach the server any more - offer a link to the new address
    if (r.webPort !== me.server.webPort) {
      render(h('div', { class: 'notice info' }, 'The web admin moves to port ' + r.webPort + ': ',
        h('a', { href: `https://${location.hostname}:${r.webPort}/` }, `https://${location.hostname}:${r.webPort}/`)));
      return;
    }
    // give the restart a few seconds, then reload server facts (version may have changed) and the page
    setTimeout(async () => { try { me = await api('GET', '/me'); } catch { /* still restarting */ } route(); }, 4000);
  }, e.target);

  const file = h('input', { type: 'file', accept: '.wav,.mp3,audio/wav,audio/mpeg' });
  const upload = h('button', { onclick: e => guarded(async () => {
    const f = file.files[0];
    if (!f) { toast('Choose a .wav or .mp3 file first', true); return; }
    // raw file as body; the name travels URL-encoded in a header (header values must be ASCII)
    await api('PUT', '/sound', f, { 'X-File-Name': encodeURIComponent(f.name) });
    toast('Alarm sound saved – clients load it at their next start'); route();
  }, e.target) }, 'Upload');

  // clients without contact for N days are deleted
  const ina = await api('GET', '/settings/inactive');
  const upd = await api('GET', '/update');
  const days = h('input', { type: 'number', min: 0, max: 3650, value: ina.days, style: 'width:6em' });
  const preview = h('div', { class: 'small' });
  // lists the clients that saving would delete now; debounced 400 ms while typing the number of days
  const showPreview = async () => {
    const d = parseInt(days.value, 10);
    if (!(d > 0)) { preview.replaceChildren(h('span', { class: 'muted' }, 'Clients are never deleted automatically.')); return; }
    const r = await api('GET', '/settings/inactive?days=' + d);
    preview.replaceChildren(r.candidates.length
      ? h('div', {}, h('div', {}, `${r.candidates.length} client(s) without contact for more than ${d} days – deleted when you save:`),
          table(['User', 'Computer', 'ID', 'Status', 'Last contact'], r.candidates.map(c => h('tr', {},
            [c.identity, c.machine, h('span', { class: 'mono' }, c.shortId), c.status, fmt(c.lastSeen)].map(x => h('td', {}, x))))))
      : h('span', { class: 'muted' }, `No client is without contact for more than ${d} days.`));
  };
  // first preview after render() has put the panel on the page (not awaited, so the page shows at once)
  setTimeout(() => guarded(showPreview), 0);
  let t;
  days.addEventListener('input', () => { clearTimeout(t); t = setTimeout(() => guarded(showPreview), 400); });
  const saveDays = h('button', { class: 'primary', onclick: e => guarded(async () => {
    const d = parseInt(days.value, 10);
    // an empty / invalid field is sent as -1 so the server answers with its range error
    const r = await api('PUT', '/settings/inactive', { days: isNaN(d) ? -1 : d });
    toast(`Saved – applies immediately` + (r.deleted ? `, ${r.deleted} client(s) deleted` : ''));
    route();
  }, e.target) }, 'Save');

  // mail account for "Send logfile to support" in the client's About window
  const sm = await api('GET', '/settings/supportmail');
  const rp = await api('GET', '/settings/report');
  const defPort = { starttls: 587, ssl: 465, none: 25 };
  const mHost = h('input', { value: sm.host, placeholder: 'smtp.example.com', style: 'width:100%;box-sizing:border-box' });
  const mPort = h('input', { type: 'number', min: 1, max: 65535, value: sm.port, style: 'width:100%;box-sizing:border-box' });
  const mSec = h('select', {},
    h('option', { value: 'starttls' }, 'STARTTLS (usually port 587)'),
    h('option', { value: 'ssl' }, 'SSL/TLS from the start (usually port 465)'),
    h('option', { value: 'none' }, 'none – unencrypted (port 25)'));
  mSec.value = sm.security;
  // switching the security also switches the port - but only while the port is still one of the defaults
  mSec.addEventListener('change', () => { if (Object.values(defPort).includes(parseInt(mPort.value, 10))) mPort.value = defPort[mSec.value]; });
  const mUser = h('input', { value: sm.user, autocomplete: 'off', placeholder: 'empty = no login', style: 'width:100%;box-sizing:border-box' });
  const mPass = h('input', { type: 'password', autocomplete: 'new-password', placeholder: sm.hasPassword ? 'saved – empty = keep it' : '', style: 'width:100%;box-sizing:border-box' });
  const mFrom = h('input', { value: sm.from, placeholder: 'messagerouter@example.com', style: 'width:100%;box-sizing:border-box' });
  const mTo = h('input', { value: sm.to, placeholder: 'support@example.com, second@example.com', style: 'width:100%;box-sizing:border-box' });
  const mResult = h('div', {});
  // body for save and test; an empty password field means "keep the saved password" on the server
  const mailBody = () => ({ host: mHost.value, port: parseInt(mPort.value, 10) || 0, security: mSec.value,
    user: mUser.value, password: mPass.value, from: mFrom.value, to: mTo.value });
  const mField = (label, el, hint, wide) => h('label', { class: 'field', style: wide ? 'max-width:660px;flex:2' : null }, h('span', {}, label), el, hint ? h('div', { class: 'small muted' }, hint) : null);
  const mSave = h('button', { class: 'primary', onclick: e => guarded(async () => {
    await api('PUT', '/settings/supportmail', mailBody());
    toast('Saved – clients get the settings with their next report (within a minute)'); route();
  }, e.target) }, 'Save');
  const mTest = h('button', { onclick: e => guarded(async () => {
    mResult.replaceChildren(h('div', { class: 'notice info' }, 'Sending a test mail from the server …'));
    try {
      await api('POST', '/settings/supportmail/test', mailBody());
      mResult.replaceChildren(h('div', { class: 'notice info' }, `Test mail sent to ${mTo.value} (with a small zip attached). Check that it arrived.`));
    } catch (err) {
      mResult.replaceChildren(h('div', { class: 'notice bad' }, 'Test failed: ' + err.message));
    }
  }, e.target) }, 'Send test mail');
  const mRemove = sm.configured ? h('button', { class: 'danger', onclick: e => guarded(async () => {
    if (!confirm('Remove the support mail settings? The clients remove their copy and hide "Send logfile to support".')) return;
    await api('DELETE', '/settings/supportmail'); toast('removed'); route();
  }, e.target) }, 'Remove') : null;

  render(h('h1', {}, 'Settings'), sideTabs('setTab', [
    ['clients', 'Inactive clients', [
      h('div', { class: 'toolbar', style: null }, 'Delete clients that have not contacted the server for', days, 'days', saveDays),
      h('div', { class: 'small muted' }, '0 = never. Checked every hour; a deleted client registers again as a new client and needs a new approval. ',
        'Stored as inactiveClientDays in server.json; applies without a restart.'),
      preview]],
    ['supportmail', 'Send logfile to support', [
      h('div', { class: 'small muted', style: 'margin-bottom:10px' },
        sm.configured ? 'Set. ' : 'Not set – the clients show no "Send logfile to support" button. ',
        'Clients send their client.log (zipped) with this mail account to the recipients – button in the About window. ',
        'The settings, password included, are stored encrypted on the server and on the clients (DPAPI). ',
        'Every approved client receives the password: use a mailbox that may only send.'),
      h('div', { class: 'row' }, mField('SMTP server', mHost), mField('Port', mPort, null), mField('Security', mSec)),
      h('div', { class: 'row' }, mField('User name', mUser), mField('Password', mPass, sm.hasPassword ? 'a password is saved' : null)),
      h('div', { class: 'row' }, mField('Sender (From)', mFrom), mField('Recipient(s) of the support mail', mTo, 'several: separated by commas', true)),
      h('div', { class: 'toolbar', style: 'margin-top:10px' }, mSave, mTest, mRemove),
      h('div', { class: 'small muted' }, '"Send test mail" sends from the server with the values above, also before they are saved.'),
      mResult]],
    ['report', 'Daily report', reportPanel(rp)],
    ['update', 'Client update', [
      upd.version
        ? h('div', {}, h('b', {}, 'Version ' + upd.version), ` offered · ${(upd.size / 1048576).toFixed(1)} MB · SHA-256 `, h('span', { class: 'mono small' }, upd.hash.slice(0, 16) + '…'),
            ' · signed with release key ', h('span', { class: 'mono small' }, upd.keyId))
        : h('div', { class: 'muted' }, 'No update offered.'),
      upd.problem ? h('div', { class: 'notice bad' }, upd.problem) : null,
      h('div', { class: 'small muted' }, 'Put the new MessageRouter.exe and its signature MessageRouter.exe.sig into ', h('span', { class: 'mono' }, upd.folder),
        ' (install-server.ps1 does that). Clients only install an update signed with the release key built into them. Clients with an older version download it within ', String(upd.spreadMinutes),
        ' minutes, replace themselves and restart – as soon as no message is open on their screen. ',
        'Clients started from a network folder, or with "autoUpdate": false, are not updated.'),
      upd.versions.length ? table(['Clients online', 'Version', ''], upd.versions.map(v => h('tr', {},
        h('td', {}, String(v.count)), h('td', { class: 'mono' }, v.version),
        h('td', {}, !v.older && v.version !== '?' ? st('approved', 'current')
          : v.selfUpdate ? st('pending', 'will update')
          : st('rejected', 'update manually (no self update before 1.3)'))))) : null]],
    ['sound', 'Alarm sound', [
      snd.hash
        ? h('div', {}, `${snd.ext.toUpperCase()}, ${Math.round(snd.size / 1024)} KB · SHA-256 `, h('span', { class: 'mono small' }, snd.hash),
          h('div', {}, h('audio', { controls: true, src: '/api/sound/file?h=' + snd.hash, preload: 'none' })))
        : h('div', { class: 'muted' }, 'none – clients use their built-in alarm sound'),
      h('div', { class: 'toolbar', style: null }, file, upload,
        snd.hash ? h('button', { class: 'danger', onclick: e => guarded(async () => {
          if (!confirm('Remove the alarm sound? Clients fall back to their built-in sound.')) return;
          await api('DELETE', '/sound'); toast('removed'); route();
        }, e.target) }, 'Remove') : null),
      h('div', { class: 'small muted' }, '.wav or .mp3, at most 5 MB. Clients download it when it changed (at start).')]],
    ['config', 'server.json', [
    h('p', { class: 'muted' }, 'JSON with comments. Most settings need a restart of the server; "Save and restart" does that in a few seconds without stopping the service. ',
      'Groups and the access list apply immediately and are edited on their own pages. A copy of the previous file is kept as server.json.bak.'),
    text,
    h('div', { class: 'toolbar', style: null },
      h('button', { onclick: saveCfg(false) }, 'Save'),
      h('button', { class: 'primary', onclick: saveCfg(true) }, 'Save and restart'),
      h('span', { class: 'grow' }),
      h('button', { onclick: e => guarded(async () => {
        if (!confirm('Restart the server now?')) return;
        await api('POST', '/restart'); toast('restarting …'); setTimeout(route, 4000);
      }, e.target) }, 'Restart server'))]],
  ]));
};

/**
 * Daily statistics mail: settings, preview, send now.
 * @param {object} rp GET /api/settings/report: { enabled, time, to, mailConfigured, defaultTo, lastSent, lastAttempt, lastError }
 * @returns {HTMLElement} the panel for the Settings page
 */
function reportPanel(rp) {
  const enabled = h('input', { type: 'checkbox', checked: rp.enabled });
  const time = h('input', { type: 'time', value: rp.time, style: 'width:8em' });
  const to = h('input', { value: rp.to, placeholder: rp.defaultTo ? 'empty = ' + rp.defaultTo : 'recipient@example.com', style: 'width:100%;box-sizing:border-box' });
  const hours = h('select', {}, [[24, 'last 24 hours'], [72, 'last 3 days'], [168, 'last 7 days']].map(([v, l]) => h('option', { value: v }, l)));
  const out = h('div', {});
  const field = (label, el, hint, wide) => h('label', { class: 'field', style: wide ? 'max-width:660px;flex:2' : null }, h('span', {}, label), el, hint ? h('div', { class: 'small muted' }, hint) : null);
  const save = h('button', { class: 'primary', onclick: e => guarded(async () => {
    await api('PUT', '/settings/report', { enabled: enabled.checked, time: time.value, to: to.value });
    toast('Saved'); route();
  }, e.target) }, 'Save');
  const preview = h('button', { onclick: e => guarded(async () => {
    const r = await api('GET', '/report/preview?hours=' + hours.value);
    out.replaceChildren(h('div', { class: 'small muted', style: 'margin:10px 0 4px' }, 'Subject: ' + r.subject), h('pre', { class: 'text' }, r.text));
  }, e.target) }, 'Preview');
  const send = h('button', { disabled: !rp.mailConfigured, onclick: e => guarded(async () => {
    out.replaceChildren(h('div', { class: 'notice info' }, 'Sending the report …'));
    try {
      const r = await api('POST', '/report/send', { hours: parseInt(hours.value, 10), to: to.value });
      out.replaceChildren(h('div', { class: 'notice info' }, `Sent: ${r.subject}`));
    } catch (err) { out.replaceChildren(h('div', { class: 'notice bad' }, 'Not sent: ' + err.message)); }
  }, e.target) }, 'Send report now');
  // lastSent / lastAttempt come as ISO strings (server local time, DateTime without offset), hence Date.parse
  const state = rp.lastError
    ? h('div', { class: 'notice bad', style: 'margin-top:10px' }, `Last attempt ${fmt(Date.parse(rp.lastAttempt))} failed: ${rp.lastError} – tried again every 30 minutes.`)
    : rp.lastSent ? h('div', { class: 'small muted', style: 'margin-top:6px' }, `Last report sent for the period up to ${fmt(Date.parse(rp.lastSent))}.`) : null;
  return h('div', {},
    h('div', { class: 'small muted', style: 'margin-bottom:10px' },
      'Once a day the server mails a summary of the period since the last report: messages and delivery, clients and versions, ',
      'registrations waiting, warnings and errors from server.log (grouped), and the changes made in the web admin. ',
      'It uses the mail account of "Send logfile to support".'),
    rp.mailConfigured ? null : h('div', { class: 'notice warn' }, 'Set the mail account under "Send logfile to support" first.'),
    h('div', { class: 'row' },
      h('label', { class: 'field' }, h('span', {}, 'Daily report'), h('label', {}, enabled, ' send every day')),
      field('At (server time)', time),
      field('Recipient(s)', to, 'several: separated by commas; empty = the support mail recipients', true)),
    h('div', { class: 'toolbar', style: 'margin-top:4px' }, save, h('span', { class: 'muted' }, '·'), hours, preview, send),
    state, out);
}

// ------------------------------------------------------------------------------------------------ log
let logTimer;   // auto refresh interval of the log page (see the online page for the pattern)
/** Log: the tail of server.log, coloured by level, with optional auto refresh every 3 seconds. */
pages.log = async () => {
  const lines = h('select', {}, [200, 500, 1000, 3000].map(n => h('option', { value: n }, `${n} lines`)));
  const auto = h('input', { type: 'checkbox' });
  const pre = h('pre', { class: 'log' });
  const load = async () => {
    const r = await api('GET', '/log?lines=' + lines.value);
    // follow the end only when the user was already at the end (do not jump while reading older lines)
    const atEnd = pre.scrollTop + pre.clientHeight >= pre.scrollHeight - 20;
    pre.replaceChildren(...r.lines.map(l => {
      // third word of "date time LEVEL text" = CSS class (pre.log .ERROR / .WARN / .DEBUG in app.css)
      const lvl = (l.match(/^\S+ \S+ (\w+)/) || [])[1] || '';
      return h('div', { class: lvl === 'WARNING' ? 'WARN' : lvl }, l);
    }));
    if (atEnd) pre.scrollTop = pre.scrollHeight;
  };
  // stops itself once another page is shown
  clearInterval(logTimer);
  logTimer = setInterval(() => { if (location.hash !== '#log') clearInterval(logTimer); else if (auto.checked) guarded(load); }, 3000);
  lines.addEventListener('change', () => guarded(load));
  render(h('h1', {}, 'Log'),
    h('div', { class: 'toolbar' }, lines, h('label', {}, auto, ' refresh automatically'), h('button', { onclick: () => guarded(load) }, 'Refresh')),
    pre);
  await load();
  pre.scrollTop = pre.scrollHeight;
};

// ------------------------------------------------------------------------------------------------ start
// load the user / server facts once (header line, version, used by some pages), then show the first page
(async () => {
  try {
    me = await api('GET', '/me');
    // top bar: avatar with the first letter of the account name (after the domain), name, details as tooltip
    const box = document.getElementById('userbox');
    const account = String(me.user || '?').split('\\').pop();
    box.querySelector('.avatar').textContent = account.slice(0, 1).toUpperCase();
    box.querySelector('.user-name').textContent = me.user;
    box.title = `Logged on as ${me.user}\nfrom ${me.address}\nServer: ${me.server.machine}`;
    document.getElementById('ver').textContent = me.server.version ? 'Admin · version ' + me.server.version : 'Admin';
    document.title = `Message Router ${me.server.version || ''} – Admin`.replace('  ', ' ');
    await route();
  } catch (e) {
    render(h('div', { class: 'notice bad' }, e.message));
  }
})();
