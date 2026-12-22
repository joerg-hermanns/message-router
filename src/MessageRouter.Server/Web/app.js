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

// ------------------------------------------------------------------------------------------------ page building blocks
/**
 * Page title with an optional lead text below and the page's actions on the right.
 * @param {string} title
 * @param {string|Node|Array|null} lead explanation under the title
 * @param {...Node} actions buttons / links on the right
 */
function pageHead(title, lead, ...actions) {
  return h('div', { class: 'page-head' },
    h('div', { class: 'ph-text' }, h('h1', {}, title), lead ? h('p', { class: 'lead' }, lead) : null),
    actions.filter(Boolean).length ? h('div', { class: 'ph-actions' }, actions) : null);
}
/**
 * Form field: label above, control, optional hint below.
 * @param {string} label
 * @param {Node} el input, select, textarea or a group of controls
 * @param {string|Node} [hint]
 * @param {string} [cls] extra class: 'span2' / 'span3' (width in a .form-grid), 'narrow'
 */
function field(label, el, hint, cls) {
  return h('label', { class: 'field' + (cls ? ' ' + cls : '') }, h('span', { class: 'fl' }, label), el, hint ? h('div', { class: 'hint' }, hint) : null);
}
/**
 * On/off switch (a styled checkbox).
 * @param {boolean} checked
 * @param {string|Node} label text right of the switch
 * @param {Function} [onchange] receives the new state
 * @returns {HTMLLabelElement} the switch; .input is the checkbox
 */
function toggle(checked, label, onchange) {
  const input = h('input', { type: 'checkbox', role: 'switch', checked, onchange: e => onchange && onchange(e.target.checked) });
  const el = h('label', { class: 'switch' }, input, h('span', { class: 'track' }), h('span', { class: 'sw-label' }, label));
  el.input = input;
  return el;
}
/**
 * Segmented control (one of several buttons).
 * @param {Array} options [value, label, cls]
 * @param {string} value selected value
 * @param {Function} onchange receives the new value
 * @returns {HTMLElement} .value is the selected value
 */
function segmented(options, value, onchange) {
  const el = h('div', { class: 'segmented', role: 'radiogroup' });
  el.value = value;
  const btns = options.map(([v, label, cls]) => h('button', { type: 'button', role: 'radio', class: cls || null, 'data-v': v,
    onclick: () => { el.value = v; sync(); onchange && onchange(v); } }, label));
  const sync = () => btns.forEach(b => { const on = b.dataset.v === String(el.value); b.classList.toggle('on', on); b.setAttribute('aria-checked', on); });
  el.set = v => { el.value = v; sync(); };
  el.append(...btns);
  sync();
  return el;
}
/**
 * Bar at the bottom of the window for pages with local edits: hidden until something changed, then shows
 * "Unsaved changes" with Discard and Save. It also sets the page's leave guard.
 * @param {Function} onSave async; saves and normally calls clean() and route()
 * @param {string} [label] label of the save button
 */
function saveBar(onSave, label = 'Save changes') {
  let dirty = false;
  const btn = h('button', { class: 'primary', onclick: e => guarded(onSave, e.target) }, label);
  const note = h('span', { class: 'sb-note' });
  const bar = h('div', { class: 'save-bar', hidden: true, role: 'region', 'aria-label': 'Unsaved changes' },
    h('span', { class: 'sb-dot' }), h('span', { class: 'sb-text' }, 'Unsaved changes'), note, h('span', { class: 'grow' }),
    h('button', { onclick: async () => { if (await ask('Discard your changes on this page?', 'Discard', 'danger')) { dirty = false; route(); } } }, 'Discard'),
    btn);
  leaveGuard = () => dirty;
  return {
    bar, btn, note,
    mark() { dirty = true; bar.hidden = false; },
    clean() { dirty = false; bar.hidden = true; },
    get dirty() { return dirty; },
  };
}
/** Compares two version strings ("1.5.10" > "1.5.9"); "?" or empty counts as oldest. */
function vcmp(a, b) {
  const p = v => String(v || '').split('.').map(x => parseInt(x, 10) || 0);
  const x = p(a), y = p(b);
  for (let i = 0; i < Math.max(x.length, y.length); i++) if ((x[i] || 0) !== (y[i] || 0)) return (x[i] || 0) - (y[i] || 0);
  return 0;
}
// ------------------------------------------------------------------------------------------------ markup
// JavaScript port of MessageRouter.Shared/Markup.cs (Parse / ParseInline), so the web admin shows a message the way
// the client's pop-up does. Keep both in step. The result is built with DOM nodes only (never innerHTML).
const MARKUP_COLORS = ['red', 'green', 'blue', 'orange', 'gray', 'purple'];
const MK = { B: 1, I: 2, U: 4, S: 8, C: 16 };
/**
 * Parses the inline formatting of one line into runs (see Markup.ParseInline): styles are toggles, colours nest,
 * a marker only opens before a non-space when a closing marker follows, and only closes after a non-space.
 * @returns {Array<{text: string, style: number, color: number}>}
 */
function markupInline(s) {
  const runs = [];
  let buf = '', style = 0, i = 0;
  const colors = [];
  const flush = () => { if (buf) { runs.push({ text: buf, style, color: colors.length ? colors[colors.length - 1] : 0 }); buf = ''; } };
  const ws = ch => /\s/.test(ch);
  const toggle = (m, f) => {
    if (s.substr(i, m.length) !== m) return false;
    const on = (style & f) !== 0;
    if (!on && i + m.length < s.length && !ws(s[i + m.length]) && s.indexOf(m, i + m.length) > 0) { flush(); style |= f; i += m.length; return true; }
    if (on && i - 1 >= 0 && !ws(s[i - 1])) { flush(); style &= ~f; i += m.length; return true; }
    return false;
  };
  while (i < s.length) {
    const c = s[i];
    if (c === '\\' && i + 1 < s.length && '\\*_~`[]#-'.includes(s[i + 1])) { buf += s[i + 1]; i += 2; continue; }
    if (style & MK.C) {
      if (c === '`') { flush(); style &= ~MK.C; } else buf += c;
      i++; continue;
    }
    if (c === '`' && s.indexOf('`', i + 1) > i) { flush(); style |= MK.C; i++; continue; }
    // "**" before "*", otherwise bold would be read as two italic markers
    if (toggle('**', MK.B) || toggle('__', MK.U) || toggle('~~', MK.S) || toggle('*', MK.I)) continue;
    if (c === '[') {
      const close = s.indexOf(']', i);
      if (close > i) {
        const tag = s.slice(i + 1, close).toLowerCase();
        const idx = MARKUP_COLORS.indexOf(tag);
        if (idx >= 0) { flush(); colors.push(idx + 1); i = close + 1; continue; }
        if (tag.startsWith('/') && (tag === '/' || MARKUP_COLORS.includes(tag.slice(1))) && colors.length) { flush(); colors.pop(); i = close + 1; continue; }
      }
    }
    buf += c; i++;
  }
  flush();
  return runs;
}
/** Parses markup text into lines { kind: 'p'|'h1'|'h2'|'li'|'hr', runs } (see Markup.Parse); trailing empty lines are dropped. */
function markupParse(text) {
  const lines = String(text || '').replace(/\r\n/g, '\n').replace(/\r/g, '\n').split('\n').map(raw => {
    const line = raw.trimEnd(), t = line.trimStart();
    if (t === '---' || t === '***' || t === '___') return { kind: 'hr', runs: [] };
    if (t.startsWith('## ')) return { kind: 'h2', runs: markupInline(t.slice(3)) };
    if (t.startsWith('# ')) return { kind: 'h1', runs: markupInline(t.slice(2)) };
    if (t.startsWith('- ') || t.startsWith('* ') || t.startsWith('• ')) return { kind: 'li', runs: markupInline(t.slice(2)) };
    return { kind: 'p', runs: markupInline(line) };
  });
  while (lines.length && lines[lines.length - 1].kind === 'p' && !lines[lines.length - 1].runs.length) lines.pop();
  return lines;
}
/**
 * A message text as the client shows it: format "markup" rendered (headings, bullets, rules, bold, italic,
 * underline, strike, code, colours), format "plain" line by line as it is.
 * @returns {HTMLElement} div.markup
 */
function renderMarkup(text, format) {
  const lines = format === 'plain'
    ? String(text || '').replace(/\r\n/g, '\n').replace(/\r/g, '\n').split('\n').map(l => ({ kind: 'p', runs: l ? [{ text: l, style: 0, color: 0 }] : [] }))
    : markupParse(text);
  return h('div', { class: 'markup' }, lines.map(ln => ln.kind === 'hr' ? h('hr')
    : h('div', { class: 'md-' + ln.kind }, ln.runs.length ? ln.runs.map(r => {
        const cls = [r.style & MK.B ? 'b' : '', r.style & MK.I ? 'i' : '', r.style & MK.U ? 'u' : '', r.style & MK.S ? 's' : '',
          r.style & MK.C ? 'code' : '', r.color ? 'mc-' + MARKUP_COLORS[r.color - 1] : ''].filter(Boolean).join(' ');
        return cls ? h('span', { class: cls }, r.text) : r.text;
      }) : ' ')));
}

/**
 * Formatting bar above a message text field: every button puts the markup into the text (around the selection, or
 * with a placeholder that is selected for typing over). Clicking again on formatted text removes it. Ctrl+B / I / U
 * work in the text field too. Changes go through execCommand('insertText'), so Ctrl+Z undoes them.
 * @param {HTMLTextAreaElement} text
 * @returns {HTMLElement & {setEnabled: Function}} div.md-toolbar
 */
function markupToolbar(text) {
  // replaces [a, b) with s and selects [selA, selB) relative to a; fires "input" like typing
  const put = (a, b, s, selA, selB) => {
    text.focus();
    text.setSelectionRange(a, b);
    if (!document.execCommand('insertText', false, s)) { text.setRangeText(s, a, b); text.dispatchEvent(new Event('input')); }
    text.setSelectionRange(a + selA, a + selB);
  };
  // inline: **…**, [red]…[/red]; spaces at the edges of the selection stay outside (a marker must touch text)
  const wrap = (open, close, placeholder) => {
    let a = text.selectionStart, b = text.selectionEnd;
    const v = text.value;
    while (a < b && /\s/.test(v[a])) a++;
    while (b > a && /\s/.test(v[b - 1])) b--;
    if (v.slice(a - open.length, a) === open && v.slice(b, b + close.length) === close)     // already formatted: remove
      return put(a - open.length, b + close.length, v.slice(a, b), 0, b - a);
    const inner = v.slice(a, b);
    if (inner.startsWith(open) && inner.endsWith(close) && inner.length >= open.length + close.length)
      return put(a, b, inner.slice(open.length, inner.length - close.length), 0, inner.length - open.length - close.length);
    const body = inner || placeholder;
    put(a, b, open + body + close, open.length, open.length + body.length);
  };
  const LINE_PREFIX = /^(\s*)(## |# |- |\* |• )/;
  // block: "# ", "## ", "- " at the start of every selected line; all lines already have it: remove it
  const lines = prefix => {
    const v = text.value;
    const a = v.lastIndexOf('\n', text.selectionStart - 1) + 1;
    let b = v.indexOf('\n', Math.max(text.selectionEnd - (text.selectionEnd > text.selectionStart && v[text.selectionEnd - 1] === '\n' ? 1 : 0), a));
    if (b < 0) b = v.length;
    const ls = v.slice(a, b).split('\n');
    const all = ls.every(l => l.trimStart().startsWith(prefix));
    const out = ls.map(l => all ? l.replace(LINE_PREFIX, '$1') : !l.trim() && ls.length > 1 ? l : l.replace(LINE_PREFIX, '$1').replace(/^(\s*)/, '$1' + prefix)).join('\n');
    put(a, b, out, ls.length === 1 ? out.length : 0, out.length);
  };
  // a rule goes on its own line below the line with the cursor (the selection stays as it is)
  const rule = () => {
    const v = text.value;
    let e = v.indexOf('\n', text.selectionEnd);
    if (e < 0) e = v.length;
    const lineStart = v.lastIndexOf('\n', e - 1) + 1;
    const s = (v.slice(lineStart, e).trim() ? '\n' : '') + '---' + (e === v.length ? '\n' : '');
    put(e, e, s, s.length, s.length);
  };
  const btn = (label, title, fn, cls) => h('button', { type: 'button', class: 'md-btn ' + (cls || ''), title, 'aria-label': title,
    onmousedown: e => e.preventDefault(), onclick: fn }, label);
  const bar = h('div', { class: 'md-toolbar', role: 'toolbar', 'aria-label': 'Formatting' },
    btn('B', 'Bold  **text**  (Ctrl+B)', () => wrap('**', '**', 'bold'), 'b'),
    btn('I', 'Italic  *text*  (Ctrl+I)', () => wrap('*', '*', 'italic'), 'i'),
    btn('U', 'Underlined  __text__  (Ctrl+U)', () => wrap('__', '__', 'underlined'), 'u'),
    btn('S', 'Struck  ~~text~~', () => wrap('~~', '~~', 'struck'), 's'),
    btn('</>', 'Code  `text`', () => wrap('`', '`', 'code'), 'code'),
    h('span', { class: 'md-sep' }),
    btn('H1', 'Heading  # text', () => lines('# ')),
    btn('H2', 'Smaller heading  ## text', () => lines('## ')),
    btn('•', 'List  - text', () => lines('- ')),
    btn('—', 'Line  ---', rule),
    h('span', { class: 'md-sep' }),
    ...MARKUP_COLORS.map(c => btn('', `${c[0].toUpperCase() + c.slice(1)}  [${c}]text[/${c}]`, () => wrap(`[${c}]`, `[/${c}]`, c), 'md-color mc-' + c)));
  text.addEventListener('keydown', e => {
    if (bar.classList.contains('off') || !(e.ctrlKey || e.metaKey) || e.altKey || e.shiftKey) return;
    const k = e.key.toLowerCase();
    if (k === 'b') wrap('**', '**', 'bold'); else if (k === 'i') wrap('*', '*', 'italic'); else if (k === 'u') wrap('__', '__', 'underlined'); else return;
    e.preventDefault();
  });
  bar.setEnabled = on => { bar.classList.toggle('off', !on); bar.querySelectorAll('button').forEach(x => { x.disabled = !on; }); };
  return bar;
}

/** Avatar circle with the first letter of a UPN or account name. */
const avatar = name => h('span', { class: 'avatar sm', 'aria-hidden': 'true' }, String(name || '?').split('\\').pop().slice(0, 1).toUpperCase());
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
    pageHead('Overview', null),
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
  const filter = segmented([['pending', 'Waiting'], ['approved', 'Approved'], ['rejected', 'Rejected'], ['all', 'All']], status,
    v => { sessionStorage.setItem('regFilter', v); route(); });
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
    pageHead('Approvals', ['New clients and senders register with their own key and must be approved before they receive or send messages. ',
      'If in doubt, compare the key fingerprint (⋯ → Compare fingerprint) with the one the client shows. Tick several rows to decide on them at once.'],
      h('button', { onclick: route }, 'Refresh')),
    h('div', { class: 'toolbar' }, filter, search),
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
  const auto = toggle(sessionStorage.getItem('sesAuto') === '1', 'refresh every 5 s', on => sessionStorage.setItem('sesAuto', on ? '1' : ''));
  const show = segmented([['online', 'Online'], ['all', 'All clients']], all ? 'all' : 'online',
    v => { sessionStorage.setItem('sesAll', v === 'all' ? '1' : ''); route(); });
  const search = h('input', { type: 'search', placeholder: 'Filter (user, computer, address, version) …', value: sessionStorage.getItem('sesSearch') || '' });
  const count = h('span', { class: 'muted' });
  const body = h('tbody', {});
  // newest version: the update on offer, or the server's own version - older clients get a yellow pill
  let newest = me.server.version;
  try { const u = await api('GET', '/update'); if (u.version && vcmp(u.version, newest) > 0) newest = u.version; } catch { /* only for the pills */ }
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
  // "Silence for ..." on the client: pill with the end time, and a button to end it (the client gets it at once)
  const silenceCell = s => !s.silencedUntil ? null : h('div', { class: 'silence' },
    h('span', { class: 'st silenced', title: 'The user silenced this client: no pop-ups except CRITICAL until ' + fmt(s.silencedUntil) + '. Messages go to the history and count as not confirmed.' },
      '🔕 silenced until ' + (fmt(s.silencedUntil).slice(0, 10) === fmt(Date.now()).slice(0, 10) ? fmt(s.silencedUntil).slice(11, 16) : fmt(s.silencedUntil).slice(0, 16))),
    s.silenceEnding ? h('span', { class: 'muted small' }, 'ending …')
      : h('button', { class: 'small', onclick: e => guarded(async () => {
          if (!await ask(`End the silence of ${s.upn} on ${s.machine}? Pop-ups are shown there again at once.`, 'End silence')) return;
          await api('POST', `/sessions/${encodeURIComponent(s.instanceId)}/end-silence`);
          toast('silence ended'); await load();
        }, e.target) }, 'End silence'));
  const versionPill = v => !v ? st('offline', '?') : vcmp(v, newest) < 0 ? h('span', { class: 'st pending', title: `older than ${newest}` }, v) : h('span', { class: 'st approved' }, v);
  let rows = [];
  const fill = () => {
    const q = search.value.trim().toLowerCase();
    sessionStorage.setItem('sesSearch', search.value);
    const shown = rows.filter(s => !q || [s.upn, s.machine, s.observed, (s.addresses || []).join(' '), s.version].join(' ').toLowerCase().includes(q));
    const silenced = rows.filter(s => s.silencedUntil).length;
    count.textContent = (q ? `${shown.length} of ${rows.length} client(s)` : `${rows.length} client(s)`) + (silenced ? ` · ${silenced} silenced` : '');
    body.replaceChildren(...(shown.length ? shown.map(s => h('tr', { class: s.silencedUntil ? 'is-silenced' : null },
      h('td', { class: 'nowrap' }, h('span', { class: 'who' }, avatar(s.upn), h('span', {}, s.upn),
        all ? h('span', { class: 'dot' + (s.online ? ' on' : ''), title: s.online ? 'online' : 'offline' }) : null), silenceCell(s)),
      h('td', { class: 'nowrap' }, s.machine),
      addrCell(s),
      h('td', { class: 'nowrap' }, versionPill(s.version)),
      h('td', {}, h('span', { class: 'nowrap' }, fmt(s.startedAt).slice(0, 10)), ' ', h('span', { class: 'nowrap muted' }, fmt(s.startedAt).slice(11))),
      h('td', { class: 'nowrap' }, ago(s.lastSeen))))
      : [h('tr', {}, h('td', { colspan: 6, class: 'empty' }, q ? 'Nothing matches the filter.' : all ? 'No clients known yet.' : 'No client is online.'))]));
  };
  // reloads only the table body, so the toolbar keeps its state during auto refresh
  const load = async () => { rows = await api('GET', '/sessions' + (all ? '?all=true' : '')); fill(); };
  search.addEventListener('input', fill);
  // auto refresh: one interval at a time (the old one is stopped on every visit). It stops itself once another
  // page is shown, and skips ticks while the switch is off or the browser tab is hidden.
  clearInterval(onlineTimer);
  onlineTimer = setInterval(() => {
    if (location.hash !== '#online') clearInterval(onlineTimer);
    else if (auto.input.checked && !document.hidden) guarded(load);
  }, 5000);
  render(
    pageHead('Clients online', 'Running clients with the address they talk from, their version and their last report. Versions older than ' + newest + ' are marked yellow; ' +
      'clients whose user chose "Silence for …" are marked 🔕 and can be woken up with "End silence".',
      h('button', { onclick: e => guarded(load, e.target) }, 'Refresh')),
    h('div', { class: 'toolbar' }, show, search, auto, h('span', { class: 'grow' }), count),
    table(['User (UPN)', 'Computer', 'Address', 'Version', 'Online since', 'Last report'], body));
  await load();
};

// ------------------------------------------------------------------------------------------------ messages
// display texts for the recipient states and the reasons a pop-up was closed on one client
const stateLabel = { pending: 'open', received: 'received', confirmed: 'confirmed', timeout: 'timeout', expired: 'not delivered' };
const reasonLabel = { confirmed: 'confirmed', timeout: 'timeout', dismissed: 'confirmed elsewhere', silenced: 'not shown – client silenced' };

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
    // one row per message: severity accent on the left; title, preview and "from → to" in one column;
    // delivery as a bar with the counts; the time relative, with the exact time below
    body.replaceChildren(...(r.items.length ? r.items.map(m => h('tr', { class: 'click msg-row ' + m.severity, tabindex: 0,
        onclick: () => guarded(() => showMessage(m.id)), onkeydown: e => { if (e.key === 'Enter') guarded(() => showMessage(m.id)); } },
        h('td', { class: 'msg-cell' },
          h('div', { class: 'msg-line' }, sev(m.severity), h('span', { class: 'msg-title' }, m.title || h('span', { class: 'muted' }, '(no title)'))),
          m.preview ? h('div', { class: 'msg-preview', title: m.preview }, m.preview) : null,
          h('div', { class: 'msg-meta' }, h('span', { title: m.sender }, m.fromLabel || m.sender), h('span', { class: 'arrow' }, '→'), h('span', { title: m.targets }, m.targets))),
        h('td', { class: 'deliv-cell' }, deliveryBar(m)),
        h('td', { class: 'nowrap sent-cell', title: fmt(m.createdAt) }, h('div', {}, ago(m.createdAt)), h('div', { class: 'small muted' }, fmt(m.createdAt).slice(0, 16)))))
      : [h('tr', {}, h('td', { colspan: 3, class: 'empty' }, filtered ? 'No message matches the filters.' : 'No messages yet. ',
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
  render(pageHead('Messages', null, h('a', { class: 'button primary', href: '#send' }, 'Send message')),
    h('div', { class: 'toolbar filters' }, q, severity, state, sender, user, reset, h('span', { class: 'grow' }), h('button', { onclick: () => guarded(load) }, 'Refresh')),
    h('div', { class: 'scroll msg-table' }, h('table', {}, h('thead', {}, h('tr', {}, ['Message', 'Delivery', 'Sent'].map(x => h('th', {}, x)))), body)),
    h('div', { class: 'pager' }, info, h('span', { class: 'grow' }), prev, next));
  await load();
};
/**
 * Delivery state of a history row: a bar with the share of every recipient state, "n/m confirmed" in
 * green (all confirmed), red (timeouts or not delivered) or yellow (still open), and the other counts.
 */
function deliveryBar(m) {
  const parts = [['confirmed', m.confirmed, 'confirmed'], ['received', m.received, 'shown, not confirmed'], ['pending', m.pending, 'waiting (offline)'],
    ['timeout', m.timeouts, 'timeout'], ['expired', m.expired, 'not delivered']];
  const cls = m.recipients && m.confirmed === m.recipients ? 'ok' : m.timeouts || m.expired ? 'bad' : 'open';
  return h('div', { class: 'deliv ' + cls, title: parts.filter(p => p[1]).map(p => `${p[1]} ${p[2]}`).join('\n') },
    h('div', { class: 'deliv-text' }, h('b', {}, `${m.confirmed}/${m.recipients}`), ' confirmed'),
    m.recipients ? h('div', { class: 'stack thin' }, parts.map(([k, n]) => n ? css(h('div', { class: 'seg ' + k }), { flexGrow: n }) : null)) : null,
    h('div', { class: 'small muted' }, [m.received ? `${m.received} shown` : '', m.pending ? `${m.pending} waiting` : '',
      m.timeouts ? `${m.timeouts} timeout` : '', m.expired ? `${m.expired} not delivered` : ''].filter(Boolean).join(' · ')));
}

/** Table cell: whether the message was forwarded to the user's phone. @param {object} [p] { state, doneAt, error } */
function pushCell(p) {
  if (!p) return h('td', { class: 'muted' }, '–');
  const [cls, label] = { sent: ['approved', 'sent'], pending: ['pending', 'waiting'], failed: ['rejected', 'failed'] }[p.state] || ['offline', 'not sent'];
  return h('td', { class: 'small' }, st(cls, label), h('div', {}, p.error || (p.doneAt ? fmt(p.doneAt) : '')));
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
    h('div', { class: 'markup-paper' }, renderMarkup(m.text, m.format)),
    h('h3', {}, 'Recipients'),
    table(['User', 'State', 'Received', 'Confirmed', m.pushes.length ? 'Pushover' : null, 'Clients'].filter(Boolean), m.recipients.map(r => h('tr', {},
      h('td', {}, r.upn), h('td', {}, st(r.state, stateLabel[r.state])),
      h('td', { class: 'nowrap' }, fmt(r.receivedAt)), h('td', { class: 'nowrap' }, fmt(r.confirmedAt)),
      m.pushes.length ? pushCell(m.pushes.find(p => p.upn === r.upn)) : null,
      h('td', { class: 'small' }, r.clients.length ? r.clients.map(c => h('div', {},
        h('b', {}, c.machine), ': sent ', fmt(c.sentAt), ' · received ', fmt(c.receivedAt),
        c.closedAt ? ` · closed ${fmt(c.closedAt)} (${reasonLabel[c.closeReason] || c.closeReason})` : '')) : h('span', { class: 'muted' }, 'not sent yet (offline)'))))),
    h('div', { class: 'small muted' }, 'ID ', h('span', { class: 'mono' }, m.id))],
    [h('button', { onclick: e => e.target.closest('dialog').closeModal() }, 'Close')], 'wide');
}

// ------------------------------------------------------------------------------------------------ send
/** Send message: form for a message from the web admin; "To" suggests @groups and known UPNs (datalist). */
// ------------------------------------------------------------------------------------------------ statistics
/**
 * Statistics: how many messages each user and each group got in the last hour, 8 hours, day, 7, 30 and 365 days
 * (GET /api/stats/recipients). Sortable by clicking a column; the ⋯ menu copies the PRTG URL of a row.
 */
pages.stats = async () => {
  const [d, mon] = await Promise.all([api('GET', '/stats/recipients'), api('GET', '/monitoring').catch(() => ({}))]);
  const base = `${location.protocol}//${location.host}/monitoring/prtg?token=`;
  const copy = async text => { await navigator.clipboard.writeText(text); toast('Copied – add it as sensor “HTTP Data Advanced” in PRTG'); };

  // one table (users or groups) with search, "only with messages", sorting and row menu
  function section(kind, rows) {
    const key = 'stats-' + kind;
    let saved = {};
    try { saved = JSON.parse(sessionStorage.getItem(key) || '{}') || {}; } catch { saved = {}; }
    let sort = saved.sort ?? d.periods.length - 1;   // column: -1 = name, 0.. = period (most messages first)
    const q = h('input', { type: 'search', placeholder: kind === 'users' ? 'Search user …' : 'Search group …', value: saved.q || '', oninput: () => draw() });
    const onlyActive = toggle(saved.active !== false, 'only with messages', () => draw());
    const body = h('tbody');
    const count = h('span', { class: 'muted small' });
    const heads = h('tr');
    const name = r => kind === 'users' ? r.name : '@' + r.name;
    function draw() {
      sessionStorage.setItem(key, JSON.stringify({ sort, q: q.value, active: onlyActive.input.checked }));
      const s = q.value.trim().toLowerCase();
      let list = rows.filter(r => (!s || name(r).toLowerCase().includes(s) || (r.description || '').toLowerCase().includes(s))
        && (!onlyActive.input.checked || r.counts[r.counts.length - 1] > 0));
      list = list.slice().sort((a, b) => sort < 0 ? a.name.localeCompare(b.name) : (b.counts[sort] - a.counts[sort]) || a.name.localeCompare(b.name));
      heads.replaceChildren(...[[-1, kind === 'users' ? 'User (UPN)' : 'Group'], ...d.periods.map((p, i) => [i, p.label])].map(([i, label]) =>
        h('th', { class: i >= 0 ? 'num-head' : null },
          h('button', { type: 'button', class: 'th-sort' + (sort === i ? ' on' : ''), title: 'Sort by this column', onclick: () => { sort = i; draw(); } },
            label, sort === i ? (i < 0 ? ' ▲' : ' ▼') : ''))), h('th'));
      body.replaceChildren(...list.map(r => h('tr', {},
        h('td', {}, kind === 'users'
          ? h('a', { href: '#messages', title: 'Show the messages to this user', onclick: () => sessionStorage.setItem('msgFilter', JSON.stringify({ user: r.name })) }, r.name)
          : h('span', {}, h('b', {}, '@' + r.name), r.description ? h('span', { class: 'muted small' }, ' – ' + r.description) : null,
              r.exists ? null : h('span', { class: 'muted small' }, ' (no longer in groups.json)')),
        ),
        ...r.counts.map(c => h('td', { class: 'num-cell' + (c ? '' : ' muted') }, c.toLocaleString())),
        h('td', { class: 'actions' }, mon.token ? rowMenu([
          ['Copy PRTG URL', () => copy(base + mon.token + (kind === 'users' ? '&user=' : '&group=') + encodeURIComponent(r.name))],
        ]) : null))));
      if (!list.length) body.append(h('tr', {}, h('td', { colspan: d.periods.length + 2, class: 'muted' },
        rows.length ? 'Nothing matches the filter.' : kind === 'users' ? 'No users yet.' : 'No groups yet.')));
      count.textContent = `${list.length} of ${rows.length}`;
    }
    draw();
    return h('section', { class: 'panel' },
      h('h2', {}, kind === 'users' ? 'Users' : 'Groups'),
      h('div', { class: 'toolbar' }, q, onlyActive, h('span', { class: 'grow' }), count),
      h('div', { class: 'scroll' }, h('table', { class: 'stats' }, h('thead', {}, heads), body)));
  }

  render(
    pageHead('Statistics', 'Messages per user and per group. A user counts every message addressed to them (delivered or not); ' +
      'a group counts the messages sent to @group (a group inside a group is counted for the outer one).',
      h('button', { onclick: route }, 'Refresh')),
    d.historyDays < 365 ? h('div', { class: 'notice warn' }, `The history is kept for ${d.historyDays} days (historyDays), so the longer periods only count those days.`) : null,
    section('groups', d.groups),
    section('users', d.users),
    h('p', { class: 'hint' }, 'PRTG: one sensor “HTTP Data Advanced” per user or group with the channels “Messages 1 hour” … “Messages 365 days” – ',
      mon.token ? ['URL from the ⋯ menu of a row, or ', h('code', {}, '…/monitoring/prtg?token=…&user=UPN'), ' / ', h('code', {}, '&group=name'), '.']
                : ['first create a token under ', h('a', { href: '#settings', onclick: () => sessionStorage.setItem('setTab', 'monitoring') }, 'Settings › Monitoring (PRTG)'), '.']));
};

pages.send = async () => {
  const g = await api('GET', '/groups');
  const options = h('datalist', { id: 'targets' }, g.groups.map(x => h('option', { value: '@' + x.name, label: x.description || undefined })), g.known.map(u => h('option', { value: u })));
  const to = h('input', { type: 'text', list: 'targets', placeholder: 'user@domain, @group, …', autocomplete: 'off' });
  const title = h('input', { type: 'text', maxlength: 200, placeholder: 'shown in the title bar of the pop-up' });
  const text = h('textarea', { rows: 10, placeholder: 'Text (several lines possible)' });
  const sevLabel = { LOW: 'Low', MEDIUM: 'Medium', HIGH: 'High', CRITICAL: 'Critical' };
  const severity = segmented(['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'].map(s => [s, sevLabel[s], 'sev-opt ' + s]), 'MEDIUM', () => preview());
  const timeout = h('input', { type: 'number', min: 0, max: 604800, value: 0, class: 'num' });
  const presets = segmented([['0', 'until confirmed'], ['30', '30 s'], ['60', '1 min'], ['300', '5 min']], '0', v => { timeout.value = v; });
  timeout.addEventListener('input', () => presets.set(timeout.value));
  const toolbar = markupToolbar(text);
  const format = segmented([['markup', 'Formatted'], ['plain', 'Plain text']], 'markup', v => { toolbar.setEnabled(v === 'markup'); preview(); });
  const from = h('input', { type: 'text', maxlength: 100, placeholder: 'optional, e.g. IT department' });
  const result = h('div');

  // preview of the pop-up: title bar in the colour of the severity, sender label, the text without markup
  const pvTitle = h('div', { class: 'pv-title' }), pvFrom = h('div', { class: 'pv-from' }), pvText = h('div', { class: 'pv-text' });
  const pvHead = h('div', { class: 'pv-head' }, pvTitle, h('span', { class: 'pv-sev' }));
  const pv = h('div', { class: 'popup-preview' }, pvHead, h('div', { class: 'pv-body' }, pvFrom, pvText), h('div', { class: 'pv-foot' }, h('span', { class: 'pv-btn' }, 'OK')));
  function preview() {
    pvHead.className = 'pv-head ' + severity.value;
    pvHead.querySelector('.pv-sev').textContent = severity.value;
    pvTitle.textContent = title.value || 'Message';
    pvFrom.textContent = from.value ? 'From: ' + from.value : '';
    pvText.replaceChildren(text.value.trim() ? renderMarkup(text.value, format.value) : h('span', { class: 'pv-empty' }, 'The text appears here.'));
  }
  [title, text, from].forEach(x => x.addEventListener('input', preview));
  preview();

  const send = h('button', { class: 'primary block', onclick: e => guarded(async () => {
    if (!to.value.trim()) { toast('Enter at least one recipient', true); to.focus(); return; }
    if (severity.value === 'CRITICAL' && !await ask('Send as CRITICAL? The pop-up plays the alarm sound until it is confirmed.', 'Send as CRITICAL', 'danger')) return;
    const r = await api('POST', '/send', { to: to.value, title: title.value, text: text.value, severity: severity.value,
      timeout: parseInt(timeout.value || '0', 10), format: format.value, from: from.value });
    result.replaceChildren(h('div', { class: 'notice ok' }, h('b', {}, 'Sent. '), `Message ${r.id} to ${r.recipients.length} user(s), ${r.online} client(s) online. `,
      h('a', { href: '#messages' }, 'Show in messages'),
      r.unknown.length ? h('div', { class: 'small' }, 'Never seen (no approved client yet): ' + r.unknown.join(', ')) : null));
    toast('sent');
  }, e.target) }, 'Send message');
  render(pageHead('Send message', 'Senders from the web admin appear as "web:' + me.user + '".'), options,
    h('div', { class: 'send-grid' },
      h('section', { class: 'panel' },
        field('To', to, 'UPNs and @groups, separated by commas'),
        field('Title', title),
        field('Text', h('div', { class: 'md-editor' }, toolbar, text)),
        h('details', { class: 'help' }, h('summary', {}, 'Formatting'),
          h('div', { class: 'small muted' }, 'Select text and click a button, or click a button and type over the placeholder. Clicking again removes the formatting. ',
            'Typed by hand: **bold** *italic* __underlined__ ~~struck~~ `code` · # heading · - list · --- line · [red]…[/red] (red, green, blue, orange, gray, purple). ',
            'The buttons are off for "Plain text".'))),
      h('div', { class: 'send-side' },
        h('section', { class: 'panel' }, h('h2', {}, 'Options'),
          field('Severity', severity, 'CRITICAL plays the alarm sound until confirmed'),
          field('Display time', h('div', { class: 'inline' }, presets, timeout, h('span', { class: 'muted' }, 's')), '0 = until the user confirms'),
          field('Format', format),
          field('From (label)', from)),
        h('section', { class: 'panel' }, h('h2', {}, 'Preview'), pv),
        send, result)));
};

// ------------------------------------------------------------------------------------------------ groups
/**
 * Groups: edit groups.json as cards (name, member chips, add field). All edits stay local until "Save", which
 * sends the complete list; the leave guard protects unsaved edits.
 */
pages.groups = async () => {
  const data = await api('GET', '/groups');
  // local working copy; orig = the saved name, so the server's "resolves to" is only shown for unrenamed groups
  let groups = data.groups.map(g => ({ name: g.name, description: g.description || '', members: [...g.members], resolved: g.resolved, orig: g.name }));
  const sb = saveBar(async () => {
    await api('PUT', '/groups', { groups: groups.map(g => ({ name: g.name, description: g.description, members: g.members })) });
    sb.clean(); toast('Groups saved – they apply immediately'); route();
  });
  const setDirty = () => sb.mark();
  const list = h('div', { class: 'card-grid' });
  const datalist = h('datalist', { id: 'members' });

  // suggestions for the add fields: the current (also unsaved) group names and all known UPNs
  const fillDatalist = () => datalist.replaceChildren(
    ...groups.filter(g => g.name).map(g => h('option', { value: '@' + g.name, label: g.description || undefined })), ...data.known.map(u => h('option', { value: u })));

  // rebuilds all cards from the working copy; called after every structural change
  const draw = () => {
    fillDatalist();
    if (!groups.length) {
      list.replaceChildren(h('div', { class: 'panel empty-card' }, h('div', {}, 'No groups yet.'), h('button', { class: 'primary', onclick: newGroup }, '+ New group')));
      return;
    }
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
      const resolved = g.resolved && g.orig === g.name ? g.resolved : null;
      return h('section', { class: 'gcard' },
        h('div', { class: 'gcard-head' },
          h('span', { class: 'gat' }, '@'),
          // renaming does not redraw (the input would lose focus), it only refreshes the suggestions
          h('input', { type: 'text', class: 'gname', value: g.name, placeholder: 'group name', 'aria-label': 'Group name',
            oninput: e => { g.name = e.target.value.trim(); setDirty(); fillDatalist(); } }),
          h('span', { class: 'count-pill' }, `${g.members.length} member${g.members.length === 1 ? '' : 's'}`),
          rowMenu([['Duplicate group', () => duplicateGroup(i)], ['Delete group …', async () => {
            if (!await ask(`Delete group @${g.name || '(new)'}? Saving removes it from groups.json.`, 'Delete', 'danger')) return;
            groups.splice(i, 1); setDirty(); draw();
          }, 'danger']])),
        // one line, saved with the group; shown as a hint wherever the group is suggested
        h('input', { type: 'text', class: 'gdesc', value: g.description, maxlength: 200, placeholder: 'Description (optional) – what is this group for?',
          'aria-label': 'Group description', oninput: e => { g.description = e.target.value; setDirty(); } }),
        h('div', { class: 'chips' }, g.members.length ? g.members.map((m, j) => h('span', { class: 'chip' + (m.startsWith('@') ? ' group' : m.includes('*') ? ' pattern' : '') }, m,
          h('button', { title: 'remove', 'aria-label': 'remove ' + m, onclick: () => { g.members.splice(j, 1); setDirty(); draw(); } }, '×'))) : h('span', { class: 'muted small' }, 'no members yet')),
        h('div', { class: 'add-row' }, add, h('button', { onclick: addMember }, 'Add')),
        resolved
          ? h('details', { class: 'gfoot' }, h('summary', {}, `Resolves to ${resolved.length} user(s)` + (sb.dirty ? ' (as saved)' : '')),
              h('div', { class: 'small muted' }, resolved.join(', ') || 'nobody'))
          : h('div', { class: 'gfoot muted small' }, 'Resolved after saving'));
    }));
  };
  function newGroup() { groups.push({ name: '', description: '', members: [] }); setDirty(); draw(); list.lastChild?.querySelector('input')?.focus(); }
  // copy of group i right after it, named "<name>-copy" (-copy2, -copy3 ... if taken; max. 64 characters);
  // the name field gets the focus with the text selected, so typing the new name replaces it
  function duplicateGroup(i) {
    const src = groups[i];
    const taken = n => groups.some(g => g.name.toLowerCase() === n.toLowerCase());
    let name = '';
    for (let k = 1; ; k++) {
      const suffix = '-copy' + (k > 1 ? k : '');
      name = (src.name || 'group').slice(0, 64 - suffix.length) + suffix;
      if (!taken(name)) break;
    }
    groups.splice(i + 1, 0, { name, description: src.description, members: [...src.members] });
    setDirty(); draw();
    const input = list.children[i + 1]?.querySelector('input.gname');
    if (input) { input.scrollIntoView({ block: 'nearest' }); input.focus(); input.select(); }
    toast(`Copy @${name} added – rename it and save`);
  }

  render(pageHead('Groups', ['Senders address a group as @name. Members: UPNs (user@domain), patterns with * (match the UPNs of approved clients, e.g. *@hego.de) or other groups (@name). ',
      'Saved to groups.json; changes apply immediately.'],
      h('button', { class: 'primary', onclick: newGroup }, '+ New group')),
    data.error ? h('div', { class: 'notice bad' }, data.error) : null,
    datalist, list, sb.bar);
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
  const sb = saveBar(async () => {
    await api('PUT', '/sendrights', { rules: rules.map(r => ({ who: r.who, groups: r.groups })) });
    sb.clean(); toast('Saved – applies immediately; clients show the menu item within one heartbeat'); route();
  });
  const setDirty = () => sb.mark();
  const list = h('div');
  const whoList = h('datalist', { id: 'who' }, ...data.groups.map(g => h('option', { value: '@' + g })), ...data.known.map(u => h('option', { value: u })));

  // removable chips for the values of arr; cls(v) -> extra class; prefix is put before each value
  const chips = (arr, cls, prefix, onChange) => h('div', { class: 'chips' }, arr.length
    ? arr.map((v, j) => h('span', { class: 'chip ' + cls(v) }, prefix + v,
        h('button', { title: 'remove', 'aria-label': 'remove ' + v, onclick: () => { arr.splice(j, 1); onChange(); setDirty(); draw(); } }, '×')))
    : h('span', { class: 'muted small' }, 'none yet'));
  const kind = v => v.startsWith('@') ? 'group' : v.includes('*') ? 'pattern' : '';
  function newRule() { rules.push({ who: [], groups: [], saved: false }); setDirty(); draw(); }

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
    const grp = h('select', { disabled: !free.length || null }, h('option', { value: '' }, free.length ? '+ add a group …' : 'all groups added'), ...free.map(g => h('option', { value: g }, '@' + g)));
    grp.addEventListener('change', () => { if (grp.value) { r.groups.push(grp.value); setDirty(); draw(); } });
    return h('section', { class: 'panel rule' },
      h('div', { class: 'panel-head' }, h('h2', {}, `Rule ${i + 1}`),
        r.saved && r.senders ? h('span', { class: 'count-pill', title: r.senders.join(', ') }, `applies to ${r.senders.length} known user(s)`) : null,
        rowMenu([['Delete rule', async () => { rules.splice(i, 1); setDirty(); draw(); }, 'danger']])),
      h('div', { class: 'rule-grid' },
        h('div', {}, h('div', { class: 'col-title' }, 'Who may send'), h('div', { class: 'hint' }, 'logged-on users of the tray client'),
          chips(r.who, kind, '', () => { r.saved = false; }), h('div', { class: 'add-row' }, who, h('button', { onclick: addWho }, 'Add'))),
        h('div', { class: 'rule-arrow', 'aria-hidden': 'true' }, '→'),
        h('div', {}, h('div', { class: 'col-title' }, 'May send to'), h('div', { class: 'hint' }, 'these groups – and single members of them'),
          chips(r.groups, () => 'group', '@', () => {}), h('div', { class: 'add-row' }, grp))));
  }) : [h('div', { class: 'panel empty-card' }, h('div', {}, 'No rules – nobody can send from the client.'), h('button', { class: 'primary', onclick: newRule }, '+ New rule'))]));

  // what may one user do?
  const upn = h('input', { type: 'text', list: 'who', placeholder: 'user@domain', autocomplete: 'off' });
  const result = h('div', { class: 'check-result' });
  const check = () => guarded(async () => {
    if (!upn.value.trim()) return;
    const r = await api('GET', '/sendrights/check?upn=' + encodeURIComponent(upn.value.trim()));
    result.replaceChildren(r.canSend
      ? h('div', {}, st('approved', 'may send'), h('div', { class: 'small' }, `to ${r.groups.map(g => '@' + g).join(', ')} and to ${r.users.length} single user(s)`),
          h('div', { class: 'small muted' }, r.users.join(', ')))
      : st('off', 'may not send from the client'));
  });
  upn.addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); check(); } });

  render(pageHead('Client sending', ['Users who match a rule get "Send message …" in the tray menu of their client. ',
      'They can send to the groups of their rules, or to single users who are members of these groups – never to anybody else. Stored in client-send.json; applies immediately.'],
      h('button', { class: 'primary', onclick: newRule }, '+ New rule')),
    data.error ? h('div', { class: 'notice bad' }, data.error) : null,
    whoList,
    h('div', { class: 'side-layout' },
      list,
      h('section', { class: 'panel check-panel' }, h('h2', {}, 'Check a user'),
        h('div', { class: 'add-row' }, upn, h('button', { onclick: check }, 'Check')),
        h('div', { class: 'hint' }, 'uses the saved rules'), result)),
    sb.bar);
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
  const sb = saveBar(async () => {
    await api('PUT', '/access', { enabled, entries: entries.filter(x => x.value.trim()).map(x => ({ value: x.value.trim(), note: x.note })) });
    sb.clean(); toast('Access list saved'); route();
  });
  const setDirty = () => sb.mark();
  const body = h('tbody');
  const draw = () => body.replaceChildren(...(entries.length ? entries.map((e, i) => h('tr', {},
    h('td', {}, h('input', { type: 'text', class: 'cell-input mono', value: e.value, placeholder: '10.0.0.0/24, pc.example.domain …', 'aria-label': 'Address',
      oninput: ev => { e.value = ev.target.value; e.ips = null; setDirty(); } })),
    h('td', {}, h('input', { type: 'text', class: 'cell-input', value: e.note, placeholder: 'note', 'aria-label': 'Note', oninput: ev => { e.note = ev.target.value; setDirty(); } })),
    h('td', { class: 'small mono' }, e.dns ? (e.error ? h('span', { class: 'st off' }, e.error) : (e.ips || []).join(', ')) : h('span', { class: 'muted' }, '–')),
    h('td', { class: 'actions' }, h('button', { class: 'icon-btn sm danger', title: 'Remove', 'aria-label': 'Remove', onclick: () => { entries.splice(i, 1); setDirty(); draw(); } }, '✕'))))
    : [h('tr', {}, h('td', { colspan: 4, class: 'empty' }, 'No entries – the web admin can be reached from every address.'))]));
  const add = (value, note) => { entries.push({ value, note: note || '', dns: false }); setDirty(); draw(); body.lastChild?.querySelector('input')?.focus(); };
  // empty rows are dropped on save
  render(pageHead('Access list', ['The web admin may only be used from these computers: IP addresses, networks (CIDR, e.g. 192.168.10.0/24) or DNS names ',
      '(resolved every minute, so dynamic addresses work). Everybody else gets "access denied" before logging on.'],
      h('button', { onclick: () => add(a.myAddress, 'added from the web admin') }, '+ My address'),
      h('button', { class: 'primary', onclick: () => add('') }, '+ Entry')),
    a.problems.length ? h('div', { class: 'notice bad' }, 'Invalid lines in the file (ignored): ', a.problems.join('; ')) : null,
    h('section', { class: 'panel status-row' },
      toggle(enabled, h('span', {}, h('b', {}, 'Access list enabled'), h('span', { class: 'muted' }, ' – off: every address may reach the logon')), on => { enabled = on; setDirty(); }),
      h('span', { class: 'grow' }),
      h('span', { class: 'muted small' }, 'Your address'), h('span', { class: 'chip plain mono' }, a.myAddress || '?')),
    table(['IP address / network / DNS name', 'Note', 'Resolves to', ''], body),
    h('p', { class: 'hint' }, 'Stored in ', h('span', { class: 'mono' }, a.file), ' – if you lock yourself out, edit that file on the server (changes apply within seconds).'),
    sb.bar);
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
  const sb = saveBar(async () => {
    await api('PUT', '/admins', { entries: entries.map(x => x.value) });
    sb.clean(); toast('Admins saved – they apply immediately'); route();
  });
  const setDirty = () => sb.mark();
  const body = h('tbody');
  const lockHint = h('div', { class: 'notice warn' }, 'No entry includes your own account – saving would lock you out. Add your account or one of your groups.');
  const draw = () => {
    body.replaceChildren(...(entries.length ? entries.map((e, i) => h('tr', {},
      h('td', {}, h('span', { class: 'who' }, avatar(e.value), h('b', {}, e.value))),
      h('td', {}, e.sid ? [h('span', { class: 'st received' }, typeLabel[e.type] || e.type), ' ', e.account || ''] : st('off', 'not found')),
      h('td', { class: 'mono small muted nowrap' }, e.sid || ''),
      h('td', {}, e.you ? st('approved', 'includes you') : ''),
      h('td', { class: 'actions' }, h('button', { class: 'icon-btn sm danger', title: 'Remove', 'aria-label': 'Remove ' + e.value, onclick: () => { entries.splice(i, 1); setDirty(); draw(); } }, '✕'))))
      : [h('tr', {}, h('td', { colspan: 5, class: 'empty' }, 'No entries.'))]));
    // self lock-out protection in the UI (the server checks the same again)
    sb.btn.disabled = !entries.some(e => e.you);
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
  const input = h('input', { type: 'search', list: 'ad-accounts', autocomplete: 'off', placeholder: 'DOMAIN\\group, DOMAIN\\user or SID – type to search AD' });
  const result = h('div', { class: 'hint' });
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

  render(pageHead('Admins', ['Windows accounts and groups that may use the web admin (server.json → web.admins). A user may use it when the account itself or one of its groups (also nested) is in the list. ',
      'Tip: one AD group (e.g. HEGO\\MessageRouter-Admins) here, and manage its members in Active Directory. New group memberships count after the user logs on to Windows again.']),
    list,
    table(['Entry', 'Resolves to', 'SID', '', ''], body),
    lockHint,
    h('div', { class: 'two-col' },
      h('section', { class: 'panel' }, h('h2', {}, 'Add an account or group'),
        h('div', { class: 'add-row' }, input, h('button', { class: 'primary', onclick: e => guarded(() => add(input.value), e.target) }, 'Add')),
        result,
        h('button', { class: 'link-btn', onclick: () => guarded(() => add('BUILTIN\\Administrators')) }, '+ local Administrators (BUILTIN\\Administrators)')),
      h('section', { class: 'panel' }, h('h2', {}, 'Your account'),
        h('div', { class: 'who' }, avatar(data.me.user), h('div', {}, h('b', {}, data.me.user), h('div', { class: 'mono small muted' }, data.me.sid || '')),
          h('span', { class: 'grow' }), h('button', { class: 'mini', onclick: () => guarded(() => add(data.me.user)) }, '+ add')),
        h('div', { class: 'hint' }, 'Your groups – add one of them to allow everybody in it:'),
        h('div', { class: 'chips' }, data.me.groups.map(g => h('span', { class: 'chip group' }, g.account || g.value,
          h('button', { title: 'add to the admins', 'aria-label': 'add ' + (g.account || g.value), onclick: () => guarded(() => add(g.account || g.value)) }, '+')))))),
    sb.bar);
  draw();
};

// ------------------------------------------------------------------------------------------------ settings
/**
 * Reference of the server.json parameters for the help beside the editor on Settings → server.json.
 * Keep it in step with ServerConfig.Load (ServerConfigHelpTests checks that every key read there is listed here).
 * key: path in the file ("web.port"); def: default; range: allowed values; applies: 'restart' or the page that also
 * changes it at once.
 */
const SERVER_JSON_HELP = [
  { group: 'Network', key: 'listen', def: '"::"', range: 'an IP address of this server',
    desc: 'Address the UDP socket listens on. "::" = all IPv4 and IPv6 addresses, "0.0.0.0" = IPv4 only, or one address of this server.' },
  { group: 'Network', key: 'port', def: '47800', range: '1 – 65535',
    desc: 'UDP port the clients and senders use. Clients find the server by DNS (SRV record or the name "messagerouter") or by their own setting – change it there too.' },
  { group: 'Network', key: 'firewall', def: 'true', range: 'true / false',
    desc: 'Keep the Windows firewall rules for the UDP port and the web admin port in sync. false: the rules are managed elsewhere (e.g. by GPO).' },
  { group: 'Clients and delivery', key: 'heartbeatSeconds', def: '25', range: '5 – 300 (clamped)',
    desc: 'Clients report every N seconds. The report also keeps the firewall state open for the server\'s answers, so do not go far above 30 behind NAT.' },
  { group: 'Clients and delivery', key: 'offlineAfterSeconds', def: '0', range: '0 = 3 × heartbeat + 15 s',
    desc: 'A client without report for this long counts as offline (Clients online, delivery to other clients of the user).' },
  { group: 'Clients and delivery', key: 'offlineQueueHours', def: '24', range: '≥ 0',
    desc: 'Messages for users who are offline are kept this long and delivered when they come online. 0 = only users online now (the message expires after about 2 minutes).' },
  { group: 'Clients and delivery', key: 'confirmTimeoutHours', def: '8', range: '0 – 720',
    desc: 'Messages shown until confirmed (display time 0): a recipient who has not confirmed this many hours after receiving counts as "timeout" in the delivery state. A later confirmation still counts. 0 = wait until the message expires.' },
  { group: 'Clients and delivery', key: 'inactiveClientDays', def: '90', range: '0 – 3650; 0 = never', applies: 'Settings → Inactive clients',
    desc: 'Clients that have not contacted the server for this many days are deleted (checked every hour). A deleted client registers again and needs a new approval. Senders are never deleted.' },
  { group: 'Clients and delivery', key: 'autoApprove', def: '[]', range: 'list of UPN patterns (* and ?)',
    desc: 'Clients whose user matches one of these patterns are approved without an administrator, e.g. ["*@example.domain"]. Empty: every client needs an approval. Never applies to senders (mrsend).' },
  { group: 'Client update', key: 'clientUpdateFolder', def: '""', range: 'folder; environment variables allowed',
    desc: 'Folder with the signed MessageRouter.exe and MessageRouter.exe.sig for the client update. Empty = the folder "update" in the data folder; a relative path is relative to the data folder.' },
  { group: 'Client update', key: 'clientUpdateSpreadMinutes', def: '1', range: '0 – 1440',
    desc: 'Clients download a new version at a random time within this many minutes, so not all of them load it at once. A failed download is retried later and later.' },
  { group: 'History and limits', key: 'historyDays', def: '365', range: '≥ 1',
    desc: 'Messages older than this many days are deleted from the history (with their delivery states).' },
  { group: 'History and limits', key: 'maxTextLength', def: '8000', range: '100 – 30000',
    desc: 'Longest accepted message text in characters. Longer messages are refused with an error to the sender.' },
  { group: 'Logging', key: 'logging.level', def: '"INFO"', range: 'DEBUG, INFO, WARNING, ERROR',
    desc: 'Lowest level written to server.log. DEBUG writes every packet and is meant for troubleshooting only.' },
  { group: 'Logging', key: 'logging.maxSizeMb', def: '5', range: '≥ 0',
    desc: 'server.log is rotated when it reaches this size (MB).' },
  { group: 'Logging', key: 'logging.keep', def: '5', range: '≥ 0',
    desc: 'Number of rotated log files kept (server.log.1 … server.log.N).' },
  { group: 'Web admin', key: 'web.port', def: '47843', range: '0 – 65535; 0 = off',
    desc: 'HTTPS port of this web admin. After "Save and restart" with a new port the page shows the new address. 0 switches the web admin off – it can only be switched on again in the file on the server.' },
  { group: 'Web admin', key: 'web.listen', def: '"::"', range: 'an IP address of this server',
    desc: 'Address the web admin listens on. "::" = all addresses.' },
  { group: 'Web admin', key: 'web.certificate', def: '""', range: 'certificate thumbprint',
    desc: 'Thumbprint of a certificate with private key in LocalMachine\\My (e.g. from your CA). Empty = a self-signed certificate that is created and renewed automatically.' },
  { group: 'Web admin', key: 'web.names', def: '[]', range: 'list of DNS names',
    desc: 'Extra DNS names for the self-signed certificate, e.g. ["messagerouter.example.domain"]. The computer name and its DNS names are always included.' },
  { group: 'Web admin', key: 'web.admins', def: '["BUILTIN\\\\Administrators"]', range: 'accounts, groups or SIDs', applies: 'Admins page',
    desc: 'Windows accounts and groups that may use the web admin. A user may log on when the account or one of its groups (also nested) is listed. Saving is refused if it would lock you out.' },
];

/**
 * Help beside the server.json editor: every parameter with default, range and explanation, a filter, and a click
 * that selects the parameter in the editor.
 * @param {HTMLTextAreaElement} text the editor
 */
function configHelp(text) {
  const q = h('input', { type: 'search', placeholder: 'Filter parameters …', 'aria-label': 'Filter parameters' });
  const list = h('div', { class: 'cfg-help-list' });
  // selects "key" in the editor: a nested key ("web.port") is searched after its parent object
  const jump = key => {
    const parts = key.split('.');
    let at = 0;
    for (const p of parts) {
      const i = text.value.indexOf(`"${p}"`, at);
      if (i < 0) { toast(`"${key}" is not in the file – the default applies. Add it to change it.`, true); return; }
      at = i + 1;
    }
    const start = at - 1, end = start + parts[parts.length - 1].length + 2;
    text.focus();
    text.setSelectionRange(start, end);
    // scroll the selection into the middle of the editor
    const line = text.value.slice(0, start).split('\n').length - 1;
    const lh = parseFloat(getComputedStyle(text).lineHeight) || 18;
    text.scrollTop = Math.max(0, line * lh - text.clientHeight / 2);
  };
  const fill = () => {
    const f = q.value.trim().toLowerCase();
    const items = SERVER_JSON_HELP.filter(x => !f || [x.key, x.desc, x.group, x.range].join(' ').toLowerCase().includes(f));
    const groups = [...new Set(items.map(x => x.group))];
    list.replaceChildren(...(items.length ? groups.map(g => h('div', { class: 'cfg-group' }, h('div', { class: 'cfg-group-title' }, g),
      items.filter(x => x.group === g).map(x => h('div', { class: 'cfg-item' },
        h('div', { class: 'cfg-head' },
          h('button', { type: 'button', class: 'cfg-key', title: 'Show in the editor', onclick: () => jump(x.key) }, x.key),
          x.applies ? h('span', { class: 'st approved', title: 'Changed there, it applies at once' }, 'also: ' + x.applies) : h('span', { class: 'st offline' }, 'restart')),
        h('div', { class: 'cfg-desc' }, x.desc),
        h('div', { class: 'cfg-meta' }, h('span', {}, 'default ', h('code', {}, x.def)), h('span', {}, x.range))))))
      : [h('div', { class: 'empty' }, 'No parameter matches.')]));
  };
  q.addEventListener('input', fill);
  fill();
  return h('aside', { class: 'cfg-help' },
    h('div', { class: 'cfg-help-head' }, h('b', {}, 'Parameters'), h('span', { class: 'muted small' }, 'click a name to find it in the file')),
    q, list,
    h('div', { class: 'hint' }, 'Missing parameters use their default. "restart": applies after "Save and restart". ',
      'Also in the data folder, edited on their own pages: groups.json (Groups), client-send.json (Client sending), access.txt (Access list).'));
}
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
    if (apply && !await ask('Save and restart the server now? Clients reconnect by themselves within a few seconds.', 'Save and restart')) return;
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
  const upload = h('button', { class: 'primary', onclick: e => guarded(async () => {
    const f = file.files[0];
    if (!f) { toast('Choose a .wav or .mp3 file first', true); return; }
    // raw file as body; the name travels URL-encoded in a header (header values must be ASCII)
    await api('PUT', '/sound', f, { 'X-File-Name': encodeURIComponent(f.name) });
    toast('Alarm sound saved – clients load it at their next start'); route();
  }, e.target) }, 'Upload');

  // clients without contact for N days are deleted
  const ina = await api('GET', '/settings/inactive');
  const upd = await api('GET', '/update');
  const days = h('input', { type: 'number', min: 0, max: 3650, value: ina.days, class: 'num' });
  const preview = h('div', {});
  // lists the clients that saving would delete now; debounced 400 ms while typing the number of days
  const showPreview = async () => {
    const d = parseInt(days.value, 10);
    if (!(d > 0)) { preview.replaceChildren(h('div', { class: 'notice info' }, 'Clients are never deleted automatically.')); return; }
    const r = await api('GET', '/settings/inactive?days=' + d);
    preview.replaceChildren(r.candidates.length
      ? h('div', {}, h('div', { class: 'notice warn' }, `${r.candidates.length} client(s) without contact for more than ${d} days – deleted when you save:`),
          table(['User', 'Computer', 'ID', 'Status', 'Last contact'], r.candidates.map(c => h('tr', {},
            [c.identity, c.machine, h('span', { class: 'mono' }, c.shortId), st(c.status), fmt(c.lastSeen)].map(x => h('td', {}, x))))))
      : h('div', { class: 'notice ok' }, `No client is without contact for more than ${d} days.`));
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
  const mon = await api('GET', '/monitoring');
  const po = await api('GET', '/settings/pushover');
  const defPort = { starttls: 587, ssl: 465, none: 25 };
  const mHost = h('input', { value: sm.host, placeholder: 'smtp.example.com' });
  const mPort = h('input', { type: 'number', min: 1, max: 65535, value: sm.port });
  const mSec = h('select', {},
    h('option', { value: 'starttls' }, 'STARTTLS (usually port 587)'),
    h('option', { value: 'ssl' }, 'SSL/TLS from the start (usually port 465)'),
    h('option', { value: 'none' }, 'none – unencrypted (port 25)'));
  mSec.value = sm.security;
  // switching the security also switches the port - but only while the port is still one of the defaults
  mSec.addEventListener('change', () => { if (Object.values(defPort).includes(parseInt(mPort.value, 10))) mPort.value = defPort[mSec.value]; });
  const mUser = h('input', { value: sm.user, autocomplete: 'off', placeholder: 'empty = no login' });
  const mPass = h('input', { type: 'password', autocomplete: 'new-password', placeholder: sm.hasPassword ? 'saved – empty = keep it' : '' });
  const mFrom = h('input', { value: sm.from, placeholder: 'messagerouter@example.com' });
  const mTo = h('input', { value: sm.to, placeholder: 'support@example.com, second@example.com' });
  const mResult = h('div', {});
  // body for save and test; an empty password field means "keep the saved password" on the server
  const mailBody = () => ({ host: mHost.value, port: parseInt(mPort.value, 10) || 0, security: mSec.value,
    user: mUser.value, password: mPass.value, from: mFrom.value, to: mTo.value });
  const mSave = h('button', { class: 'primary', onclick: e => guarded(async () => {
    await api('PUT', '/settings/supportmail', mailBody());
    toast('Saved – clients get the settings with their next report (within a minute)'); route();
  }, e.target) }, 'Save');
  const mTest = h('button', { onclick: e => guarded(async () => {
    mResult.replaceChildren(h('div', { class: 'notice info' }, 'Sending a test mail from the server …'));
    try {
      await api('POST', '/settings/supportmail/test', mailBody());
      mResult.replaceChildren(h('div', { class: 'notice ok' }, `Test mail sent to ${mTo.value} (with a small zip attached). Check that it arrived.`));
    } catch (err) {
      mResult.replaceChildren(h('div', { class: 'notice bad' }, 'Test failed: ' + err.message));
    }
  }, e.target) }, 'Send test mail');
  const mRemove = sm.configured ? h('button', { class: 'danger', onclick: e => guarded(async () => {
    if (!await ask('Remove the support mail settings? The clients remove their copy and hide "Send logfile to support".', 'Remove', 'danger')) return;
    await api('DELETE', '/settings/supportmail'); toast('removed'); route();
  }, e.target) }, 'Remove') : null;
  const actions = (...b) => h('div', { class: 'form-actions' }, b);
  const kv = rows => h('table', { class: 'kv' }, h('tbody', {}, rows.filter(Boolean).map(([k, v]) => h('tr', {}, h('td', {}, k), h('td', {}, v)))));

  render(pageHead('Settings', null), sideTabs('setTab', [
    ['clients', 'Inactive clients', [
      h('p', { class: 'lead' }, 'Clients that have not contacted the server for some time are deleted; a deleted client registers again as a new client and needs a new approval. ',
        'Checked every hour; stored as inactiveClientDays in server.json and applied without a restart.'),
      field('Delete clients without contact for', h('div', { class: 'inline' }, days, h('span', {}, 'days')), '0 = never'),
      preview,
      actions(saveDays)]],
    ['supportmail', 'Send logfile to support', [
      h('p', { class: 'lead' }, 'Clients send their client.log (zipped) with this mail account to the recipients – button in the About window. ',
        'The settings, password included, are stored encrypted on the server and on the clients (DPAPI). Every approved client receives the password: use a mailbox that may only send.'),
      sm.configured ? h('div', { class: 'notice ok' }, 'Set – the clients show "Send logfile to support".') : h('div', { class: 'notice warn' }, 'Not set – the clients show no "Send logfile to support" button.'),
      h('div', { class: 'form-grid' },
        field('SMTP server', mHost, null, 'span2'), field('Port', mPort),
        field('Security', mSec, null, 'span2'), h('span'),
        field('User name', mUser), field('Password', mPass, sm.hasPassword ? 'a password is saved' : null), h('span'),
        field('Sender (From)', mFrom), field('Recipient(s) of the support mail', mTo, 'several: separated by commas', 'span2')),
      actions(mSave, mTest, h('span', { class: 'grow' }), mRemove),
      h('div', { class: 'hint' }, '"Send test mail" sends from the server with the values above, also before they are saved.'),
      mResult]],
    ['pushover', 'Pushover', pushoverPanel(po)],
    ['report', 'Daily report', reportPanel(rp)],
    ['monitoring', 'Monitoring (PRTG)', monitoringPanel(mon)],
    ['update', 'Client update', [
      upd.version
        ? kv([['Offered version', h('b', {}, upd.version)], ['Size', `${(upd.size / 1048576).toFixed(1)} MB`],
             ['SHA-256', h('span', { class: 'mono small' }, upd.hash)], ['Signed with release key', h('span', { class: 'mono small' }, upd.keyId)],
             ['Folder', h('span', { class: 'mono small' }, upd.folder)]])
        : h('div', { class: 'notice info' }, 'No update offered. Folder: ', h('span', { class: 'mono' }, upd.folder)),
      upd.problem ? h('div', { class: 'notice bad' }, upd.problem) : null,
      h('p', { class: 'hint' }, 'Put the new MessageRouter.exe and its signature MessageRouter.exe.sig into the folder (install-server.ps1 does that). ',
        'Clients only install an update signed with the release key built into them. Clients with an older version download it within ', String(upd.spreadMinutes),
        ' minutes, replace themselves and restart – as soon as no message is open on their screen. Clients started from a network folder, or with "autoUpdate": false, are not updated.'),
      upd.versions.length ? h('h3', {}, 'Clients online by version') : null,
      upd.versions.length ? table(['Version', 'Clients online', ''], upd.versions.map(v => h('tr', {},
        h('td', { class: 'mono' }, v.version), h('td', {}, String(v.count)),
        h('td', {}, !v.older && v.version !== '?' ? st('approved', 'current')
          : v.selfUpdate ? st('pending', 'will update')
          : st('rejected', 'update manually (no self update before 1.3)'))))) : null]],
    ['sound', 'Alarm sound', [
      h('p', { class: 'lead' }, 'Played by the clients for CRITICAL messages until they are confirmed. .wav or .mp3, at most 5 MB; clients download it when it changed (at start).'),
      snd.hash
        ? h('div', { class: 'sound-card' }, h('div', {}, h('b', {}, `${snd.ext.toUpperCase()} · ${Math.round(snd.size / 1024)} KB`), h('div', { class: 'mono small muted' }, 'SHA-256 ' + snd.hash)),
            h('audio', { controls: true, src: '/api/sound/file?h=' + snd.hash, preload: 'none' }))
        : h('div', { class: 'notice info' }, 'No alarm sound set – clients use their built-in alarm sound.'),
      field(snd.hash ? 'Replace with' : 'Upload', file),
      actions(upload, h('span', { class: 'grow' }),
        snd.hash ? h('button', { class: 'danger', onclick: e => guarded(async () => {
          if (!await ask('Remove the alarm sound? Clients fall back to their built-in sound.', 'Remove', 'danger')) return;
          await api('DELETE', '/sound'); toast('removed'); route();
        }, e.target) }, 'Remove') : null)]],
    ['config', 'server.json', [
      h('p', { class: 'lead' }, 'JSON with comments. Most settings need a restart of the server; "Save and restart" does that in a few seconds without stopping the service. ',
        'Groups and the access list apply immediately and are edited on their own pages. A copy of the previous file is kept as server.json.bak.'),
      h('div', { class: 'cfg-wrap' }, text, configHelp(text)),
      actions(
        h('button', { onclick: saveCfg(false) }, 'Save'),
        h('button', { class: 'primary', onclick: saveCfg(true) }, 'Save and restart'),
        h('span', { class: 'grow' }),
        h('button', { onclick: e => guarded(async () => {
          if (!await ask('Restart the server now? Clients reconnect by themselves within a few seconds.', 'Restart')) return;
          await api('POST', '/restart'); toast('restarting …'); setTimeout(route, 4000);
        }, e.target) }, 'Restart server'))]],
  ]));
};

/**
 * Pushover: token, options, connection test, and the users who stored a key in their client.
 * @param {object} po GET /api/settings/pushover: { enabled, hasToken, includeText, proxy, problem, quota, users }
 * @returns {HTMLElement} the panel for the Settings page
 */
function pushoverPanel(po) {
  const enabled = toggle(po.enabled, 'offer Pushover to the users');
  const token = h('input', { type: 'password', autocomplete: 'new-password', placeholder: po.hasToken ? 'saved – empty = keep it' : '30 letters and digits' });
  const content = segmented([['text', 'Title and text'], ['title', 'Title only']], po.includeText ? 'text' : 'title');
  const proxy = h('input', { value: po.proxy, placeholder: 'empty = proxy settings of the server' });
  const testKey = h('input', { autocomplete: 'off', placeholder: 'optional, not saved' });
  const out = h('div', {});
  const body = () => ({ enabled: enabled.input.checked, token: token.value, includeText: content.value === 'text', proxy: proxy.value });
  const save = h('button', { class: 'primary', onclick: e => guarded(async () => {
    await api('PUT', '/settings/pushover', body());
    toast('Saved – clients show the change within a minute'); route();
  }, e.target) }, 'Save');
  const test = h('button', { onclick: e => guarded(async () => {
    out.replaceChildren(h('div', { class: 'notice info' }, 'Asking pushover.net …'));
    try {
      await api('POST', '/settings/pushover/test', { ...body(), userKey: testKey.value });
      out.replaceChildren(h('div', { class: 'notice ok' }, 'Connection and token are fine.' + (testKey.value.trim() ? ' A test message was sent.' : '')));
    } catch (err) { out.replaceChildren(h('div', { class: 'notice bad' }, 'Test failed: ' + err.message)); }
  }, e.target) }, 'Test');
  const active = po.users.filter(u => u.forward && !u.error).length;
  const q = po.quota;
  return h('div', {},
    h('p', { class: 'lead' }, 'Users can get their messages on their phone too, through the external service pushover.net – also while their computer is off. ',
      'Create one application on pushover.net and enter its API token here; every user then adds the own user key in the client (tray menu "Add Pushover key …"). ',
      'Token and keys are stored encrypted on the server.'),
    po.problem ? h('div', { class: 'notice bad' }, `Not sending at the moment: ${po.problem}. Messages wait and are sent later.`)
      : po.enabled ? h('div', { class: 'notice ok' }, `On – ${active} user(s) forward their messages.`)
      : h('div', { class: 'notice info' }, 'Off – the clients do not show Pushover.'),
    h('div', { class: 'form-grid' },
      field('Pushover', enabled), field('API token / key of the application', token, po.hasToken ? 'a token is saved' : null, 'span2'),
      field('What is sent', content, 'the messages leave your network'), field('Proxy', proxy, 'e.g. http://proxy.example.com:8080', 'span2'),
      field('Send a test to this user key', testKey, null, 'span2')),
    h('div', { class: 'form-actions' }, save, test),
    out,
    h('div', { class: 'hint' }, q ? `Monthly quota: ${q.remaining} of ${q.limit} messages left, renewed ${fmt(q.reset)}. ` : 'The monthly quota is shown after a test or the first message. ',
      'Every recipient counts as one message. Texts longer than 1024 characters are shortened.'),
    h('h3', {}, 'Users with a key'),
    po.users.length ? table(['User', 'Forwarding', 'From severity', 'Key stored', ''], po.users.map(u => h('tr', {},
      h('td', {}, u.upn),
      h('td', {}, u.error ? st('rejected', u.error) : u.forward ? st('approved', 'on') : st('offline', 'off')),
      h('td', {}, u.minSeverity === 'LOW' ? 'all' : sev(u.minSeverity)),
      h('td', { class: 'nowrap' }, fmt(u.since)),
      h('td', {}, rowMenu([['Remove key', async () => {
        if (!await ask(`Remove the Pushover key of ${u.upn}? The user can enter it again in the client.`, 'Remove', 'danger')) return;
        await api('DELETE', '/settings/pushover/users?upn=' + encodeURIComponent(u.upn)); toast('Removed'); route();
      }, 'danger']]))))) : h('div', { class: 'empty' }, 'No user has stored a key yet.'));
}

/**
 * Daily statistics mail: settings, preview, send now.
 * @param {object} rp GET /api/settings/report: { enabled, time, to, mailConfigured, defaultTo, lastSent, lastAttempt, lastError }
 * @returns {HTMLElement} the panel for the Settings page
 */
function reportPanel(rp) {
  const enabled = toggle(rp.enabled, 'send every day');
  const time = h('input', { type: 'time', value: rp.time });
  const to = h('input', { value: rp.to, placeholder: rp.defaultTo ? 'empty = ' + rp.defaultTo : 'recipient@example.com' });
  const hours = h('select', { 'aria-label': 'Period' }, [[24, 'last 24 hours'], [72, 'last 3 days'], [168, 'last 7 days']].map(([v, l]) => h('option', { value: v }, l)));
  const out = h('div', {});
  const save = h('button', { class: 'primary', onclick: e => guarded(async () => {
    await api('PUT', '/settings/report', { enabled: enabled.input.checked, time: time.value, to: to.value });
    toast('Saved'); route();
  }, e.target) }, 'Save');
  const preview = h('button', { onclick: e => guarded(async () => {
    const r = await api('GET', '/report/preview?hours=' + hours.value);
    out.replaceChildren(h('div', { class: 'report-preview' }, h('div', { class: 'small muted' }, 'Subject: ', h('b', {}, r.subject)), h('pre', { class: 'text' }, r.text)));
  }, e.target) }, 'Preview');
  const send = h('button', { disabled: !rp.mailConfigured, onclick: e => guarded(async () => {
    out.replaceChildren(h('div', { class: 'notice info' }, 'Sending the report …'));
    try {
      const r = await api('POST', '/report/send', { hours: parseInt(hours.value, 10), to: to.value });
      out.replaceChildren(h('div', { class: 'notice ok' }, `Sent: ${r.subject}`));
    } catch (err) { out.replaceChildren(h('div', { class: 'notice bad' }, 'Not sent: ' + err.message)); }
  }, e.target) }, 'Send report now');
  // lastSent / lastAttempt come as ISO strings (server local time, DateTime without offset), hence Date.parse
  const state = rp.lastError
    ? h('div', { class: 'notice bad' }, `Last attempt ${fmt(Date.parse(rp.lastAttempt))} failed: ${rp.lastError} – tried again every 30 minutes.`)
    : rp.lastSent ? h('div', { class: 'hint' }, `Last report sent for the period up to ${fmt(Date.parse(rp.lastSent))}.`) : null;
  return h('div', {},
    h('p', { class: 'lead' }, 'Once a day the server mails a summary of the period since the last report: messages and delivery, clients and versions, ',
      'registrations waiting, warnings and errors from server.log (grouped), and the changes made in the web admin. It uses the mail account of "Send logfile to support".'),
    rp.mailConfigured ? null : h('div', { class: 'notice warn' }, 'Set the mail account under "Send logfile to support" first.'),
    h('div', { class: 'form-grid' },
      field('Daily report', enabled), field('At (server time)', time), h('span'),
      field('Recipient(s)', to, 'several: separated by commas; empty = the support mail recipients', 'span2')),
    h('div', { class: 'form-actions' }, save, h('span', { class: 'grow' }), hours, preview, send),
    state, out);
}

/**
 * Monitoring (PRTG): the sensor URL with the token, create / renew / switch off the token, and the current values
 * of all channels as PRTG would show them.
 * @param {object} mon GET /api/monitoring: { token, accessActive, cacheSeconds, health, channels: [{ name, value, unit, warn, error }] }
 * @returns {HTMLElement} the panel for the Settings page
 */
function monitoringPanel(mon) {
  const base = `${location.protocol}//${location.host}`;
  const url = mon.token ? `${base}/monitoring/prtg?token=${mon.token}` : '';
  const copy = text => h('button', { class: 'small', onclick: e => guarded(async () => {
    await navigator.clipboard.writeText(text); toast('Copied');
  }, e.target) }, 'Copy');
  const tokenBtn = h('button', { class: mon.token ? '' : 'primary', onclick: e => guarded(async () => {
    if (mon.token && !await ask('Create a new token? The current URL stops working – update it in PRTG.', 'New token')) return;
    await api('POST', '/monitoring/token'); toast('Token created – monitoring is on'); route();
  }, e.target) }, mon.token ? 'New token' : 'Create token');
  const offBtn = mon.token ? h('button', { class: 'danger', onclick: e => guarded(async () => {
    if (!await ask('Switch monitoring off? PRTG sensors using the URL fail from now on.', 'Switch off', 'danger')) return;
    await api('DELETE', '/monitoring/token'); toast('Monitoring switched off'); route();
  }, e.target) }, 'Switch off') : null;

  // values as PRTG shows them: seconds as duration, percent, custom units after the number
  const dur = s => s < 60 ? `${s} s` : s < 3600 ? `${Math.floor(s / 60)} min` : s < 86400 ? `${Math.floor(s / 3600)} h ${Math.floor(s % 3600 / 60)} min` : `${Math.floor(s / 86400)} d ${Math.floor(s % 86400 / 3600)} h`;
  const show = c => c.name === 'Health' ? `${c.value} – ${['OK', 'warning', 'error'][c.value] || '?'}` : c.unit === 'TimeSeconds' ? dur(c.value) : c.unit === 'Percent' ? `${c.value} %` : c.unit === 'Count' ? String(c.value) : `${c.value} ${c.unit}`;
  const hs = mon.health;
  const values = h('div', {},
    h('div', { class: 'notice ' + (hs.status === 'error' ? 'bad' : hs.status === 'warning' ? 'warn' : 'ok') }, hs.text),
    table(['Channel', 'Value', ''], mon.channels.map(c => h('tr', {},
      h('td', {}, c.name), h('td', { class: 'num-cell' }, show(c)),
      h('td', {}, c.error ? st('rejected', 'error') : c.warn ? st('pending', 'warning') : null)))));

  return h('div', {},
    h('p', { class: 'lead' }, 'The server delivers its state and current figures in the PRTG format: channel Health (0 = OK, 1 = warning, 2 = error – with limits, so the sensor turns yellow / red by itself), ',
      'clients and users online, silenced and outdated clients, registrations waiting, messages, recipients, delivery rate and time to confirm in the last 24 hours, ',
      'messages waiting for delivery, errors and warnings in server.log, configuration problems, database size … The sensor message is only the status (0, 1 or 2); what is wrong is shown below.'),
    h('h3', {}, '1 · PRTG fetches the data ', h('span', { class: 'muted small' }, '(sensor “HTTP Data Advanced”)')),
    mon.token
      ? h('div', {},
          field('URL for the sensor', h('div', { class: 'url-row' }, h('code', { class: 'mono url' }, url), copy(url))),
          h('p', { class: 'hint' }, 'Also: ', h('code', {}, '&format=xml'), ' for XML, ', h('code', {}, base + '/monitoring/health?token=…'),
            ' for plain JSON (status ok / warning / error, HTTP 503 on error – e.g. for Uptime Kuma). The token can also be sent as header ',
            h('code', {}, 'X-MessageRouter-Token'), '. The figures are collected at most every ', String(mon.cacheSeconds), ' seconds; a poll interval of 60 seconds or more is enough.'),
          h('p', { class: 'hint' }, 'Messages per user or group (1 hour … 365 days): one sensor each with ', h('code', {}, '&user=UPN'), ' or ',
            h('code', {}, '&group=name'), ' – the URLs are in the ⋯ menu on the page ', h('a', { href: '#stats' }, 'Statistics'), '.'),
          mon.accessActive ? h('div', { class: 'notice warn' }, 'The access list is on: add the address of the PRTG probe under ', h('a', { href: '#access' }, 'Access list'), ', otherwise it gets “Access denied”.') : null)
      : h('div', { class: 'notice info' }, 'Switched off – create a token to switch it on. Without a token the monitoring URLs answer “403”.'),
    h('div', { class: 'form-actions' }, tokenBtn, h('span', { class: 'grow' }), offBtn),
    h('h3', {}, 'Current values ', h('span', { class: 'muted small' }, '(collected now)')),
    values,
    h('p', { class: 'hint' }, 'Error: the figures cannot be collected. Warning: errors in server.log in the last 24 hours, registrations waiting for approval, ',
      'groups.json / client-send.json / client update cannot be loaded. PRTG takes the channel limits over when it creates a channel; change them in PRTG afterwards if needed.'));
}

// ------------------------------------------------------------------------------------------------ log
let logTimer;   // auto refresh interval of the log page (see the online page for the pattern)
/** Log: the tail of server.log, coloured by level, with optional auto refresh every 3 seconds. */
pages.log = async () => {
  const lines = h('select', { 'aria-label': 'Lines' }, [200, 500, 1000, 3000].map(n => h('option', { value: n }, `last ${n} lines`)));
  const auto = toggle(false, 'refresh every 3 s');
  const level = segmented([['', 'All'], ['WARN', 'Warnings + errors'], ['ERROR', 'Errors']], sessionStorage.getItem('logLevel') || '',
    v => { sessionStorage.setItem('logLevel', v); fill(); });
  const search = h('input', { type: 'search', placeholder: 'Search in the log …' });
  const count = h('span', { class: 'muted small' });
  const pre = h('pre', { class: 'log' });
  let all = [];
  // shows the loaded lines with the level and text filters; marks the search text
  function fill() {
    const q = search.value.trim().toLowerCase();
    const minWarn = level.value === 'WARN', onlyErr = level.value === 'ERROR';
    const atEnd = pre.scrollTop + pre.clientHeight >= pre.scrollHeight - 20;
    const shown = all.filter(x => (!minWarn || x.lvl === 'WARN' || x.lvl === 'ERROR') && (!onlyErr || x.lvl === 'ERROR') && (!q || x.text.toLowerCase().includes(q)));
    pre.replaceChildren(...(shown.length ? shown.map(x => h('div', { class: x.lvl }, x.text)) : [h('div', { class: 'DEBUG' }, all.length ? 'No line matches the filter.' : 'The log is empty.')]));
    count.textContent = shown.length === all.length ? `${all.length} lines` : `${shown.length} of ${all.length} lines`;
    // follow the end only when the user was already at the end (do not jump while reading older lines)
    if (atEnd) pre.scrollTop = pre.scrollHeight;
  }
  const load = async () => {
    const r = await api('GET', '/log?lines=' + lines.value);
    // third word of "date time LEVEL text" = CSS class (pre.log .ERROR / .WARN / .DEBUG in app.css)
    all = r.lines.map(l => { const lvl = (l.match(/^\S+ \S+ (\w+)/) || [])[1] || ''; return { lvl: lvl === 'WARNING' ? 'WARN' : lvl, text: l }; });
    fill();
  };
  let timer;
  search.addEventListener('input', () => { clearTimeout(timer); timer = setTimeout(fill, 200); });
  // stops itself once another page is shown
  clearInterval(logTimer);
  logTimer = setInterval(() => { if (location.hash !== '#log') clearInterval(logTimer); else if (auto.input.checked && !document.hidden) guarded(load); }, 3000);
  lines.addEventListener('change', () => guarded(load));
  render(pageHead('Log', 'The end of server.log. Warnings are yellow, errors red.', h('button', { onclick: e => guarded(load, e.target) }, 'Refresh')),
    h('div', { class: 'toolbar' }, level, search, lines, auto, h('span', { class: 'grow' }), count),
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
