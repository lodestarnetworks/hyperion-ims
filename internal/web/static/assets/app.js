'use strict';
/* Hyperion IMS operator console. Dependency-free; every node is built with
   h() so server data is always rendered as text, never parsed as HTML. */

// ---------------------------------------------------------------- toolkit
const SVGNS = 'http://www.w3.org/2000/svg';
function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k === 'style') el.style.cssText = v;
    else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
    else if (k === 'value') el.value = v;
    else if (k === 'checked') el.checked = !!v;
    else if (v === true) el.setAttribute(k, '');
    else el.setAttribute(k, v);
  }
  for (const k of kids.flat(Infinity)) {
    if (k == null || k === false) continue;
    el.append(k instanceof Node ? k : document.createTextNode(String(k)));
  }
  return el;
}
function s(tag, attrs, ...kids) {
  const el = document.createElementNS(SVGNS, tag);
  for (const [k, v] of Object.entries(attrs || {})) if (v != null) el.setAttribute(k, v);
  for (const k of kids.flat(Infinity)) if (k != null) el.append(k instanceof Node ? k : document.createTextNode(String(k)));
  return el;
}
const ICONS = { menu: 'M4 7h16M4 12h16M4 17h16', close: 'M6 6l12 12M18 6 6 18', up: 'M12 19V5M5 12l7-7 7 7', down: 'M12 5v14M5 12l7 7 7-7' };
function icon(name, size = 18) {
  const svg = s('svg', { viewBox: '0 0 24 24', width: size, height: size, 'aria-hidden': 'true', class: 'icon', fill: 'none', stroke: 'currentColor', 'stroke-width': 2, 'stroke-linecap': 'round' });
  svg.append(s('path', { d: ICONS[name] }));
  return svg;
}
const none = () => h('span', { class: 'muted' }, 'None');
const $ = (q, r = document) => r.querySelector(q);
const $$ = (q, r = document) => [...r.querySelectorAll(q)];
const fmt = {
  n: (v) => (v ?? 0).toLocaleString('en-GB'),
  time: (t) => t && !String(t).startsWith('0001') ? new Date(t).toLocaleString('en-GB', { dateStyle: 'medium', timeStyle: 'medium' }) : 'Never',
  clock: (t) => t ? new Date(t).toLocaleTimeString('en-GB', { hour12: false }) + '.' + String(new Date(t).getMilliseconds()).padStart(3, '0') : '',
  ago: (t) => {
    if (!t || String(t).startsWith('0001')) return 'never';
    const sec = (Date.now() - new Date(t).getTime()) / 1000;
    if (sec < 60) return `${Math.max(0, Math.round(sec))}s ago`;
    if (sec < 3600) return `${Math.round(sec / 60)} min ago`;
    if (sec < 86400) return `${Math.round(sec / 3600)} h ago`;
    return `${Math.round(sec / 86400)} d ago`;
  },
  dur: (sec) => { sec = Math.max(0, Math.round(sec)); const d = Math.floor(sec / 86400), hh = Math.floor(sec % 86400 / 3600), m = Math.floor(sec % 3600 / 60), ss = sec % 60;
    return d ? `${d}d ${hh}h` : hh ? `${hh}h ${m}m` : m ? `${m}m ${ss}s` : `${ss}s`; },
  until: (t) => { if (!t) return ''; const sec = (new Date(t).getTime() - Date.now()) / 1000; return sec > 0 ? 'in ' + fmt.dur(sec) : 'expired'; },
};
const pill = (text, kind) => h('span', { class: 'pill ' + (kind || '') }, text);
const statePill = (st) => pill(st || 'unknown', { open: 'ok', registered: 'ok', answered: 'ok', active: 'ok', up: 'ok', healthy: 'ok', ended: 'info',
  early: 'info', setup: 'info', suspect: 'warn', 'wait-cea': 'warn', 'wait-cer': 'warn', unregistered: 'warn', closed: 'bad', failed: 'bad', terminated: 'bad', down: 'bad',
  alive: 'ok', dead: 'bad', left: 'warn', joining: 'info' }[st] || '');
// A node this one has lost may be there all the same: others still hear it.
const memberState = (m) => {
  const state = statePill(m.self ? 'alive' : m.state);
  if (m.self || m.state !== 'dead' || !m.heard_by?.length) return state;
  return h('div', null, state, h('div', { class: 'muted small' }, `still heard by ${m.heard_by.join(', ')}. Check the path from here to ${m.name}`));
};
function floatingState(f, member) {
  const stale = !member.self && member.state !== 'alive';
  if (stale) return pill(`${f.address} ownership unknown`, 'warn');
  if (f.permit && f.permit !== 'granted') {
    if (f.held) return pill(`${f.address} check ownership`, 'bad');
    return pill(`${f.address} awaiting permit`, 'warn');
  }
  if (f.held) return pill(`${f.address} held`, 'ok');
  if (f.behind > 1) return pill(`${f.address} catching up`, 'info');
  if (f.waiting) return pill(`${f.address} waiting for election`, 'info');
  return pill(`${f.address} ${f.permit ? 'permitted, waiting for election' : 'standing by'}`, 'info');
}
const enc = encodeURIComponent;
const clone = (o) => JSON.parse(JSON.stringify(o ?? null));

// Mirror sip.UKNumber for display only. A numeric SIP username needs an
// explicit telephone marker. Keep the actual identity for every API action.
function phoneLabel(value) {
  if (!value || /;phone-context=/i.test(value)) return value;
  const match = /^(tel:|sips?:)?(44[1-9]\d{7,9})(.*)$/i.exec(value);
  if (!match) return value;
  const [, scheme, digits, tail] = match;
  if (!scheme) return tail ? value : '+' + digits;
  if (/^tel:/i.test(scheme)) {
    if (tail && !tail.startsWith(';')) return value;
  } else if (!/^(?:;[^@?]+)?@[^?]+;user=phone(?:;|\?|$)/i.test(tail)) return value;
  return scheme + '+' + digits + tail;
}

// TAS keys and normalised routing results can also be foreign E.164
// numbers. Never add a second plus or prefix a short service code.
function numberLabel(value) {
  return /^(?!44)[1-9]\d{7,14}$/.test(value) ? '+' + value : phoneLabel(value);
}

function publicIdentity(identities, fallback) {
  const labels = (identities || []).map(phoneLabel);
  return labels.find((id) => /^(?:tel:|sips?:)\+44[1-9]\d{7,9}(?:@|;|$)/i.test(id)) ||
    labels.find((id) => /^(?:tel:|sips?:)\+\d+(?:@|;|$)/i.test(id)) || phoneLabel(fallback);
}

// ---------------------------------------------------------------- API
const state = { me: null, system: null, cfg: null, timers: [], streams: [], cluster: null, node: '' };
try { state.node = sessionStorage.getItem('hims.node') || ''; } catch { /* storage unavailable */ }
const api = {
  async req(method, path, body, contentType) {
    const opt = { method, credentials: 'same-origin', headers: { 'X-Hyperion-CSRF': '1' } };
    if (path === maintenancePath) {
      opt.cache = 'no-store';
      opt.signal = globalThis.AbortSignal?.timeout?.(15000);
    }
    // Requests go to the node chosen in the header (the cluster's own view excepted).
    if (state.node && !/^\/api\/v1\/(auth|cluster)/.test(path)) opt.headers['X-Hyperion-Node'] = state.node;
    if (body !== undefined) {
      opt.headers['Content-Type'] = contentType || 'application/json';
      opt.body = contentType ? body : JSON.stringify(body);
    }
    const r = await fetch(path, opt);
    const text = await r.text();
    let data = null;
    try { data = text ? JSON.parse(text) : null; } catch { data = text; }
    if (r.status === 401 && !path.endsWith('/auth/login')) { state.me = null; renderLogin(); throw new Error('Your session has ended. Please sign in again.'); }
    if (!r.ok) { const e = new Error(data?.error || r.statusText); e.problems = data?.problems; e.status = r.status; throw e; }
    return data;
  },
  get: (p) => api.req('GET', p), post: (p, b) => api.req('POST', p, b ?? {}), put: (p, b) => api.req('PUT', p, b), del: (p) => api.req('DELETE', p),
};

function toast(msg, kind = 'ok', problems) {
  const t = h('div', { class: 'toast ' + kind }, msg, problems?.length ? h('ul', { class: 'problems' }, problems.map((p) => h('li', null, p))) : null);
  $('#toasts').append(t);
  setTimeout(() => t.remove(), kind === 'err' ? 12000 : 4500);
}
const fail = (e) => toast(e.message, 'err', e.problems);
async function act(fn, okMsg) { try { const r = await fn(); if (okMsg) toast(okMsg); return r; } catch (e) { fail(e); throw e; } }

// ---------------------------------------------------------------- components
function phead({ eyebrow, title, lead, actions, announce, ribbon }) {
  return h('section', { class: 'phead' }, ribbon && h('div', { class: 'ribbon' }),
    h('div', { class: 'shell phead-grid' },
      h('div', null, eyebrow && h('p', { class: 'eyebrow' }, [eyebrow].flat().filter(Boolean).map((e) => h('span', null, e))), h('h1', null, title),
        lead && h('p', { class: 'lead' }, lead), announce && h('div', { class: 'announce' }, announce)),
      actions && h('div', { class: 'phead-actions' }, actions)));
}
function localNav(items, current, onPick) {
  return h('nav', { class: 'local-nav', 'aria-label': 'Section' }, h('div', { class: 'shell' },
    items.map(([id, label]) => h('a', { href: '#', 'aria-current': id === current ? 'true' : null, onclick: (e) => { e.preventDefault(); onPick(id); } }, label))));
}
function btn(label, cls, onclick, attrs) { return h('button', { type: 'button', class: 'btn ' + (cls || 'btn-ghost'), onclick, ...attrs }, label); }
function card(title, ...body) { return h('div', { class: 'card' }, title && h('h3', null, title), ...body); }
function kv(pairs) { return h('dl', { class: 'kv' }, pairs.filter(Boolean).map(([k, v]) => [h('dt', null, k), h('dd', null, v ?? none())])); }
function table(cols, rows, opts = {}) {
  if (!rows?.length) return h('div', { class: 'table-wrap' }, h('div', { class: 'empty' }, opts.empty || 'Nothing here yet.'));
  return h('div', { class: 'table-wrap ' + (opts.cls || '') }, h('table', null,
    h('thead', null, h('tr', null, cols.map((c) => h('th', { class: c.cls }, c.label)))),
    h('tbody', null, rows.map((r) => h('tr', { class: opts.onRow ? 'clickable' : null, onclick: opts.onRow ? () => opts.onRow(r) : null },
      cols.map((c) => h('td', { class: c.cls }, c.render ? c.render(r) : (r[c.key] ?? none()))))))));
}
function field(label, input, hint) { return h('label', { class: 'field' }, h('span', null, label), input, hint && h('small', null, hint)); }
function inp(name, value, attrs = {}) { return h('input', { type: 'text', name, value: value ?? '', ...attrs }); }
function num(name, value, attrs = {}) { return h('input', { type: 'number', name, value: value ?? '', ...attrs }); }
function sel(name, value, options, attrs = {}) {
  return h('select', { name, ...attrs }, options.map((o) => { const [v, l] = Array.isArray(o) ? o : [o, o]; return h('option', { value: v, selected: String(v) === String(value ?? '') }, l); }));
}
function toggle(name, checked, label) { return h('label', { class: 'toggle' }, h('input', { type: 'checkbox', name, checked }), label); }
function chk(name, checked, label, value) { return h('label', { class: 'check' }, h('input', { type: 'checkbox', name, checked, value }), label); }
const val = (root, name) => { const e = root.querySelector(`[name="${name}"]`); return e ? (e.type === 'checkbox' ? e.checked : e.value.trim()) : undefined; };
const intv = (root, name) => { const v = parseInt(val(root, name), 10); return Number.isFinite(v) ? v : 0; };
const list = (root, name) => (val(root, name) || '').split(/[,\n]/).map((x) => x.trim()).filter(Boolean);
const checked = (root, name) => $$(`input[name="${name}"]:checked`, root).map((e) => e.value);
const csv = (a) => (a || []).join(', ');
function modal(title, body, actions, wide) {
  const close = () => { back.remove(); document.removeEventListener('keydown', esc); };
  const esc = (e) => { if (e.key === 'Escape') close(); };
  const back = h('div', { class: 'modal-backdrop', onclick: (e) => { if (e.target === back) close(); } },
    h('div', { class: 'modal', role: 'dialog', 'aria-modal': 'true', 'aria-label': title, style: wide ? 'width:min(1100px,100%)' : null },
      h('div', { class: 'modal-head' }, h('h3', null, title), h('button', { class: 'x', 'aria-label': 'Close', onclick: () => close() }, icon('close'))),
      h('div', { class: 'modal-body' }, body), actions && h('div', { class: 'modal-foot' }, actions(close))));
  document.addEventListener('keydown', esc);
  document.body.append(back);
  setTimeout(() => back.querySelector('input,select,textarea')?.focus(), 30);
  return close;
}
function confirmBox(title, text, okLabel, onOk) {
  modal(title, h('p', null, text), (close) => [btn('Cancel', 'btn-ghost', close), btn(okLabel, 'btn-danger', async () => { await onOk(); close(); })]);
}
function spark(values, color = '#168eb3') {
  values = values?.length ? values : new Array(60).fill(0);
  const w = 240, ht = 44, n = values.length, max = Math.max(1, ...values);
  const pts = values.map((v, i) => [(i / Math.max(1, n - 1)) * w, ht - 3 - (v / max) * (ht - 8)]);
  const line = pts.map((p, i) => (i ? 'L' : 'M') + p[0].toFixed(1) + ' ' + p[1].toFixed(1)).join(' ');
  return s('svg', { viewBox: `0 0 ${w} ${ht}`, preserveAspectRatio: 'none', class: 'spark', role: 'img', 'aria-label': `last ${n} minutes, peak ${max}` },
    s('path', { d: `${line} L ${w} ${ht} L 0 ${ht} Z`, fill: color, 'fill-opacity': '.13' }),
    s('path', { d: line, fill: 'none', stroke: color, 'stroke-width': '2', 'vector-effect': 'non-scaling-stroke' }));
}
function every(ms, fn) { const t = setInterval(() => { if (document.hidden) return; fn(); }, ms); state.timers.push(t); }
function stream(url, onData) {
  const es = new EventSource(url);
  es.onmessage = (e) => { try { onData(JSON.parse(e.data)); } catch { /* ignore */ } };
  state.streams.push(es);
  return es;
}
const kicker = (k, t, extra) => h('div', { class: 'section-head' }, h('div', null, h('p', { class: 'kicker' }, k), h('h2', null, t)), extra);

// ---------------------------------------------------------------- configuration
async function loadCfg() { state.cfg = await api.get('/api/v1/config'); return state.cfg; }
/* applyCfg sends a whole configuration; the server validates it, applies it
   live, records a version and writes the configuration file. */
async function applyCfg(cfg, comment) {
  try {
    const r = await api.put('/api/v1/config', { config: cfg, comment });
    state.cfg = cfg;
    toast(`Applied as version ${r.version.id}` + (r.changed_lines ? ` (${r.changed_lines} lines changed)` : ''), 'ok', r.notes);
    await loadCfg();
    return true;
  } catch (e) { fail(e); return false; }
}
// settingsForm renders a form, then applies mutate(cfgCopy, form) on save.
function settingsForm(body, mutate, comment) {
  const form = h('form', { class: 'form', onsubmit: (e) => e.preventDefault() }, body);
  const dirty = h('span', { class: 'dirty-note hidden' }, 'Unsaved changes');
  form.addEventListener('input', () => dirty.classList.remove('hidden'));
  form.addEventListener('change', () => dirty.classList.remove('hidden'));
  const save = async () => {
    const cfg = clone(state.cfg);
    try { mutate(cfg, form); } catch (e) { fail(e); return; }
    if (await applyCfg(cfg, comment)) { dirty.classList.add('hidden'); route(); }
  };
  return [form, h('div', { class: 'sticky-save' }, h('div', { class: 'shell' }, dirty, btn('Discard', 'btn-ghost', () => route()), btn('Apply', 'btn-blue', save)))];
}
const fieldset = (legend, ...kids) => h('fieldset', null, h('legend', null, legend), ...kids);
const grid = (...kids) => h('div', { class: 'form-grid' }, ...kids);
function listenerChooser(name, chosen) {
  return h('div', { class: 'chips' }, (state.cfg.listeners || []).map((l) =>
    chk(name, (chosen || []).includes(l.name), `${l.name} (${l.proto} ${l.address})`, l.name)));
}

// ---------------------------------------------------------------- shell
const NAV = [['overview', 'Overview'], ['operations', 'Number lookup'], ['registrations', 'Registrations'], ['calls', 'Calls'], ['services', 'Services'], ['accounts', 'SIP accounts'], ['routing', 'Routing'], ['functions', 'CSCFs'],
  ['network', 'Network'], ['media', 'Media & timers'], ['cluster', 'Cluster'], ['trace', 'SIP trace'], ['activity', 'Activity'], ['config', 'Configuration']];

function stopLive() {
  state.timers.forEach(clearInterval); state.timers = [];
  state.streams.forEach((x) => x.close()); state.streams = [];
}

function renderLogin() {
  stopLive();
  const err = h('p', { class: 'problems', role: 'alert' });
  const form = h('form', { class: 'form', onsubmit: async (e) => {
    e.preventDefault(); err.textContent = '';
    try { state.me = await api.req('POST', '/api/v1/auth/login', { username: val(form, 'username'), password: $('[name=password]', form).value }); await boot(); }
    catch (x) { err.textContent = x.message; }
  } },
  field('Username', inp('username', '', { autocomplete: 'username', required: true })),
  field('Password', h('input', { type: 'password', name: 'password', autocomplete: 'current-password', required: true })),
  err, h('button', { class: 'btn btn-blue', type: 'submit' }, 'Sign in'));
  $('#app').replaceChildren(h('div', { class: 'login' }, h('div', { class: 'ribbon' }),
    h('div', { class: 'login-card' },
      h('div', { class: 'login-brand' }, h('img', { src: '/assets/hyperion.svg', alt: 'Hyperion' }), h('p', null, 'IMS core by Lodestar Networks: VoLTE, VoNR and Wi-Fi calling')),
      h('div', { class: 'login-body' }, h('h2', { style: 'margin-bottom:16px' }, 'Sign in'), form))));
  setTimeout(() => $('[name=username]')?.focus(), 20);
}

function renderShell() {
  const nav = h('nav', { class: 'primary-nav', 'aria-label': 'Primary' }, NAV.filter(([id]) => id !== 'operations' || operationsRead()).map(([id, label]) => h('a', { href: '#/' + id, 'data-route': id }, label)));
  $('#app').replaceChildren(
    h('header', { class: 'site-header' }, h('div', { class: 'shell header-row' },
      h('a', { class: 'brand', href: '#/overview' }, h('img', { src: '/assets/hyperion.svg', alt: 'Hyperion IMS' }),
        h('span', { class: 'brand-product' }, h('strong', null, 'IMS'), h('span', null, 'by Lodestar Networks'))),
      h('button', { class: 'menu-toggle', type: 'button', 'aria-label': 'Menu', onclick: () => nav.classList.toggle('open') }, icon('menu'), 'Menu'),
      nav,
      h('div', { class: 'nav-account' }, h('span', { id: 'nodepick' }), h('span', { class: 'who' }, h('b', null, state.me.name)), h('button', { type: 'button', onclick: logout }, 'Sign out')))),
    h('div', { class: 'contact-bar' }, h('div', { class: 'shell contact-row', id: 'statusbar' })),
    h('div', { id: 'page' }),
    h('footer', { class: 'site-footer' }, h('div', { class: 'shell' },
      h('div', { class: 'footer-grid' },
        h('div', null, h('img', { src: '/assets/logo.png', alt: 'Lodestar Networks' }), h('p', null, 'Hyperion IMS is the Lodestar Networks IMS core: P-CSCF, I-CSCF and S-CSCF in one Go binary, configured from this console.')),
        h('div', null, h('strong', null, 'Operations'), h('a', { href: '/metrics' }, 'Prometheus metrics'), h('a', { href: '/readyz' }, 'Readiness probe'), h('a', { href: '#/trace' }, 'Live SIP trace')),
        h('div', null, h('strong', null, 'Standards'), h('span', null, 'TS 24.229, 29.228/229 Cx, 29.214 Rx, 32.299 Ro'), h('br'), h('span', null, 'TS 33.203 IPsec, RFC 3261, 3680, 6026, 7118'))),
      h('div', { class: 'footer-meta' }, h('span', null, '© 2026 Lodestar Networks Ltd'), h('span', { id: 'footer-version' }, ''))))
  );
  updateStatusBar();
  updateNodePicker();
}

// The node picker: in a cluster, any node is managed from this console.
function chooseNode(name) {
  state.node = name || '';
  try { sessionStorage.setItem('hims.node', state.node); } catch { /* storage unavailable */ }
  state.cfg = null;
  updateNodePicker(); route();
}
function updateNodePicker() {
  const box = $('#nodepick'); if (!box) return;
  const st = state.cluster?.status;
  if (!state.cluster?.enabled || !st) { box.replaceChildren(); return; }
  if (state.node && !st.members.some((m) => m.name === state.node)) state.node = '';
  const picker = sel('node', state.node || st.node, st.members.map((m) => [m.self ? '' : m.name, `${m.name} · ${m.site}${m.self ? ' (this node)' : m.state !== 'alive' ? ' (' + m.state + ')' : ''}`]),
    { 'aria-label': 'Node to manage', style: 'max-width:220px;margin-right:8px', onchange: (e) => chooseNode(e.target.value) });
  picker.value = state.node || '';
  box.replaceChildren(picker);
}

async function updateStatusBar() {
  try {
    const o = await api.get('/api/v1/overview');
    const bar = $('#statusbar'); if (!bar) return;
    const f = o.functions;
    bar.replaceChildren(
      pill(`${o.node.name || 'node'} · ${o.domain}`),
      ...['pcscf', 'icscf', 'scscf'].map((k) => pill(k.toUpperCase().replace('CSCF', '-CSCF'), f[k].enabled ? 'ok' : '')),
      pill(`Diameter ${o.diameter.open}/${o.diameter.peers} open`, o.diameter.open === o.diameter.peers ? 'ok' : 'warn'),
      pill(`${fmt.n(o.calls.live)} calls in progress`, o.calls.live ? 'info' : ''));
    const fv = $('#footer-version'); if (fv) fv.textContent = `Hyperion IMS ${o.version}, up ${fmt.dur(o.uptime_seconds)}`;
  } catch { /* best effort */ }
}

async function logout() { await api.post('/api/v1/auth/logout').catch(() => {}); state.me = null; renderLogin(); }

const PAGES = {};
async function route() {
  if (!state.me) return;
  stopLive();
  updateStatusBar(); every(15000, updateStatusBar);
  const [name = 'overview', ...args] = location.hash.replace(/^#\/?/, '').split('?')[0].split('/').map(decodeURIComponent);
  $$('.primary-nav a').forEach((a) => a.setAttribute('aria-current', a.dataset.route === name ? 'page' : 'false'));
  $('.primary-nav')?.classList.remove('open');
  const page = $('#page');
  const fn = PAGES[name] || PAGES.overview;
  try {
    // Number lookup and node maintenance require no configuration access.
    if (fn !== PAGES.operations && fn !== PAGES.cluster) await loadCfg();
    await fn(page, ...args);
  }
  catch (e) { page.replaceChildren(phead({ eyebrow: 'Error', title: 'Something went wrong' }), h('main', null, h('div', { class: 'shell' }, card(null, h('p', null, e.message))))); }
}
window.addEventListener('hashchange', () => { route(); window.scrollTo(0, 0); });

async function boot() {
  try { state.me = state.me || await api.get('/api/v1/auth/me'); } catch { renderLogin(); return; }
  state.system = await api.get('/api/v1/system');
  state.cluster = await api.get('/api/v1/cluster').catch(() => null);
  renderShell();
  route();
}

// ---------------------------------------------------------------- number lookup
function operationsAdmin() {
  const me = state.me;
  return me?.role === 'admin' || (me?.role === 'key' && Array.isArray(me.scopes) && me.scopes.includes('admin'));
}
function operationsRead() {
  return operationsAdmin() || (state.me?.role === 'key' && Array.isArray(state.me.scopes) && state.me.scopes.includes('read'));
}

function lookupNumber(raw) {
  // Mirror the endpoint's UK trunk prefix and reject partial identities.
  const text = raw.replaceAll(' ', '').replace(/^(\+44|0044|44)\(0\)/, '$1');
  if (raw.length > 48 || !/^\+?(?:\d|\(\d+\))+(?:-(?:\d|\(\d+\))+)*$/.test(text)) return null;
  const value = text.replace(/[()-]/g, '');
  const full = value.startsWith('00') ? '+' + value.slice(2) : value.startsWith('0') ? '+44' + value.slice(1) :
    value.startsWith('+') ? value : '+' + value;
  if (!/^\+[1-9]\d{7,14}$/.test(full) || (full.startsWith('+44') && !/^\+44[1-9]\d{8,9}$/.test(full))) return null;
  return full;
}

function opsTime(at) {
  if (typeof at !== 'string' || at.startsWith('0001') || !Number.isFinite(Date.parse(at))) return 'Time unavailable';
  const text = new Date(at).toLocaleString('en-GB', { dateStyle: 'medium', timeStyle: 'medium', timeZone: 'UTC' });
  return h('time', { datetime: at }, text + ' UTC');
}

// Only the latest call comes with a path. Use the server's explicit match,
// never a nearby registration, timestamp or the order of the legs, as proof
// that the records describe the same attempt. A response can travel back
// through several servers, so a matching leg is a place to check.
function opsFailureGuide(fault, call) {
  const code = fault.code;
  if (fault.latest !== true || call?.state !== 'failed' || !Number.isInteger(code) || code !== call.code) return;
  if (fault.step === 'charging') {
    if (call.charging === 'refused' && (code === 402 || code === 403)) {
      return ['The charging service declined the credit request.', 'Check the recorded reason for refusal before retrying.'];
    }
    if (call.charging === 'unavailable' && code === 503) {
      return ['The charging service was unavailable at setup.', 'Check the charging service connection and any unanswered credit requests.'];
    }
  }
  if (fault.step === 'media negotiation' && [415, 488, 606].includes(code) && call.policy === 'rejected') {
    return ['The voice reservation was also refused.', 'Check the policy decision and compare the requested audio settings with those allowed for this line.'];
  }
  if (fault.step !== 'signalling') return;
  const seen = (fn, leg) => Array.isArray(call.path) && call.path.some(p =>
    p?.function === fn && p.leg === leg && p.state === 'failed' && p.code === code);
  if ([408, 502, 503, 504].includes(code) && seen('scscf', 'exit')) {
    return ['The outgoing carrier leg recorded the same response.', 'Check the outbound route and compare the local send and reply times with the carrier records.'];
  }
  if (code === 408 && seen('pcscf', 'term')) {
    return ['The access edge serving the called phone recorded a timeout.', 'Check whether the phone was reachable at the time and whether the edge received a reply.'];
  }
  switch (code) {
    case 401:
    case 407:
      return ['Authentication was requested.', 'Look for an authenticated retry and its result before treating this as a login failure.'];
    case 482:
    case 483:
      return [code === 482 ? 'A routing loop was reported.' : 'The response reports too many hops.',
        'Check the route and forwarding rules for a repeated destination.'];
    case 484:
      return ['The response reports an incomplete destination address.', 'Check the country code and prefix changes on the selected route.'];
    case 513:
      return ['The request was reported as too large.', 'Check the message size and transport used on the next hop.'];
    case 580:
      return ['A required condition for connecting the call was not met.', 'Compare the media requirements at both ends and check the voice reservation at setup.'];
  }
}

function opsFault(fault, main, call) {
  const stage = typeof fault.step === 'string' ? fault.step.replaceAll('_', ' ') : '';
  const title = main ? 'Last failed call' : stage || 'Observation';
  const summary = typeof fault.summary === 'string' && fault.summary;
  const guide = main && opsFailureGuide(fault, call);
  const action = guide ? guide[1] : typeof fault.action === 'string' && fault.action;
  return h(main ? 'section' : 'li', { class: main ? 'card flat ops-block ops-diagnosis bad' : 'warn' },
    h('div', { class: 'ops-context' }, h('span', { class: 'kicker' }, title),
      main && stage && pill(stage, 'warn'),
      Number.isInteger(fault.code) && fault.code > 0 && pill('SIP ' + fault.code, main ? 'bad' : 'warn'),
      h('span', { class: 'muted small' }, opsTime(fault.at))),
    h(main ? 'h2' : 'b', null, summary || 'No cause recorded'),
    guide && h('p', null, guide[0]),
    main && fault.latest === false && h('p', { class: 'muted small' }, 'This failure belongs to an earlier call.'),
    action && h('p', { class: main ? 'ops-next' : 'muted' }, main && h('b', null, 'Next check'), action));
}

function opsRegistration(reg) {
  const source = { local: 'Local records', replica: 'Replicated records', mixed: 'Local and replicated records' };
  const known = ['registered', 'not_registered'].includes(reg.state);
  const label = reg.state === 'registered' ? pill('Registered', 'ok') :
    reg.state === 'not_registered' ? pill('No current registration', 'warn') : pill('Registration unknown');
  return h('section', { class: 'card flat ops-block ops-registration' }, h('h3', null, 'Current registration'), label,
    kv([['Serving node', reg.node || 'Unknown'], ['Serving site', reg.site || 'Unknown'],
      ['Contacts', known && Number.isInteger(reg.contacts) && reg.contacts >= 0 ? fmt.n(reg.contacts) : 'Unknown'],
      ['Source', Object.hasOwn(source, reg.source) ? source[reg.source] : 'Unknown']]),
    reg.state !== 'registered' && h('p', { class: 'explain' }, known ?
      'Check the last registration and contact expiry on the serving node.' :
      'Check the registrar and replication status before retrying.'));
}

function opsLegLabel(p) {
  const place = { pcscf: 'Access edge', scscf: 'Core', tas: 'Services', accounts: 'SIP accounts' };
  const side = { orig: 'caller', term: 'phone called', exit: 'on the way to the carrier', inbound: 'from the carrier', vm: 'to voicemail', as: 'to a service' };
  const name = (labels, key, other) => typeof key === 'string' && Object.hasOwn(labels, key) ? labels[key] : other;
  return name(place, p.function, 'Server') + ', ' + name(side, p.leg, 'other part');
}

function opsNodeName(name) {
  return typeof name === 'string' && name.length <= 96 && !/[\r\n\0]/.test(name) && name.trim() ? name : 'Server unknown';
}

function opsLegHeading(part, leg) {
  return h('th', { scope: 'row' }, h('b', null, 'Leg ' + leg), h('span', null, opsNodeName(part.node)),
    h('span', { class: 'muted' }, opsLegLabel(part)), part.taken_over === true && h('span', null, 'Taken over'));
}

// Keep the path numbering even when only some legs report media.
function opsPath(parts) {
  if (!parts.length) return null;
  const audio = { two_way: ['Packets both ways', 'ok'], one_way: ['Packets one way', 'warn'], no_packets: ['No packets', 'warn'] };
  return h('div', { class: 'ops-path' }, h('h4', null, 'Path through the servers'),
    parts.length === 24 && h('p', { class: 'small muted' }, 'This view shows at most 24 call legs.'),
    h('ul', { class: 'ops-steps' }, parts.map(({ part: p, leg, readings }) => {
      const stateOnly = p.media && p.media.from_caller === undefined && p.media.from_callee === undefined;
      const heard = (readings || stateOnly) && typeof p.media.state === 'string' && Object.hasOwn(audio, p.media.state) && audio[p.media.state];
      const details = opsMediaDetails(readings);
      return h('li', { class: p.state === 'failed' ? 'bad' : p.state === 'answered' || p.state === 'ended' ? 'ok' : '' },
        h('div', { class: 'ops-context' }, h('span', { class: 'small muted' }, 'Leg ' + leg), h('b', null, opsLegLabel(p)),
          statePill(p.state), Number.isInteger(p.code) && p.code > 0 && pill('SIP ' + p.code),
          p.taken_over === true && pill('Taken over', 'info'), heard && pill(heard[0], heard[1])),
        h('p', { class: 'muted' }, opsNodeName(p.node), p.site ? ', ' + p.site : ''),
        details && h('details', null, h('summary', null, 'Relay measurements'), details));
    })));
}

const packetCount = (n) => Number.isSafeInteger(n) && n >= 0;

// A gap needs two arrivals. Accept the same nanosecond to duration range
// as the relay and never round a small positive interval down to zero.
function rtpGap(packets, ms) {
  if (!packetCount(packets) || packets < 2 || !Number.isFinite(ms) || ms < 0.000001 || ms > 9223372036854.775) return null;
  return ms < 0.001 ? '<0.001 ms' : fmt.n(ms) + ' ms';
}

function rtpGapNote() {
  return h('p', { class: 'muted small' },
    'The relay measures intervals between incoming audio packets, including normal spacing. Silence suppression can lengthen gaps. ' +
    'Negotiated hold, kernel forwarding, source changes or failover can interrupt measurement. A gap alone cannot tell you what either party heard.');
}

function opsMediaReadings(media) {
  if (!media) return null;
  const counts = [media.from_caller, media.from_callee];
  const measured = counts.every(packetCount);
  const expected = !measured ? null : counts.every((n) => n > 0) ? 'two_way' : counts.some((n) => n > 0) ? 'one_way' : 'no_packets';
  if (!measured || media.state !== expected) return null;
  const gaps = [media.max_gap_from_caller_ms, media.max_gap_from_callee_ms];
  const lost = [media.lost_from_caller, media.lost_from_callee];
  return counts.map((packets, i) => {
    const gap = rtpGap(packets, gaps[i]);
    const loss = packets > 0 && packetCount(lost[i]) && (lost[i] > 0 || gap) ? lost[i] : null;
    return { packets, gap, ms: gap ? gaps[i] : null, loss };
  });
}

const opsSenders = ['From caller', 'From callee'];

function opsMediaDetails(readings) {
  if (!readings) return null;
  return h('div', null,
    h('div', { class: 'ops-counts' }, readings.map(({ packets, gap, loss }, i) =>
      h('div', null, h('span', null, opsSenders[i]), h('strong', null, fmt.n(packets)), packets === 1 ? ' packet' : ' packets',
        gap && h('span', null, 'Max RTP gap ' + gap),
        loss !== null && h('span', null, 'Estimated missing packets ' + fmt.n(loss))))),
    readings.some((r) => r.gap) && rtpGapNote());
}

// These are independent snapshots. Compare each sender with itself, never
// add apparent losses or assume that two relays sampled the same interval.
function opsDirectionCheck(rows, i) {
  const values = rows.map(({ leg, readings }) => ({ leg, ...readings[i] }));
  const empty = values.filter((v) => v.packets === 0);
  if (empty.length) {
    if (empty.length === values.length) return 'No packets seen. Check the sender, negotiated ports and media route.';
    const where = empty.length === 1 ? 'leg ' + empty[0].leg : empty.length + ' legs';
    return 'No packets on ' + where + '. Match the observation times and check the media route.';
  }
  // Only single out a leg if at least two values were recorded and a
  // unique maximum exists. A lone sample or a tie cannot rank the legs.
  const peak = (key) => {
    const known = values.filter((v) => v[key] !== null).sort((a, b) => b[key] - a[key]);
    if (known.length < 2 || known[0][key] === known[1][key]) return null;
    if (key === 'ms' && known[0].gap === known[1].gap) return null;
    return known[0].leg;
  };
  const loss = peak('loss'), gap = peak('ms');
  if (values.some((v) => v.loss > 0)) {
    return (loss ? 'Highest loss estimate on leg ' + loss + '.' : 'Estimated packet loss.') +
      (gap && gap !== loss ? ' Longest gap on leg ' + gap + '.' : '') +
      ' Check the RTP sequence and late arrivals.';
  }
  if (values.some((v) => v.gap)) {
    return (gap ? 'Longest gap on leg ' + gap + '. ' : '') + 'Check packet spacing, pauses and relay scheduling.';
  }
  return 'Packet counts only. Check whether the relays sampled audio timing.';
}

function opsContinuity(parts, selected, incomplete) {
  // The selected summary repeats a path leg. Older reports can contain
  // that summary alone, with no reliable way to assign it to a node.
  const relays = parts.filter(({ part }) => part.media != null);
  const measured = relays.filter((row) => row.readings);
  if (!measured.length && !selected) return null;
  const rows = measured.length ? measured : [{ readings: selected }];
  const cell = (r) => {
    if (!r) return h('td', { class: 'muted' }, 'Unknown');
    if (!r.packets) return h('td', { class: 'ops-attention' }, '0 packets');
    return h('td', null,
      h('b', null, r.gap ? r.gap + ' gap' : 'Gap unknown'),
      h('span', { class: r.loss > 0 ? 'ops-attention' : '' }, r.loss === null ? 'Loss unknown' : fmt.n(r.loss) + ' missing'),
      h('span', { class: 'muted' }, fmt.n(r.packets) + (r.packets === 1 ? ' packet' : ' packets')));
  };
  const compare = relays.length > 1 && measured.length > 0;
  const checks = opsSenders.map((_, i) => opsDirectionCheck(rows, i));
  return h('section', { class: 'ops-path ops-continuity', 'aria-label': 'Audio continuity' },
    h('h4', null, 'Audio continuity'),
    incomplete && h('p', { class: 'small' }, 'Some servers did not answer. Only the available records are shown.'),
    parts.some(({ part }) => part.taken_over === true) &&
      h('p', { class: 'small' }, 'A takeover can reset sampling. Check both owners for a break during the switch.'),
    compare && h('table', { class: 'ops-compare', 'aria-label': 'Incoming packets by relay and sender' },
      h('thead', null, h('tr', null, ['Relay leg', ...opsSenders].map((label) => h('th', { scope: 'col' }, label)))),
      h('tbody', null, relays.map(({ part, leg, readings }) => h('tr', null,
        opsLegHeading(part, leg),
        cell(readings?.[0]), cell(readings?.[1]))))),
    compare ? h('p', { class: 'muted small' }, 'Gaps are maximum intervals. Missing packets are estimates. Match streams and time windows before comparing legs. Never add the losses.') :
      h('p', { class: 'muted small' }, measured.length ? 'Only leg ' + measured[0].leg + ' supplied usable counts.' : 'Only the selected relay has usable counts.'),
    checks[0] === checks[1] ? h('p', { class: 'ops-next' }, h('b', null, 'Both directions'), checks[0]) :
      h('div', { class: 'ops-checks' }, opsSenders.map((sender, i) =>
        h('p', null, h('b', null, sender), checks[i]))));
}

// Keep decisions on the path leg that supplied them. A summary for the
// whole call cannot fill in missing stages or confirm another leg's usage.
function opsServiceEvidence(parts, incomplete) {
  const policy = { authorised: 'Authorised', rejected: 'Rejected', error: 'Error', released: 'Release recorded',
    pending: 'Pending when recorded', unknown: 'Unknown' };
  const usage = { acknowledged: 'Acknowledged', rejected: 'Rejected', unanswered: 'Unanswered', unknown: 'Unknown' };
  const known = (labels, value) => typeof value === 'string' && Object.hasOwn(labels, value) ? labels[value] : null;
  const entry = (name, result, attention) => h('div', null, h('b', null, name),
    h('span', { class: attention ? 'ops-attention' : '' }, result));
  const cell = (items) => items.length ? h('td', null, items) : h('td', { class: 'muted' }, 'No record');
  const rows = [];
  let edge = false, core = false, grant = false, acknowledged = false, outstanding = false;
  for (const { part: p, leg } of parts) {
    const closed = p.state === 'ended' || p.state === 'failed';
    const setup = [], later = [];
    if (p.function === 'pcscf' && (p.leg === 'orig' || p.leg === 'term')) {
      const initial = known(policy, p.policy_initial), update = known(policy, p.policy_update);
      if (!initial && !update) continue;
      edge = true;
      const decision = (title, value, result, superseded) => {
        if (value === 'pending' && closed) result = 'Pending at close';
        if (value === 'pending' && superseded) result = 'Pending at setup';
        return entry(title, result, ['pending', 'error', 'rejected'].includes(value));
      };
      if (initial) setup.push(decision('Policy', p.policy_initial, initial, update));
      if (update) later.push(decision('Policy update', p.policy_update, update));
    } else if (p.function === 'scscf' && p.leg === 'orig') {
      const granted = p.credit_initial === 'granted';
      const refusal = known({ refused: 'Refused', unavailable: 'Unavailable' }, p.credit_end);
      if (granted && refusal) continue;
      if (closed && refusal) setup.push(entry('Credit', refusal, true));
      if (granted) setup.push(entry('Credit', 'Granted'));
      if (closed && p.credit_end === 'cut_off') later.push(entry('Credit', 'Cut off', true));
      if (granted && closed) {
        const final = known(usage, p.usage_final);
        if (final) later.push(entry('Final usage', final, ['rejected', 'unanswered'].includes(p.usage_final)));
        if (p.usage_final === 'acknowledged') acknowledged = true;
        if (final && p.usage_outstanding === true) {
          outstanding = true;
          later.push(entry('Earlier usage', 'Unconfirmed at close', true));
        }
      }
      if (!setup.length && !later.length) continue;
      grant ||= granted;
      core = true;
    } else continue;
    rows.push(h('tr', null, opsLegHeading(p, leg), cell(setup), cell(later)));
  }
  if (!rows.length) return null;
  return h('section', { class: 'ops-path ops-services', 'aria-label': 'Policy and charging by leg' },
    h('h4', null, 'Policy and charging by leg'),
    incomplete && h('p', { class: 'small' }, 'Some servers did not answer. Only the available records are shown.'),
    h('table', { class: 'ops-compare', 'aria-label': 'Service evidence by call leg' },
      h('thead', null, h('tr', null, ['Call leg', 'At setup', 'Later records'].map(label => h('th', { scope: 'col' }, label)))),
      h('tbody', null, rows)),
    h('div', { class: 'ops-checks' },
      edge && h('p', null, h('b', null, 'Policy check'),
        'Verify radio bearer activation and bandwidth separately with the access network.'),
      core && h('p', null, h('b', null, 'Charging check'),
        acknowledged && 'An acknowledgement covers the final report only. ',
        outstanding ? 'Reconcile earlier usage and the billed amount with the provider.' :
          grant ? 'Verify the final usage response and billed amount with the provider.' :
            'Review the credit request and reply with the charging service.')));
}

function opsCall(call, incomplete) {
  const parts = Array.isArray(call.path) ? call.path.slice(0, 24).map((part, i) =>
    part && typeof part === 'object' && !Array.isArray(part) ?
      { part, leg: i + 1, readings: opsMediaReadings(part.media) } : null).filter(Boolean) : [];
  const services = opsServiceEvidence(parts, incomplete);
  const closed = call.state === 'ended' || call.state === 'failed';
  const policy = {
    authorised: ['Authorised', 'ok', 'Policy control granted the request. Check the access network for bearer activation.'],
    rejected: ['Rejected', 'bad', 'Review the policy response and subscriber entitlement.'],
    pending: closed ? ['Pending at close', 'warn', 'Check the policy exchange for this attempt.'] :
      ['Pending', 'warn', 'Check for a delayed response from policy control.'],
    error: ['Error', 'bad', 'Check connectivity to policy control and recent timeouts.'],
    released: ['Release recorded', 'info', 'Check the policy decision at setup.'],
  };
  const charging = {
    initial_grant: ['Initial grant', 'info', 'Confirm final settlement against the provider receipt.'],
    refused: ['Refused', 'bad', 'Check the charging response before retrying.'],
    unavailable: ['Unavailable', 'bad', 'Check the charging service and outstanding requests.'],
    cut_off: ['Cut off', 'warn', 'Review the last grant and any failed renewal.'],
  };
  const step = (title, [label, tone, note], extra) => h('li', { class: tone },
    h('div', { class: 'ops-context' }, h('b', null, title), pill(label, tone)), extra, h('p', { class: 'muted' }, note));
  const evidence = (labels, value, fallback) => typeof value === 'string' && Object.hasOwn(labels, value) ?
    labels[value] : ['Unknown', '', fallback];
  const media = call.media || {};
  const selected = opsMediaReadings(media);
  const observed = opsMediaDetails(selected);
  const audio = {
    two_way: ['Packets both ways', 'ok', 'The relay saw traffic from both parties. Speech quality is unverified.'],
    one_way: ['One direction only', 'warn', 'Check the missing sender, negotiated address and return path.'],
    no_packets: ['No packets', 'warn', 'Check the negotiated ports, relay allocation and firewall.'],
  };
  return h('section', { class: 'card flat ops-block' },
    h('div', { class: 'ops-context' }, h('h3', null, 'Latest call'), statePill(call.state),
      Number.isInteger(call.code) && call.code > 0 && pill('SIP ' + call.code)),
    h('p', { class: 'muted small' }, 'Started ', opsTime(call.at)),
    h('ul', { class: 'ops-steps' },
      step('Voice reservation', evidence(policy, call.policy, 'No policy result available for this call.')),
      step('Audio at the relay', evidence(audio, observed ? media.state : '', 'No reliable packet counts available.'), observed),
      step('Charging', evidence(charging, call.charging, 'No charging outcome available.'))),
    services,
    opsContinuity(parts, selected, incomplete),
    opsPath(parts));
}

function opsChange(r) {
  const change = r.change || {};
  const failed = change.state === 'near_failure';
  const reference = failed ? r.last_failure : r.last_call;
  const seconds = (Date.parse(reference?.at) - Date.parse(change.at)) / 1000;
  const near = (failed || change.state === 'near_call') && Number.isSafeInteger(change.id) &&
    change.id > 0 && seconds >= 0 && seconds <= 15 * 60;
  // Display a comparison only for a verified adjacent pair on the selected
  // member. Older servers send the save time alone. Never print unknown keys.
  const labels = new Map([
    ['accounts', 'SIP accounts'], ['admission', 'Admission'], ['cluster', 'Cluster'], ['diameter', 'Diameter'],
    ['hosts', 'Host names'], ['icscf', 'I-CSCF'], ['ims', 'IMS'], ['listeners', 'Listeners'], ['media', 'Media'],
    ['overload', 'Overload'], ['pcscf', 'P-CSCF'], ['performance', 'Performance'], ['routing', 'Routing'],
    ['scscf', 'S-CSCF'], ['sip_guard', 'SIP guard'], ['sms', 'SMS'], ['tas', 'Subscriber services'],
    ['timers', 'Timers'], ['turn', 'TURN'],
  ]);
  const sections = change.sections;
  const compared = near && change.id > 1 && change.previous_id === change.id - 1 &&
    Array.isArray(sections) && sections.length <= labels.size && sections.every((key) => labels.has(key)) &&
    new Set(sections).size === sections.length;
  return h('section', { class: 'card flat ops-block' }, h('h3', null, 'Configuration history'),
    near && h('div', { class: 'ops-context' },
      pill('Version ' + change.id, 'info'), h('span', { class: 'small' }, opsTime(change.at))),
    h('p', null, near ? 'A version was saved on ' + (r.node || 'the selected server') + ' ' +
      (seconds < 1 ? 'within a second of ' : fmt.dur(seconds) + ' before ') + (failed ? 'the failure.' : 'call setup.') :
      change.state === 'none' ? 'No new version found in the preceding 15 minutes.' : 'No configuration evidence available.'),
    near && failed && change.during_attempt === true &&
      h('p', { class: 'warn' }, 'This attempt had already started when the version was saved.'),
    compared && h('div', null, h('b', null, 'Changes from version ' + change.previous_id + ' to ' + change.id),
      sections.length ? h('div', { class: 'ops-context' }, sections.map((key) => pill(labels.get(key), 'info'))) :
        h('p', null, 'No visible differences in the call settings compared.')),
    near && !compared && h('p', null, 'A comparison with the previous version is unavailable.'),
    near && h('p', { class: 'muted small' }, 'Check the affected call path and timing before attributing a cause.'),
    h('div', null, h('a', { href: '#/config/history' }, 'Review versions')));
}

function operationsResult(r) {
  if (!r?.registration || !Array.isArray(r.faults) || !Array.isArray(r.limits)) throw new Error('Incomplete lookup');
  const failure = r.last_failure;
  const related = r.faults.filter((f) => f && f.step !== 'configuration' && (!failure ||
    ['at', 'step', 'summary', 'action', 'code'].some((key) => f[key] !== failure[key])));
  const limits = r.limits.filter((line) => typeof line === 'string' && line);
  // A cluster's servers are all asked for their part of the calls.
  const asked = Number.isInteger(r.servers?.asked) && Number.isInteger(r.servers?.answered) ? r.servers : null;
  return h('div', { class: 'ops-result' },
    h('div', { class: 'ops-context' }, h('h2', null, asked ? 'Evidence from ' + fmt.n(asked.answered) + ' of ' + fmt.n(asked.asked) + ' servers' : 'Evidence on this node'),
      asked && asked.answered < asked.asked && pill('Incomplete', 'warn'),
      pill(r.node || 'Node unknown', 'info'), h('span', null, r.site || 'Site unknown'),
      h('span', { class: 'muted small' }, opsTime(r.at))),
    h('div', { class: 'ops-columns' },
      h('div', { class: 'ops-side' },
        failure ? opsFault(failure, true, r.last_call) : h('section', { class: 'card flat ops-block ops-diagnosis' },
          h('h3', null, 'Last failed call'), h('p', null, 'No matching failure in the records available here.')),
        r.last_call ? opsCall(r.last_call, asked && asked.answered < asked.asked) : h('section', { class: 'card flat ops-block' },
          h('h3', null, 'Latest call'), h('p', null, asked ? 'No matching call in the records of the servers that answered. Check the retention window.' :
            'No matching call available on this node. Check the serving node and retention window.')),
        related.length > 0 && h('section', { class: 'card flat ops-block' }, h('h3', null, 'Related observations'),
          h('ul', { class: 'ops-steps' }, related.map((f) => opsFault(f, false))))),
      h('div', { class: 'ops-side' }, opsRegistration(r.registration),
        operationsAdmin() && r.change?.state !== 'restricted' && opsChange(r),
        limits.length > 0 && h('aside', { class: 'callout info' }, h('b', null, 'Evidence limits'),
          h('ul', null, limits.map((line) => h('li', null, line)))))));
}

PAGES.operations = (page) => {
  const heading = phead({ eyebrow: 'Operations', title: 'Number lookup',
    lead: 'Check registration, the latest call and the last failure, as every server recorded them.',
    actions: operationsAdmin() && h('a', { class: 'btn btn-ghost', href: '#/routing/test' }, 'Simulate a route') });
  heading.className += ' ops-header';
  if (!operationsRead()) {
    page.replaceChildren(heading, h('main', null, h('div', { class: 'shell', role: 'alert' }, 'This account cannot look up numbers.')));
    return;
  }
  const me = state.me, node = state.node;
  const input = h('input', { type: 'tel', maxlength: 48, required: true, autocomplete: 'off', spellcheck: 'false',
    placeholder: '+44 7700 900123', 'aria-describedby': 'ops-help' });
  const submit = h('button', { type: 'submit', class: 'btn btn-blue' }, 'Look up number');
  const hint = 'Enter a UK or international number. This check sends no calls or messages.';
  const status = h('p', { id: 'ops-help', class: 'muted', role: 'status', 'aria-live': 'polite' }, hint);
  const out = h('section', { class: 'ops-result', 'aria-label': 'Number lookup results' });
  let serial = 0;
  const current = () => me === state.me && state.node === node && operationsRead() && input.isConnected;
  const reset = () => {
    serial++;
    submit.disabled = false;
    input.removeAttribute('aria-invalid');
    out.replaceChildren();
    out.setAttribute('aria-busy', 'false');
    status.textContent = hint;
    status.setAttribute('role', 'status');
  };
  const error = (text) => {
    status.setAttribute('role', 'alert');
    status.textContent = text;
  };
  // No URL parameter, storage, clipboard or background polling for this number.
  // A changed input, node, page or session also invalidates a pending result.
  const lookup = async (e) => {
    e.preventDefault();
    if (!current() || submit.disabled) return;
    reset();
    const token = serial, number = lookupNumber(input.value);
    if (!number) {
      error('Enter a UK number or a full international number with its country code.');
      input.setAttribute('aria-invalid', 'true');
      input.focus();
      return;
    }
    submit.disabled = true;
    out.setAttribute('aria-busy', 'true');
    status.textContent = 'Checking the records…';
    try {
      const result = await api.post('/api/v1/operations/lookup', { number });
      if (token !== serial || !current()) return;
      out.replaceChildren(operationsResult(result));
      status.textContent = 'Lookup complete. Results are a snapshot.';
    } catch (err) {
      if (token !== serial || !current()) return;
      // A proxy error can reflect request data. Keep it out of the page.
      error(({ 400: 'Check the number and country code.', 403: 'This account cannot look up numbers.',
        429: 'Too many requests. Wait before trying again.' })[err.status] ||
        'Lookup unavailable. Check the selected node and try again.');
    } finally {
      if (token === serial) {
        submit.disabled = false;
        out.setAttribute('aria-busy', 'false');
      }
    }
  };
  input.addEventListener('input', reset);
  const form = h('form', { class: 'ops-query', autocomplete: 'off', onsubmit: lookup },
    field('Telephone number', input), submit,
    btn('Clear', 'btn-ghost', () => { input.value = ''; reset(); input.focus(); }));
  page.replaceChildren(heading, h('main', null, h('div', { class: 'shell ops' },
    h('div', { class: 'card ops-search' }, form, status), out)));
};

// ---------------------------------------------------------------- overview
const SERIES = [['reg.register', 'Registrations', '#168eb3'], ['call.answered', 'Answered calls', '#5a9f2e'], ['call.failed', 'Failed or unanswered calls', '#b4233a'],
  ['sip.rx', 'SIP messages received', '#0c768d'], ['auth.fail', 'Authentication failures', '#8f6416'], ['reg.expire', 'Registrations expired', '#12665a']];

// gettingStarted lists what works and what to do next, until everything does.
function gettingStarted(items) {
  const open = items.filter((c) => c.status !== 'ok');
  if (!open.length) return null;
  const tone = { ok: 'ok', warn: 'warn', fail: 'bad', todo: 'info' };
  const word = { ok: 'Done', warn: 'Check', fail: 'Fix', todo: 'Next' };
  return h('div', { class: 'section' }, h('div', { class: 'card getting-started' },
    h('h3', null, 'Getting started'),
    h('p', { class: 'muted small' }, `${items.length - open.length} of ${items.length} done. Each step says what to do; this list disappears once everything works.`),
    h('ul', { class: 'checklist' }, items.map((c) => h('li', { class: 'check-' + c.status },
      pill(word[c.status] || c.status, tone[c.status] || 'info'),
      h('div', null, h('b', null, c.title), h('div', { class: 'small' }, c.detail), c.status !== 'ok' && c.hint && h('div', { class: 'small muted' }, c.hint)))))));
}

PAGES.overview = async (page) => {
  const draw = async () => {
    const [o, checks] = await Promise.all([api.get('/api/v1/overview'), api.get('/api/v1/checks').catch(() => ({ items: [] }))]);
    const f = o.functions;
    const kpi = (label, value, sub) => h('div', { class: 'card' }, h('div', { class: 'card-label' }, label), h('div', { class: 'kpi-value' }, value), sub && h('div', { class: 'kpi-sub' }, sub));
    const total = (k) => (o.series?.[k] || []).reduce((a, b) => a + b, 0);
    const fnCard = (key, badge, name, stats, body) => h('div', { class: 'card fn-card' },
      h('div', { class: 'fn-head' }, h('span', { class: 'fn-badge' + (f[key].enabled ? '' : ' off') }, badge), h('div', null, h('h3', null, name),
        h('div', { class: 'muted small' }, f[key].enabled ? (f[key].origin_host || '') : 'Not running on this node')), h('span', { class: 'spacer' }),
        btn('Settings', 'btn-ghost btn-sm', () => { location.hash = '#/functions/' + key; })),
      f[key].enabled && h('div', { class: 'fn-stats' }, stats.map(([v, l]) => h('div', null, h('b', null, fmt.n(v)), h('span', null, l)))),
      f[key].enabled && h('div', { class: 'mono-list' }, (f[key].listeners || []).map((l) => h('div', null, l))), body);
    page.replaceChildren(
      phead({ ribbon: true, eyebrow: ['Hyperion IMS', o.node.site || o.node.name], title: 'Voice over LTE, 5G and Wi-Fi',
        lead: `IMS core for ${o.domain}. Everything on this console applies to the running network immediately; every change is versioned and can be rolled back.`,
        actions: [operationsRead() && h('a', { href: '#/operations', class: 'btn btn-lime' }, 'Look up a number'),
          btn('Registrations', 'btn-ghost', () => { location.hash = '#/registrations'; }), btn('Live SIP trace', 'btn-ghost', () => { location.hash = '#/trace'; })] }),
      h('main', null, h('div', { class: 'shell' },
        gettingStarted(checks.items || []),
        h('div', { class: 'section grid kpis' },
          kpi('Registered users', fmt.n(f.scscf.registrations ?? 0), `${fmt.n(f.scscf.contacts ?? 0)} contacts at the S-CSCF`),
          kpi('UEs at the P-CSCF', fmt.n(f.pcscf.ues ?? 0), `${fmt.n(f.pcscf.ipsec ?? 0)} protected by IPsec`),
          kpi('Calls in progress', fmt.n(o.calls.live), `${fmt.n(o.calls.answered)} answered`),
          kpi('Diameter peers', `${o.diameter.open}/${o.diameter.peers}`, 'HSS, PCRF and OCS links'),
          kpi('SIP messages', fmt.n(o.transport.rx + o.transport.tx), `${fmt.n(o.transport.parse_errors)} unparseable`),
          kpi('Uptime', fmt.dur(o.uptime_seconds), `version ${o.version}`)),
        h('div', { class: 'section' }, kicker('Functions', 'The call session control functions'),
          h('div', { class: 'grid three' },
            fnCard('pcscf', 'P', 'P-CSCF', [[f.pcscf.ues, 'UEs'], [f.pcscf.ipsec, 'IPsec'], [f.pcscf.active, 'in progress']]),
            fnCard('icscf', 'I', 'I-CSCF', [[f.icscf.active, 'in progress']]),
            fnCard('scscf', 'S', 'S-CSCF', [[f.scscf.registrations, 'registered'], [f.scscf.subscriptions, 'reg subscriptions'], [f.scscf.active, 'in progress']]))),
        h('div', { class: 'section' }, kicker('Traffic', 'Last hour'),
          h('div', { class: 'grid three' }, SERIES.map(([k, label, color]) => h('div', { class: 'card' }, h('div', { class: 'card-label' }, label),
            h('div', { class: 'kpi-value', style: 'font-size:28px' }, fmt.n(total(k))), h('div', { class: 'kpi-sub' }, 'in the last 60 minutes'), spark(o.series?.[k], color))))),
        h('div', { class: 'grid two' },
          card('Trunks', o.trunks?.length ? table([
            { label: 'Trunk', render: (t) => h('div', null, h('b', null, t.name || t.id), h('div', { class: 'muted mono small' }, t.address)) },
            { label: 'State', render: (t) => !t.enabled ? pill('disabled') : t.register ? statePill(t.registered ? 'registered' : 'unregistered') : statePill(t.healthy ? 'up' : 'down') },
            { label: 'Calls', cls: 'num', render: (t) => `${t.active_calls} / ${t.max_calls || '∞'}` }], o.trunks, { onRow: () => { location.hash = '#/routing'; } })
            : h('p', { class: 'muted' }, 'No trunks yet. Add a carrier on the Routing page to reach the PSTN.')),
          card('Recent activity', table([{ label: 'When', render: (e) => fmt.ago(e.time) }, { label: 'Event', render: (e) => h('span', { class: 'mono small' }, e.type) },
            { label: 'What', render: (e) => h('div', null, e.text, e.subject && h('div', { class: 'muted mono small' }, e.subject)) }], o.events, { empty: 'No activity yet.' }))))));
  };
  await draw();
  every(10000, () => draw().catch(() => {}));
};

// ---------------------------------------------------------------- registrations
PAGES.registrations = async (page, tab = 'scscf') => {
  const nav = localNav([['scscf', 'S-CSCF registrations'], ['pcscf', 'P-CSCF UEs']], tab, (t) => { location.hash = '#/registrations/' + t; });
  const search = h('input', { type: 'search', placeholder: 'Search IMPU, IMPI or contact', 'aria-label': 'Search' });
  const out = h('div');
  const load = async () => {
    const q = enc(search.value.trim());
    if (tab === 'pcscf') {
      const r = await api.get('/api/v1/pcscf/ues?q=' + q);
      out.replaceChildren(table([
        { label: 'Identity', render: (u) => h('div', null, h('b', null, publicIdentity(u.impus, u.impus?.[1] || u.impus?.[0] || '')), h('div', { class: 'muted mono small' }, u.impi)) },
        { label: 'Contact', render: (u) => h('span', { class: 'mono small' }, u.contact) },
        { label: 'From', render: (u) => h('span', { class: 'mono small' }, `${u.proto} ${u.source}`) },
        { label: 'Security', render: (u) => u.ipsec ? pill(`IPsec ${u.ipsec.alg}/${u.ipsec.ealg}`, 'ok') : pill('none', 'warn') },
        { label: 'Expires', render: (u) => fmt.until(u.expires) },
        { label: 'QoS', render: (u) => u.rx_session ? pill('Rx', 'ok') : none() },
        { label: 'Agent', render: (u) => h('span', { class: 'small' }, u.user_agent) },
        { label: '', render: (u) => {
          const run = (path) => async (e) => {
            const b = e.currentTarget; b.disabled = true;
            try { const c = await act(() => api.post(path, { contact: u.contact })); toast(c.text, c.ok ? 'ok' : 'err'); } finally { b.disabled = false; }
          };
          return h('div', { class: 'btn-row' },
            btn('Check', 'btn-ghost btn-sm', run('/api/v1/pcscf/ues/check'), { title: 'Ask the handset for an answer (OPTIONS) over the path a call to it takes. The handset does not ring.' }),
            r.policy ? btn('Test bearer', 'btn-ghost btn-sm', run('/api/v1/pcscf/ues/bearer'), { title: 'Ask policy control for a voice bearer to the handset, as a call does, hold it for four seconds and release it. The handset does not ring.' }) : null);
        } }], r.items, { empty: 'No UEs registered through this P-CSCF.' }));
      return;
    }
    const r = await api.get('/api/v1/registrations?q=' + q);
    out.replaceChildren(h('p', { class: 'muted' }, `${fmt.n(r.total)} registration${r.total === 1 ? '' : 's'}`), table([
      { label: 'Public identity', render: (x) => h('div', null, h('b', null, publicIdentity(x.implicit, x.impu)), h('div', { class: 'muted mono small' }, x.impi)) },
      { label: 'State', render: (x) => statePill(x.state) },
      { label: 'Contacts', cls: 'num', key: 'contacts' },
      { label: 'Expires', render: (x) => x.expires ? 'in ' + fmt.dur(x.expires) : none() },
      { label: 'Via P-CSCF', render: (x) => h('span', { class: 'mono small' }, x.pcscf) },
      { label: 'Agent', render: (x) => h('span', { class: 'small' }, x.user_agent) },
      { label: 'Registered', render: (x) => fmt.ago(x.registered) }], r.items, { empty: 'Nobody is registered yet.', onRow: (x) => regDetail(x.impu) }));
  };
  search.addEventListener('input', debounce(load, 250));
  page.replaceChildren(phead({ eyebrow: 'Registrar', title: 'Registrations', lead: 'Users registered at the S-CSCF with their implicit registration sets, and the UEs the P-CSCF is serving with their security associations.' }),
    nav, h('main', null, h('div', { class: 'shell' }, h('div', { class: 'toolbar' }, search, btn('Refresh', 'btn-ghost btn-sm', load)), out)));
  await load();
  every(10000, () => load().catch(() => {}));
};
function debounce(fn, ms) { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); }; }

function sptText(sp) {
  const neg = sp.negated ? 'not ' : '';
  if (sp.method) return `${neg}method ${sp.method}` + (sp.registration_types ? ` (types ${sp.registration_types.join(',')})` : '');
  if (sp.request_uri) return `${neg}Request-URI ~ ${sp.request_uri}`;
  if (sp.header) return `${neg}header ${sp.header}${sp.content ? ' ~ ' + sp.content : ''}`;
  if (sp.session_case != null) return `${neg}session case ${['originating', 'terminating registered', 'terminating unregistered', 'originating unregistered', 'originating CDIV'][sp.session_case] || sp.session_case}`;
  if (sp.sdp_line) return `${neg}SDP ${sp.sdp_line}=${sp.sdp_content || '*'}`;
  return 'always';
}

async function regDetail(impu) {
  const d = await act(() => api.get('/api/v1/registrations/' + enc(impu)));
  const rec = d.record;
  const ifcs = (d.profile?.profiles || []).flatMap((p) => p.ifcs || []);
  const shown = publicIdentity(rec.implicit, impu);
  modal('Registration ' + shown, h('div', { class: 'grid' },
    kv([shown !== impu && ['Registered identity', h('span', { class: 'mono' }, impu)],
      ['Private identity', h('span', { class: 'mono' }, rec.impi)], ['State', statePill(rec.state)],
      ['Implicit set', h('div', { class: 'mono-list' }, (rec.implicit || []).map((i) => h('div', null, i, (rec.barred || []).includes(i) ? h('span', { class: 'pill warn', style: 'margin-left:6px' }, 'barred') : '')))],
      ['Charging', (rec.ccf || rec.ecf) ? h('span', { class: 'mono small' }, [...(rec.ccf || []).map((c) => 'CCF ' + c), ...(rec.ecf || []).map((c) => 'ECF ' + c)].join(', ')) : null],
      ['Third-party registered', rec.third_party?.length ? h('span', { class: 'mono small' }, rec.third_party.join(', ')) : null],
      ['Registered', fmt.time(rec.registered)]]),
    h('h3', null, 'Contacts'),
    table([{ label: 'Contact', render: (c) => h('div', null, h('span', { class: 'mono small' }, c.uri), h('div', { class: 'muted small mono' }, c.params)) },
      { label: 'Expires', render: (c) => fmt.until(c.expires) }, { label: 'Path', render: (c) => h('span', { class: 'mono small' }, (c.path || []).join(', ')) },
      { label: 'Agent', render: (c) => h('span', { class: 'small' }, c.user_agent) }], rec.contacts),
    h('h3', null, 'Reg event subscribers'),
    table([{ label: 'Watcher', render: (x) => h('span', { class: 'mono small' }, x.watcher) }, { label: 'Expires', render: (x) => fmt.until(x.expires) },
      { label: 'Notifications', cls: 'num', render: (x) => x.cseq }], rec.subscribers, { empty: 'No subscriptions.' }),
    h('h3', null, 'Initial filter criteria (service profile)'),
    table([{ label: 'Priority', key: 'priority', cls: 'num' }, { label: 'Application server', render: (f) => h('span', { class: 'mono small' }, f.as.server_name) },
      { label: 'Trigger', render: (f) => f.trigger ? h('span', { class: 'small' }, f.trigger.spts.map(sptText).join(f.trigger.cnf ? ' AND ' : ' OR ')) : 'always' },
      { label: 'If unreachable', render: (f) => f.as.default_handling ? pill('terminate', 'warn') : pill('continue', 'ok') }], ifcs, { empty: 'No application servers in this profile.' })),
  (close) => [btn('Close', 'btn-ghost', close), btn('Deregister', 'btn-danger', () => confirmBox('Deregister ' + impu + '?',
    'The S-CSCF removes the registration, tells the UE and P-CSCF (reg event: deactivated) and informs the HSS. The handset registers again on its own.',
    'Deregister', async () => { await act(() => api.del('/api/v1/registrations/' + enc(impu)), 'Deregistered'); close(); route(); }))], true);
}

// Keep optional relay measurements separate from the one-way warning.
function audio(st) {
  if (!st) return none();
  const a = st.from_caller || {}, b = st.from_callee || {};
  const packets = (d) => packetCount(d.packets) ? fmt.n(d.packets) : 'Unknown';
  const active = [a, b].filter((d) => packetCount(d.packets) && d.packets > 0);
  const loss = active.length > 0 && active.every((d) => packetCount(d.lost)) &&
    Math.max(...active.map((d) => 100 * d.lost / (d.packets + d.lost)));
  const jitter = active.length > 0 && active.every((d) => Number.isFinite(d.jitter_ms) && d.jitter_ms >= 0) &&
    Math.max(...active.map((d) => d.jitter_ms));
  const oneWay = active.length === 1 && (a.packets === 0 || b.packets === 0);
  const gaps = [a, b].map((d, i) => {
    const gap = rtpGap(d.packets, d.max_gap_ms);
    return gap && (i ? 'from callee ' : 'from caller ') + gap;
  }).filter(Boolean);
  return h('div', { class: 'small' },
    oneWay && pill('One-way: nothing from the ' + (a.packets === 0 ? 'caller' : 'callee'), 'bad'), ' ',
    h('span', { class: 'mono', title: 'RTP packets from the caller / from the callee' }, `${packets(a)} / ${packets(b)} pkts`),
    loss !== false && ` · estimated loss ${loss.toFixed(1)}%`, jitter !== false && ` · jitter ${jitter.toFixed(1)} ms`,
    gaps.length > 0 && h('details', null, h('summary', null, 'Max RTP gap ' + gaps.join(', ')), rtpGapNote()));
}

// recordings links to what was recorded of a call: one file, or a part at each
// of the nodes that the call has been at.
function recordings(st) {
  const link = (file, node, text) => h('div', null, h('a', { href: '/api/v1/recordings?file=' + enc(file) + (node ? '&node=' + enc(node) : ''), class: 'small' }, text));
  const parts = st?.recording_parts || [];
  if (parts.length) return parts.map((p, i) => link(p.file, p.node, 'Recording' + (parts.length > 1 ? `, part ${i + 1}` : '') + (p.node ? ' at ' + p.node : '')));
  return st?.recording && link(st.recording, state.node, 'Recording');
}

// ---------------------------------------------------------------- calls
PAGES.calls = async (page, tab = 'live') => {
  const nav = localNav([['live', 'In progress'], ['history', 'Call records']], tab, (t) => { location.hash = '#/calls/' + t; });
  const out = h('div');
  const search = h('input', { type: 'search', placeholder: 'Search caller, callee, Call-ID or trunk', 'aria-label': 'Search' });
  const legPill = (c) => pill(`${c.function.toUpperCase()} ${c.leg}`, 'info');
  const load = async () => {
    if (tab === 'live') {
      const r = await api.get('/api/v1/calls');
      out.replaceChildren(table([
        { label: 'Leg', render: legPill }, { label: 'Caller', render: (c) => h('span', { class: 'mono small' }, phoneLabel(c.caller)) },
        { label: 'Callee', render: (c) => h('span', { class: 'mono small' }, phoneLabel(c.callee)) }, { label: 'State', render: (c) => statePill(c.state) },
        { label: 'Duration', render: (c) => c.state === 'answered' ? fmt.dur((Date.now() - new Date(c.answered)) / 1000) : fmt.dur((Date.now() - new Date(c.created)) / 1000) + ' setup' },
        { label: 'Trunk', render: (c) => c.trunk || none() }, { label: 'Media', render: (c) => [c.media && pill(c.media, 'info'), c.rx && pill('Rx QoS', 'ok')] },
        { label: 'Audio', render: (c) => audio(c.media_live?.stats) },
        { label: 'Call-ID', render: (c) => h('a', { href: '#/trace?call=' + enc(c.call_id), class: 'mono small' }, c.call_id.slice(0, 18) + '…') },
        { label: '', render: (c) => c.state === 'answered' && h('span', null,
          c.media === 'builtin' && state.cfg?.media?.recording?.enabled && btn('Record', 'btn-ghost btn-sm', async () => {
            await act(() => api.post('/api/v1/calls/record', { key: c.key }), 'Recording: the file is ready when the call ends'); }),
          btn('End call', 'btn-ghost btn-sm', () => confirmBox('End this call?',
          'Hyperion sends BYE to both parties along the call\'s route. Every function on the way releases media, QoS and charging, and the call record shows it was ended by an operator.',
          'End call', async () => { await act(() => api.post('/api/v1/calls/end', { key: c.key }), 'Call ended'); load(); }))) }],
      r.items, { empty: 'No calls in progress.' }));
      return;
    }
    const r = await api.get('/api/v1/cdrs?limit=300&q=' + enc(search.value.trim()));
    out.replaceChildren(table([
      { label: 'Ended', render: (c) => fmt.time(c.ended) }, { label: 'Leg', render: legPill },
      { label: 'Caller', render: (c) => h('span', { class: 'mono small' }, phoneLabel(c.caller)) }, { label: 'Callee', render: (c) => h('span', { class: 'mono small' }, phoneLabel(c.callee)) },
      { label: 'Result', render: (c) => c.state === 'ended' ? pill('answered', 'ok') : pill(`${c.code} ${c.reason || ''}`, c.code === 487 ? 'warn' : 'bad') },
      { label: 'Talk time', cls: 'num', render: (c) => c.duration_seconds ? fmt.dur(c.duration_seconds) : none() },
      { label: 'Ended by', key: 'ended_by' }, { label: 'Audio', render: (c) => [audio(c.media_stats), recordings(c.media_stats)] },
      { label: 'Trunk', render: (c) => c.trunk || none() },
      { label: 'Call-ID', render: (c) => h('a', { href: '#/trace?call=' + enc(c.call_id), class: 'mono small' }, c.call_id.slice(0, 18) + '…') }],
    r.items, { empty: 'No call records yet. Records are also written daily under the data directory (cdr-YYYY-MM-DD.jsonl).' }));
  };
  search.addEventListener('input', debounce(load, 250));
  page.replaceChildren(phead({ eyebrow: 'Sessions', title: 'Calls', lead: 'Every call leg from INVITE to BYE. Media anchors, Rx and Ro sessions are released exactly once whichever way a call ends, so nothing leaks.' }),
    nav, h('main', null, h('div', { class: 'shell' }, tab === 'history' && h('div', { class: 'toolbar' }, search), out)));
  await load();
  every(tab === 'live' ? 3000 : 15000, () => load().catch(() => {}));
};

// ---------------------------------------------------------------- services (application server)
const APP_LABELS = { voicemail: 'Voicemail', clock: 'Speaking clock', 'last-caller': 'Last caller (1471)', echo: 'Echo test', digits: 'Key test',
  announcement: 'Announcement', tone: 'Tone or music line', webhook: 'Web application (call control)' };
PAGES.services = async (page, tab = 'subscribers', id) => {
  const nav = localNav([['subscribers', 'Subscribers'], ['numbers', 'Service numbers'], ['ussd', 'USSD codes'], ['sms', 'SMS'], ['settings', 'Settings']], tab, (t) => { location.hash = '#/services/' + t; });
  const main = h('div', { class: 'shell' });
  page.replaceChildren(phead({ eyebrow: 'Telephony application server', title: 'Services',
    lead: 'Voicemail with message waiting, call forwarding, barring, caller ID privacy, call waiting and programmable call flows (TS 24.173 MMTel services), built in: no FreeSWITCH or Asterisk.' }), nav, h('main', null, main));
  const cfg = state.cfg, t = cfg.tas || {};
  if (tab === 'sms') {
    const r = await api.get('/api/v1/sms');
    const s = r.status;
    if (!r.enabled || !s) {
      main.append(card('The SMS server is off', h('p', null, 'Turn it on with sms.enabled and a listener in the configuration. With attach "all" this node\'s S-CSCF sends every subscriber\'s SMS to it; with attach "hss" an iFC in each profile names it, as for a kamailio-smsc.'),
        btn('Configuration', 'btn-blue', () => { location.hash = '#/config'; })));
      return;
    }
    const counts = Object.entries(s.counts || {}).map(([k, n]) => ({ kind: k.split('/')[0], result: k.split('/')[1], n }))
      .sort((a, b) => a.kind.localeCompare(b.kind) || b.n - a.n);
    main.append(h('div', { class: 'chips' }, pill(`${s.queued} waiting`, s.queued ? 'info' : ''), pill(`${s.sending} being delivered`),
      pill(`${fmt.n(s.delivered)} delivered`, s.delivered ? 'ok' : ''), pill(`${fmt.n(s.failed)} failed`, s.failed ? 'warn' : ''),
      pill(`${fmt.n(s.expired)} expired`, s.expired ? 'warn' : ''), pill(`${s.awaiting_reports} awaiting a handset's report`)),
      kv([['Server address (iFC)', h('span', { class: 'mono' }, s.name)],
        ['Subscribers', s.attach === 'all' ? 'Every subscriber, through this node\'s S-CSCF' : 'Those whose HSS profile names it (iFC)'],
        ['Delivers through', h('span', { class: 'mono' }, s.scscf || '')], ['HTTP', s.http ? h('span', { class: 'mono' }, s.http) : none()],
        ['Message API', pill(s.api ? 'on' : 'off', s.api ? 'ok' : '')], ['Durable SMS service endpoints', pill(s.dispatch ? 'on' : 'off', s.dispatch ? 'ok' : '')]]),
      kicker('Routes', 'Messages from handsets: the first route that matches takes each one'),
      table([{ label: 'Route', render: (x) => h('b', null, x.name) }, { label: 'Action', key: 'action' },
        { label: 'To', render: (x) => x.to ? h('span', { class: 'mono' }, x.to) : none() }, { label: 'From', render: (x) => x.from ? h('span', { class: 'mono' }, x.from) : none() },
        { label: 'Service', render: (x) => x.url ? h('span', { class: 'mono' }, x.url) : none() },
        { label: 'Taken', cls: 'num', render: (x) => fmt.n(x.taken) }, { label: 'Refused', cls: 'num', render: (x) => fmt.n(x.refused + x.rejected) },
        { label: 'Dropped', cls: 'num', render: (x) => fmt.n(x.dropped) }, { label: 'Failed', cls: 'num', render: (x) => fmt.n(x.failed) }], s.routes || []),
      kicker('Outcomes', 'Counts since the server started'),
      table([{ label: 'Kind', key: 'kind' }, { label: 'Result', key: 'result' }, { label: 'Count', cls: 'num', render: (x) => fmt.n(x.n) }], counts, { empty: 'Nothing yet.' }),
      h('p', { class: 'muted mt' }, 'Numbers and message text are never shown, logged or kept here; SIP traces withhold SMS bodies.'));
    return;
  }
  if (tab === 'subscribers') {
    if (!t.enabled) {
      main.append(card('The application server is off', h('p', null, 'Turn it on under Settings. With "every subscriber" it serves all calls through this node\'s S-CSCF; nothing to provision in the HSS.'),
        btn('Settings', 'btn-blue', () => { location.hash = '#/services/settings'; })));
      return;
    }
    const st = await api.get('/api/v1/tas');
    main.append(h('div', { class: 'chips' }, pill(`${st.calls} calls on services`, st.calls ? 'info' : ''), pill(`${st.busy_users} subscribers in calls`),
      pill(`${st.subscriptions} MWI subscriptions`), pill(`${st.media_free} media ports free`), pill({ synthesiser: 'Spoken prompts (synthesiser)', 'built-in': 'Built-in voice (British English)' }[st.voice] || 'Prompts are tones', st.voice === 'tones' ? 'warn' : 'ok'),
      ...(st.codecs || []).map((c) => pill(c, 'info'))));
    const detail = h('div');
    const look = h('form', { class: 'toolbar', onsubmit: (e) => { e.preventDefault(); const v = val(look, 'who'); if (v) location.hash = '#/services/subscribers/' + enc(v); } },
      inp('who', phoneLabel(id || ''), { placeholder: 'Number or identity, e.g. +447700900123', style: 'min-width:22rem' }), h('button', { class: 'btn btn-blue', type: 'submit' }, 'Open'));
    const r = await api.get('/api/v1/tas/subscribers');
    main.append(kicker('Subscriber', 'Supplementary services'), look, detail,
      kicker('Overview', 'Subscribers with their own settings or messages', btn('Import FreeSWITCH voicemail', 'btn-ghost', importFreeSWITCH)),
      table([{ label: 'Subscriber', render: (x) => h('span', { class: 'mono' }, numberLabel(x.key)) },
        { label: 'Settings', render: (x) => x.explicit ? pill('own settings', 'info') : h('span', { class: 'muted' }, 'defaults') },
        { label: 'Voicemail', cls: 'num', render: (x) => `${x.new} new · ${x.saved} saved` }],
      r.subscribers, { empty: 'Everyone has the default services and no messages yet.', onRow: (x) => { location.hash = '#/services/subscribers/' + enc(x.key); } }));
    if (id) await subscriberServices(detail, id);
  } else if (tab === 'numbers') {
    const nums = t.numbers || [];
    main.append(kicker('Applications', 'Service numbers', btn('Add number', 'btn-lime', () => editServiceNumber())),
      h('p', { class: 'muted' }, 'Numbers subscribers dial that the application server answers itself. Subscribers also reach their mailbox by calling their own number.'),
      table([{ label: 'Number', render: (n) => h('b', { class: 'mono' }, phoneLabel(n.number)) }, { label: 'Name', render: (n) => n.name || none() },
        { label: 'Application', render: (n) => APP_LABELS[n.app] || n.app },
        { label: 'Details', render: (n) => h('span', { class: 'small mono' }, n.url || n.text || n.file || n.tone || '') }],
      nums, { empty: 'No service numbers yet: add voicemail (1571), the speaking clock (123) or a web application.', onRow: (n) => editServiceNumber(n) }));
  } else if (tab === 'ussd') {
    main.append(kicker('USSD over IMS (TS 24.390)', 'USSD codes', btn('Add code', 'btn-lime', () => editUSSD())),
      h('p', { class: 'muted' }, 'Codes handsets send as USSD over VoLTE, such as *#100#. Supplementary service codes (*21*number#, #21#, *#21#, *43#, #43#, *31#, *33*PIN# ...) work without entries; desk phones can dial them too.'),
      table([{ label: 'Code', render: (c) => h('b', { class: 'mono' }, c.code) }, { label: 'Name', render: (c) => c.name || none() },
        { label: 'Answer', render: (c) => ({ 'my-number': 'The caller\'s number', 'subscriber-menu': 'Subscriber menu', 'voicemail-status': 'Voicemail status', 'call-settings': 'Call settings', text: 'Text', command: 'A local program', webhook: 'Web application (menus)' }[c.app] || c.app) },
        { label: 'Details', render: (c) => h('span', { class: 'small mono' }, c.text || c.url || (c.command || []).join(' ')) }],
      t.ussd || [], { empty: 'No codes yet: add *#100# (my number) or a balance menu.', onRow: (c) => editUSSD(c) }));
  } else {
    const m = t.media || {}, vm = t.voicemail || {}, d = t.defaults || {}, tts = t.tts || {}, ut = t.ut || {}, sh = t.sh || {}, rb = t.ringback || {}, rt = t.rating || {};
    const cc = t.call_completion || {}, fx = t.fax || {}, fm = fx.email || {};
    main.append(...settingsForm([
      fieldset('Application server',
        toggle('enabled', t.enabled, 'Run the telephony application server (a restart applies this switch)'),
        grid(field('Serves', sel('attach', t.attach || 'all', [['all', 'Every subscriber (no HSS change)'], ['hss', 'Subscribers with an iFC naming it in the HSS']])),
          field('AS address (iFC ServerName)', inp('name', t.name, { placeholder: 'sip:tas.ims.example.org:7060' }), 'What S-CSCFs send to; defaults to the first listener'),
          field('S-CSCF for calls it makes', inp('scscf', t.scscf), 'Callbacks and connected IVR calls enter here as originating requests')),
        field('Listeners', listenerChooser('listeners', t.listeners), 'Add a listener (for example 7060) under Network → Listeners first')),
      fieldset('Media',
        grid(field('Media address', inp('m_addr', m.address)), field('Advertised address', inp('m_adv', m.advertise), 'Behind NAT only'),
          field('Lowest port', num('m_min', m.port_min)), field('Highest port', num('m_max', m.port_max)),
          field('Codecs, preferred first', inp('m_codecs', csv(m.codecs), { placeholder: 'AMR-WB, G722, OPUS, AMR, PCMA, PCMU' }), 'Empty: wideband first, from what this host can encode'))),
      fieldset('Voicemail',
        toggle('vm_on', vm.enabled, 'Voicemail'), toggle('vm_mwi', vm.mwi, 'Message waiting indication to handsets (TS 24.606)'),
        grid(field('Longest message', inp('vm_max', vm.max_message), 'For example 3m'), field('Messages per mailbox', num('vm_count', vm.max_messages)),
          field('Delete heard messages after (days)', num('vm_days', vm.retention_days), '0 keeps them'))),
      fieldset('What subscribers get by default',
        toggle('d_cw', d.call_waiting, 'Call waiting'), toggle('d_vm', d.voicemail, 'Forward busy, unanswered and unreachable calls to voicemail'),
        grid(field('Ring time before forwarding', inp('d_noreply', d.no_reply), 'For example 20s'))),
      fieldset('Prompts and speech',
        grid(field('Speech service URL', inp('tts_url', tts.url, { placeholder: 'http://127.0.0.1:8097/synth' }), 'Must answer with a WAV file'),
          field('Method', sel('tts_method', (tts.method || 'GET').toUpperCase(), [['GET', 'GET ({text} in the URL)'], ['POST', 'POST (JSON body)']])),
          field('JSON body for POST', inp('tts_body', tts.body, { placeholder: '{"text": {text}, "voice": {voice}}' })),
          field('Voice', inp('tts_voice', tts.voice)), field('Recorded prompts directory', inp('prompts', t.prompts_dir), '<id>.wav files, used before speech')),
        field('Speech command (one argument per line)', h('textarea', { name: 'tts_cmd', rows: 4, class: 'mono' }, (tts.command || []).join('\n')),
          'Instead of a URL, for example espeak-ng / -v / en-gb / -w / {out} / {text}')),
      fieldset('Calls',
        grid(field('Withhold-number prefix', inp('clir', t.clir_prefix), '141 in the UK, *67 in North America'), field('Send-number prefix', inp('clip', t.clip_prefix), '1470 in the UK'),
          field('Most forwards per call', num('maxdiv', t.max_diversions)), field('Web application timeout', inp('hook_to', t.webhook_timeout))),
        toggle('div_hdr', t.diversion_header, 'Add the Diversion header (RFC 5806) that SIP trunks expect, beside History-Info'),
        toggle('notify', t.notify_forwarding, 'Tell callers their call is being forwarded (181)'),
        grid(field('Call transfer', sel('transfer', t.transfer || 'network', [['network', 'In the network (works with any far end, TS 24.629)'], ['off', 'Pass REFER to the far end']])),
          field('Conference factory', inp('conf_factory', t.conference_factory, { placeholder: 'sip:mmtel@conf-factory.' + (cfg.ims?.domain || '') })),
          field('Most parties in a conference', num('conf_max', t.conference_max)))),
      fieldset('Network ringback (early media)',
        toggle('rb_on', rb.enabled, 'Play ringback to callers while the called phone rings without its own'),
        grid(field('For calls to', sel('rb_for', rb.for || 'accounts', [['accounts', 'SIP accounts (desk phones)'], ['all', 'Everyone']])), field('Tone', inp('rb_tone', rb.tone, { placeholder: 'ringback (UK 400+450 Hz)' })))),
      fieldset('Handset settings over Ut (XCAP with GBA)',
        grid(field('Listen on', inp('ut_listen', ut.listen, { placeholder: '0.0.0.0:8090 (empty: off)' })), field('BSF name', inp('ut_bsf', ut.bsf_host)), field('XCAP (NAF) name', inp('ut_naf', ut.naf_host)))),
      fieldset('HSS over Sh',
        toggle('sh_on', sh.enabled, 'Use Sh (TS 29.328) for identities, and keep a copy of every subscriber\'s services in the HSS'),
        toggle('sh_store', sh.store_services, 'Copy services to the HSS as repository data'),
        grid(field('HSS realm', inp('sh_realm', sh.hss_realm)), field('HSS host', inp('sh_host', sh.hss_host)))),
      fieldset('Call back when free (CCBS and CCNR, TS 24.642)',
        toggle('cc_on', cc.enabled, 'Offer callers a call back when the subscriber they called is busy or does not answer'),
        toggle('cc_offer', cc.offer !== false, 'Answer the failed call with the offer ("press 5")'),
        toggle('cc_vm', cc.voicemail !== false, 'Make the offer in the voicemail greeting too'),
        grid(field('Key that accepts', inp('cc_digit', cc.digit || '5')), field('Busy: wait up to', inp('cc_busy', cc.busy_duration, { placeholder: '45m' })),
          field('No reply: wait up to', inp('cc_nr', cc.no_reply_duration, { placeholder: '3h' })), field('Ring the caller for', inp('cc_recall', cc.recall_timeout, { placeholder: '20s' }))),
        h('p', { class: 'muted small' }, 'Callers can also dial *37# after a busy or unanswered call, *#37# to hear their requests and #37# to cancel them.')),
      fieldset('Fax (needs spandsp and libtiff)',
        toggle('fx_on', fx.enabled, 'Receive faxes into subscribers\' fax boxes and send them from the console and the API'),
        toggle('fx_t38', fx.t38 !== false, 'Use T.38 when the far end accepts it'), toggle('fx_ecm', fx.ecm !== false, 'Error correction mode (ECM)'),
        toggle('fx_detect', fx.detect !== false, 'Take faxes that reach voicemail (fax machine calling tone)'),
        grid(field('Station identifier', inp('fx_ident', fx.ident, { placeholder: 'the subscriber\'s number' })), field('Page header', inp('fx_header', fx.header)),
          field('Retries', num('fx_retries', fx.retries)), field('Between retries', inp('fx_delay', fx.retry_delay, { placeholder: '2m' })),
          field('Keep faxes for (days)', num('fx_days', fx.retention_days), '0 keeps them')),
        grid(field('Mail server (host:port)', inp('fx_smtp', fm.smtp, { placeholder: 'smtp.example.com:587' })), field('From', inp('fx_from', fm.from, { placeholder: 'fax@example.com' })),
          field('Username', inp('fx_user', fm.username)), field('Password file', inp('fx_passfile', fm.password_file), 'Or password: in the YAML'))),
      fieldset('Prepaid rating',
        field('Rating program (one argument per line)', h('textarea', { name: 'rt_cmd', rows: 2, class: 'mono' }, (rt.command || []).join('\n')),
          'Called as: authorize <owner> <number> <call-id> and complete <call-id> <seconds>, the Lodestar home rating helper\'s contract'),
        grid(field('Rate calls of', sel('rt_for', rt.for || 'accounts', [['accounts', 'SIP accounts'], ['all', 'Everyone']])), field('Refusal recordings directory', inp('rt_prompts', rt.prompts_dir), '<reason>.wav')))],
    (c, f) => {
      const x = c.tas = c.tas || {};
      Object.assign(x, { enabled: val(f, 'enabled'), attach: val(f, 'attach'), name: val(f, 'name'), scscf: val(f, 'scscf'), listeners: checked(f, 'listeners'),
        prompts_dir: val(f, 'prompts'), clir_prefix: val(f, 'clir'), clip_prefix: val(f, 'clip'), max_diversions: intv(f, 'maxdiv') || 5,
        diversion_header: val(f, 'div_hdr'), notify_forwarding: val(f, 'notify'), webhook_timeout: val(f, 'hook_to') || '5s' });
      x.media = { address: val(f, 'm_addr'), advertise: val(f, 'm_adv'), port_min: intv(f, 'm_min'), port_max: intv(f, 'm_max'), codecs: list(f, 'm_codecs') };
      x.voicemail = { enabled: val(f, 'vm_on'), mwi: val(f, 'vm_mwi'), max_message: val(f, 'vm_max') || '3m', max_messages: intv(f, 'vm_count') || 100, retention_days: intv(f, 'vm_days') };
      x.defaults = { call_waiting: val(f, 'd_cw'), voicemail: val(f, 'd_vm'), no_reply: val(f, 'd_noreply') || '20s' };
      x.tts = { url: val(f, 'tts_url'), method: val(f, 'tts_method'), body: val(f, 'tts_body'), voice: val(f, 'tts_voice'), timeout: tts.timeout || '10s',
        command: (val(f, 'tts_cmd') || '').split('\n').map((s) => s.trim()).filter(Boolean) };
      Object.assign(x, { transfer: val(f, 'transfer'), conference_factory: val(f, 'conf_factory'), conference_max: intv(f, 'conf_max') || 6 });
      x.ringback = { enabled: val(f, 'rb_on'), for: val(f, 'rb_for'), tone: val(f, 'rb_tone') };
      x.ut = { ...ut, listen: val(f, 'ut_listen'), bsf_host: val(f, 'ut_bsf'), naf_host: val(f, 'ut_naf') };
      x.sh = { enabled: val(f, 'sh_on'), store_services: val(f, 'sh_store'), hss_realm: val(f, 'sh_realm'), hss_host: val(f, 'sh_host') };
      x.rating = { command: (val(f, 'rt_cmd') || '').split('\n').map((s) => s.trim()).filter(Boolean), for: val(f, 'rt_for'), prompts_dir: val(f, 'rt_prompts') };
      x.call_completion = { ...cc, enabled: val(f, 'cc_on'), offer: val(f, 'cc_offer'), voicemail: val(f, 'cc_vm'), digit: val(f, 'cc_digit') || '5',
        busy_duration: val(f, 'cc_busy') || '45m', no_reply_duration: val(f, 'cc_nr') || '3h', recall_timeout: val(f, 'cc_recall') || '20s' };
      x.fax = { ...fx, enabled: val(f, 'fx_on'), t38: val(f, 'fx_t38'), ecm: val(f, 'fx_ecm'), detect: val(f, 'fx_detect'), ident: val(f, 'fx_ident'), header: val(f, 'fx_header'),
        retries: intv(f, 'fx_retries'), retry_delay: val(f, 'fx_delay') || '2m', retention_days: intv(f, 'fx_days'),
        email: { ...fm, smtp: val(f, 'fx_smtp'), from: val(f, 'fx_from'), username: val(f, 'fx_user'), password_file: val(f, 'fx_passfile') } };
    }, 'Application server settings'));
  }
};

async function subscriberServices(box, id) {
  const v = await api.get('/api/v1/tas/subscribers/' + enc(id));
  const s = v.services, fw = s.forwarding || {}, b = s.barring || {};
  const shown = numberLabel(v.key);
  const form = h('form', { class: 'form', onsubmit: (e) => e.preventDefault() },
    fieldset('Caller ID',
      grid(field('Withhold my number (OIR)', sel('oir', s.oir, [['off', 'No'], ['permanent', 'Always'], ['temporary-restricted', 'Unless I dial the send prefix'], ['temporary-allowed', 'Only when I dial the withhold prefix']]))),
      toggle('oip', s.oip, 'Show callers\' numbers (OIP)'), toggle('ovr', s.oir_override, 'See withheld numbers too (override)'), toggle('tir', s.tir, 'Withhold my number from callers when I answer (TIR)')),
    fieldset('Forwarding (number, sip: URI or "voicemail")',
      grid(field('Always', inp('fw_all', fw.unconditional)), field('When busy', inp('fw_busy', fw.busy)), field('When not answered', inp('fw_na', fw.no_answer)),
        field('When unreachable', inp('fw_nr', fw.not_reachable)), field('Ring for (seconds)', num('fw_secs', fw.no_reply_seconds)))),
    fieldset('Calls', toggle('cw', s.call_waiting, 'Call waiting'), toggle('dnd', s.dnd, 'Do not disturb (callers hear busy, or busy forwarding applies)')),
    fieldset('Barring',
      toggle('b_in', b.all_incoming, 'Bar all incoming calls'), toggle('b_anon', b.anonymous, 'Reject callers who withhold their number (ACR)'),
      field('Barred callers', inp('b_callers', csv(b.callers), { placeholder: '+447700900999, ...' })),
      toggle('b_out', b.all_outgoing, 'Bar all outgoing calls'), toggle('b_intl', b.international, 'Bar international calls'),
      toggle('b_prem', b.premium, 'Bar premium rate numbers'), field('Barred prefixes', inp('b_pfx', csv(b.prefixes), { placeholder: '4490, 4487' }))),
    fieldset('Voicemail', grid(field('PIN (when calling from another phone)', inp('pin', s.voicemail?.pin, { inputmode: 'numeric' })))),
    fieldset('Fax', toggle('fax_rx', s.fax?.receive, 'This is a fax number: answer every call as a fax'),
      grid(field('Email received faxes to', inp('fax_email', s.fax?.email, { placeholder: 'name@example.com' }), 'As PDF, when the mail server is set in the fax settings'))));
  const save = async () => {
    const body = { oir: val(form, 'oir'), oip: val(form, 'oip'), oir_override: val(form, 'ovr'), tir: val(form, 'tir'), call_waiting: val(form, 'cw'), dnd: val(form, 'dnd'),
      forwarding: { unconditional: val(form, 'fw_all'), busy: val(form, 'fw_busy'), no_answer: val(form, 'fw_na'), not_reachable: val(form, 'fw_nr'), no_reply_seconds: intv(form, 'fw_secs') },
      barring: { all_incoming: val(form, 'b_in'), anonymous: val(form, 'b_anon'), callers: list(form, 'b_callers'), all_outgoing: val(form, 'b_out'),
        international: val(form, 'b_intl'), international_except_home: b.international_except_home || false, premium: val(form, 'b_prem'), prefixes: list(form, 'b_pfx') },
      voicemail: { pin: val(form, 'pin') }, fax: { receive: val(form, 'fax_rx'), email: val(form, 'fax_email') } };
    await act(() => api.put('/api/v1/tas/subscribers/' + enc(v.key), body), 'Services saved for ' + shown);
    subscriberServices(box, id);
  };
  const reset = () => confirmBox('Back to the defaults', `Remove ${shown}'s own settings? Their messages stay.`, 'Use defaults', async () => {
    await act(() => api.del('/api/v1/tas/subscribers/' + enc(v.key)), 'Defaults restored'); subscriberServices(box, id); });
  const msgs = table([{ label: 'Received', render: (m) => h('span', { title: fmt.time(m.received) }, fmt.ago(m.received)) },
    { label: 'From', render: (m) => m.withheld ? h('span', { class: 'muted' }, 'Withheld') : h('span', { class: 'mono' }, phoneLabel(m.from) || '?') },
    { label: 'Length', cls: 'num', render: (m) => `${Math.round(m.seconds)} s` }, { label: '', render: (m) => m.new ? pill('new', 'info') : null },
    { label: 'Listen', render: (m) => h('audio', { controls: true, preload: 'none', src: `/api/v1/tas/subscribers/${enc(v.key)}/voicemail/${enc(m.id)}` }) },
    { label: '', render: (m) => btn('Delete', 'btn-ghost btn-sm', () => confirmBox('Delete message', 'Delete this message? It cannot be recovered.', 'Delete', async () => {
      await act(() => api.del(`/api/v1/tas/subscribers/${enc(v.key)}/voicemail/${enc(m.id)}`), 'Message deleted'); subscriberServices(box, id); })) }],
  v.messages, { empty: 'No messages.' });
  const lc = v.last_caller;
  const ccs = v.call_completion || [];
  const ccState = { queued: ['waiting', 'info'], suspended: ['caller busy', 'warn'], recalling: ['calling back', 'ok'] };
  const cc = ccs.length ? table([{ label: 'Asked', render: (r) => h('span', { title: fmt.time(r.created) }, fmt.ago(r.created)) },
    { label: 'Caller', render: (r) => h('span', { class: 'mono' }, numberLabel(r.caller)) }, { label: 'For', render: (r) => h('span', { class: 'mono' }, numberLabel(r.callee)) },
    { label: 'When', render: (r) => r.kind === 'no-reply' ? 'next free after use (CCNR)' : 'free (CCBS)' },
    { label: 'State', render: (r) => pill(...(ccState[r.state] || [r.state, 'info'])) },
    { label: 'Ends', render: (r) => h('span', { title: fmt.time(r.expires) }, fmt.time(r.expires)) },
    { label: '', render: (r) => btn('Cancel', 'btn-ghost btn-sm', async () => {
      await act(() => api.del('/api/v1/tas/call-completion/' + enc(r.id)), 'Call back request cancelled'); subscriberServices(box, id); }) }], ccs) : null;
  const faxState = { received: ['received', 'ok'], sent: ['sent', 'ok'], failed: ['failed', 'bad'], queued: ['queued', 'info'], sending: ['sending', 'info'], receiving: ['receiving', 'info'] };
  const faxes = table([{ label: 'When', render: (r) => h('span', { title: fmt.time(r.at) }, fmt.ago(r.at)) },
    { label: '', render: (r) => r.direction === 'sent' ? 'To' : 'From' },
    { label: 'Number', render: (r) => r.remote ? h('span', { class: 'mono' }, phoneLabel(r.remote)) : h('span', { class: 'muted' }, 'Withheld') },
    { label: 'Pages', cls: 'num', render: (r) => String(r.pages || 0) },
    { label: 'State', render: (r) => h('span', null, pill(...(faxState[r.status] || [r.status, 'info'])), ' ', r.new ? pill('new', 'info') : null, ' ', r.t38 ? h('span', { class: 'muted small' }, 'T.38') : null,
      r.error ? h('small', { class: 'muted', title: r.error }, ' ' + r.error) : null) },
    { label: '', render: (r) => (r.status === 'received' || r.direction === 'sent') && r.pages ? h('a', { href: `/api/v1/tas/subscribers/${enc(v.key)}/faxes/${enc(r.id)}`, target: '_blank', rel: 'noopener',
      // Opening the document changes nothing on the server: a new fax is marked read here.
      onclick: r.new ? () => { api.post(`/api/v1/tas/subscribers/${enc(v.key)}/faxes/${enc(r.id)}/read`).then(() => subscriberServices(box, id), () => {}); } : null }, 'View PDF') : null },
    { label: '', render: (r) => btn('Delete', 'btn-ghost btn-sm', () => confirmBox('Delete fax', 'Delete this fax? It cannot be recovered.', 'Delete', async () => {
      await act(() => api.del(`/api/v1/tas/subscribers/${enc(v.key)}/faxes/${enc(r.id)}`), 'Fax deleted'); subscriberServices(box, id); })) }],
  [...(v.faxes || [])].reverse(), { empty: 'No faxes.' });
  const sendFax = () => {
    const f = h('form', { class: 'form' }, field('Fax number', inp('to', '', { placeholder: '+441632960000' })),
      field('Document', h('input', { type: 'file', name: 'doc', accept: '.pdf,.tif,.tiff,.png,.jpg,.jpeg,.gif' }), 'PDF (when pdftoppm is installed), TIFF, PNG, JPEG or GIF; up to 100 pages'));
    modal('Send a fax from ' + shown, f, (close) => [btn('Cancel', 'btn-ghost', close), btn('Send', 'btn-blue', async () => {
      const file = f.querySelector('input[name=doc]').files[0];
      if (!file) { toast('Choose a document', 'bad'); return; }
      const bytes = new Uint8Array(await file.arrayBuffer());
      let bin = ''; for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
      if (await act(() => api.post(`/api/v1/tas/subscribers/${enc(v.key)}/faxes`, { to: val(f, 'to'), document: btoa(bin) }), 'Fax queued')) { close(); subscriberServices(box, id); }
    })]);
  };
  box.replaceChildren(card(`${shown} ${v.explicit ? '' : '(default services)'}`,
    form, h('div', { class: 'btn-row' }, btn('Save', 'btn-blue', save), v.explicit && btn('Use the defaults', 'btn-ghost', reset)),
    h('h3', null, 'Voicemail'), msgs, h('p', { class: 'muted small' }, v.greeting ? 'Has a recorded greeting.' : 'Uses the standard greeting.'),
    h('h3', null, 'Faxes'), v.fax_unavailable ? h('p', { class: 'muted small' }, 'Fax is not available: ' + v.fax_unavailable) : h('div', { class: 'btn-row' }, btn('Send a fax', 'btn-ghost btn-sm', sendFax)), faxes,
    cc && h('h3', null, 'Call back requests'), cc,
    lc && h('p', { class: 'small' }, 'Last caller: ', lc.withheld ? 'withheld' : h('span', { class: 'mono' }, phoneLabel(lc.number)), ', ', fmt.ago(lc.at))));
}

function editServiceNumber(n) {
  const isNew = !n; n = clone(n) || { number: '', app: 'voicemail' };
  const f = h('form', { class: 'form' },
    grid(field('Number', inp('number', n.number, { placeholder: '1571, or re:^1[0-9]{2}$' })), field('Name', inp('name', n.name)),
      field('Application', sel('app', n.app, Object.entries(APP_LABELS)))),
    field('Web application URL', inp('url', n.url, { placeholder: 'http://127.0.0.1:8786/hyperion/balance' }), 'For web applications: called with each event, answers with actions (say, play, gather, record, dial, forward ...)'),
    field('Text to say', inp('text', n.text), 'Announcements'), grid(field('Recording', inp('file', n.file), 'A WAV file in the prompts directory'), field('Tone', inp('tone', n.tone), 'ringback, busy, beep, tone:440 ...')));
  modal(isNew ? 'Add a service number' : 'Service number ' + n.number, f, (close) => [
    !isNew && btn('Remove', 'btn-danger', async () => { const c = clone(state.cfg); c.tas.numbers = c.tas.numbers.filter((x) => x.number !== n.number); if (await applyCfg(c, 'Remove service number ' + n.number)) { close(); route(); } }),
    btn('Cancel', 'btn-ghost', close),
    btn('Save', 'btn-blue', async () => {
      const x = { number: val(f, 'number'), name: val(f, 'name'), app: val(f, 'app'), url: val(f, 'url'), text: val(f, 'text'), file: val(f, 'file'), tone: val(f, 'tone') };
      const c = clone(state.cfg); c.tas = c.tas || {}; c.tas.numbers = (c.tas.numbers || []).filter((y) => isNew || y.number !== n.number);
      c.tas.numbers.push(x);
      if (await applyCfg(c, (isNew ? 'Add' : 'Change') + ' service number ' + x.number)) { close(); route(); }
    })]);
}


function editUSSD(c) {
  const isNew = !c; c = clone(c) || { code: '', app: 'my-number' };
  const f = h('form', { class: 'form' },
    grid(field('Code', inp('code', c.code, { placeholder: '*#100#, or re:^\\*1[0-9]{2}#$' })), field('Name', inp('name', c.name)),
      field('Answer', sel('app', c.app, [['my-number', 'The caller\'s number'], ['subscriber-menu', 'Subscriber menu'], ['voicemail-status', 'Voicemail status'], ['call-settings', 'Call settings'], ['text', 'Text'], ['command', 'A local program'], ['webhook', 'Web application (menus)']]))),
    field('Text', inp('text', c.text)), field('Web application URL', inp('url', c.url), 'Answers {"text": ..., "end": true|false}; the user\'s replies are posted back'),
    field('Program (one argument per line; {user} and {code} are replaced)', h('textarea', { name: 'command', rows: 3, class: 'mono' }, (c.command || []).join('\n'))));
  modal(isNew ? 'Add a USSD code' : 'USSD code ' + c.code, f, (close) => [
    !isNew && btn('Remove', 'btn-danger', async () => { const x = clone(state.cfg); x.tas.ussd = x.tas.ussd.filter((y) => y.code !== c.code); if (await applyCfg(x, 'Remove USSD code ' + c.code)) { close(); route(); } }),
    btn('Cancel', 'btn-ghost', close),
    btn('Save', 'btn-blue', async () => {
      const y = { code: val(f, 'code'), name: val(f, 'name'), app: val(f, 'app'), text: val(f, 'text'), url: val(f, 'url'),
        command: (val(f, 'command') || '').split('\n').map((s) => s.trim()).filter(Boolean) };
      const x = clone(state.cfg); x.tas = x.tas || {}; x.tas.ussd = (x.tas.ussd || []).filter((z) => isNew || z.code !== c.code); x.tas.ussd.push(y);
      if (await applyCfg(x, (isNew ? 'Add' : 'Change') + ' USSD code ' + y.code)) { close(); route(); }
    })]);
}

// ---------------------------------------------------------------- SIP accounts
PAGES.accounts = async (page, tab = 'accounts') => {
  const nav = localNav([['accounts', 'Accounts'], ['settings', 'Settings']], tab, (t) => { location.hash = '#/accounts/' + t; });
  const main = h('div', { class: 'shell' });
  page.replaceChildren(phead({ eyebrow: 'Home and business voice', title: 'SIP accounts',
    lead: 'Desk phones, ATAs and softphones with a username and password. Their calls go through the S-CSCF, so trunks, routing rules, services and rating apply to them as to mobiles.' }), nav, h('main', null, main));
  const ac = state.cfg.accounts || {};
  const sy = ac.sync || {};
  if (tab === 'accounts') {
    if (!ac.enabled) { main.append(card('SIP accounts are off', h('p', null, 'Turn them on under Settings.'), btn('Settings', 'btn-blue', () => { location.hash = '#/accounts/settings'; }))); return; }
    const [r, sync] = await Promise.all([api.get('/api/v1/accounts'), api.get('/api/v1/accounts/sync')]);
    const syncNow = async () => {
      const st = await act(() => api.post('/api/v1/accounts/sync'));
      toast(`Synced: ${st.added} added, ${st.updated} changed, ${st.removed} removed`); route();
    };
    main.append(kicker('Accounts', `${r.accounts.length} accounts, realm ${r.realm}`, h('div', { class: 'btn-row' }, sync.configured ? btn('Sync now', 'btn-ghost', syncNow) : null,
      btn('Import CSV', 'btn-ghost', importAccounts), btn('Add account', 'btn-lime', () => editAccount()))),
      sync.configured ? syncLine(sync.last) : null,
      table([{ label: 'Account', render: (a) => h('div', null, h('b', { class: 'mono' }, a.username), a.name && h('div', { class: 'muted small' }, a.name)) },
        { label: 'Number', render: (a) => a.number ? h('span', { class: 'mono' }, a.number) : none() },
        { label: 'State', render: (a) => [!a.enabled && pill('disabled', 'warn'), a.pstn ? pill('PSTN', 'info') : pill('on-net only'),
          a.bindings.length ? pill(`${a.bindings.length} registered`, 'ok') : pill('not registered'), a.source === 'sync' ? pill('from the database') : null] },
        { label: 'Phones', render: (a) => h('div', { class: 'small' }, a.bindings.map((b) => h('div', { class: 'mono' }, `${b.received} ${b.proto}`, b.srtp ? ' · SRTP' : '',
          b.user_agent ? h('span', { class: 'muted' }, ' · ' + b.user_agent) : null, ' · ', fmt.until(b.expires)))) }],
      r.accounts, { empty: 'No accounts yet.', onRow: (a) => editAccount(a) }));
  } else {
    main.append(...settingsForm([
      fieldset('SIP accounts', toggle('enabled', ac.enabled, 'Serve SIP accounts (a restart applies this switch)'),
        grid(field('SIP domain', inp('domain', ac.domain, { placeholder: 'voice.example.com' }), 'What phones are configured with'),
          field('Digest realm', inp('realm', ac.realm), 'Keep the old registrar\'s realm to keep stored passwords'),
          field('S-CSCF', inp('scscf', ac.scscf))),
        field('Listeners', listenerChooser('listeners', ac.listeners), 'For example UDP and TCP 5060 and 6070, TLS 5061')),
      fieldset('Phones behind NAT',
        grid(field('Keepalive', inp('keepalive', ac.keepalive), 'For example 25s; 0s turns it off'), field('Media', sel('media', ac.media || 'none', [['none', 'Direct'], ['builtin', 'Anchored at the relay']])),
          field('Relay interface facing phones', inp('miface', ac.media_interface)), field('Most phones per account', num('maxc', ac.max_contacts))),
        toggle('transcode', ac.transcode, 'Transcode when a phone and the far end share no codec')),
      fieldset('Encrypted media and ringback', h('p', { class: 'explain' }, 'With media anchored at the relay. SRTP (SDES): the relay decrypts what phones send and encrypts what they receive; the rest of the network sees plain RTP. Ringback fills the silence while the far end sends early media without audio (carriers that answer 183 and play nothing).'),
        grid(field('SRTP', sel('srtp', ac.srtp || 'auto', [['auto', 'With phones that use it (registered over TLS, or seen offering it)'], ['always', 'Offer it to every phone'], ['off', 'Leave SRTP alone (end to end)']]))),
        toggle('early_ringback', ac.early_ringback !== false, 'Play ringback while the far end\'s early media is silent')),
      fieldset('Sync from PostgreSQL', h('p', { class: 'explain' }, 'Read the accounts from a table every interval, such as Home Voice\'s voice_subscriber (the table Kamailio\'s auth_db reads). Columns are taken by name: username, and ha1 or password; number, name, enabled, pstn and max_contacts when present. Accounts from the table are added, changed and removed with it; accounts made here stay. The session is read-only.'),
        grid(field('Database', inp('sync_dsn', sy.dsn, { placeholder: 'postgres://hyperion@127.0.0.1:5432/scscf?sslmode=require' }), 'Empty: no sync'),
          field('Password', inp('sync_pw', sy.password, { type: 'password', autocomplete: 'new-password' })),
          field('or password file', inp('sync_pwfile', sy.password_file, { placeholder: '/etc/hyperion-ims/db-password' }))),
        grid(field('Query', inp('sync_query', sy.query, { placeholder: 'SELECT * FROM voice_subscriber' })), field('Every', inp('sync_every', sy.interval, { placeholder: '1m' }))))],
    (c, f) => {
      const dsn = val(f, 'sync_dsn');
      c.accounts = { ...ac, enabled: val(f, 'enabled'), domain: val(f, 'domain'), realm: val(f, 'realm'), scscf: val(f, 'scscf'), listeners: checked(f, 'listeners'),
        keepalive: val(f, 'keepalive') || '25s', media: val(f, 'media'), media_interface: val(f, 'miface'), max_contacts: intv(f, 'maxc') || 5, transcode: val(f, 'transcode'),
        srtp: val(f, 'srtp'), early_ringback: val(f, 'early_ringback'),
        sync: dsn ? { dsn, password: $('[name=sync_pw]', f).value, password_file: val(f, 'sync_pwfile'), query: val(f, 'sync_query'), interval: val(f, 'sync_every') || '1m' } : {} };
    }, 'SIP accounts settings'));
  }
};

// syncLine says how the last sync from the accounts database went.
function syncLine(st) {
  if (!st) return h('p', { class: 'muted small' }, 'Not synced yet.');
  const when = fmt.ago(st.at);
  if (!st.ok) return h('p', { class: 'small', style: 'color:var(--danger)' }, `Sync failed ${when}: ${st.error}`);
  return h('div', { class: 'small muted' }, `Synced ${when}: ${st.rows} rows, ${st.added} added, ${st.updated} changed, ${st.removed} removed`,
    st.skipped ? h('span', { style: 'color:var(--warn)' }, `, ${st.skipped} skipped`) : null, ...(st.problems || []).map((p) => h('div', { class: 'mono' }, p)));
}

// importFreeSWITCH copies mod_voicemail mailboxes (messages, greetings,
// PINs) from FreeSWITCH files on this host.
function importFreeSWITCH() {
  const f = h('form', { class: 'form' },
    h('p', { class: 'explain' }, 'Messages keep their caller, time and heard state; greetings and PINs come too. Running it again skips what is already here. Paths are on the host Hyperion runs on.'),
    grid(field('Voicemail database', inp('db', '/usr/local/freeswitch/db/voicemail_default.db')),
      field('Storage directory', inp('storage', '/usr/local/freeswitch/storage/voicemail'), 'Where the recordings are'),
      field('Directory XML', inp('directory', '/usr/local/freeswitch/etc/freeswitch/directory'), 'For vm-password; empty to skip'),
      field('Only this domain', inp('domain', '', { placeholder: 'all domains' }))),
    field('Rename users', h('textarea', { name: 'map', rows: 2, placeholder: '1000 = 442079460567' }), 'Extensions to numbers, one per line'));
  const out = h('div');
  const run = async (dry) => {
    const map = {};
    (val(f, 'map') || '').split('\n').map((l) => l.split('=').map((x) => x.trim())).filter((p) => p.length === 2 && p[0]).forEach(([k, v]) => { map[k] = v; });
    const r = await act(() => api.post('/api/v1/tas/voicemail/import', { db: val(f, 'db'), storage: val(f, 'storage'), directory: val(f, 'directory'), domain: val(f, 'domain'), map, dry_run: dry }));
    out.replaceChildren(h('div', { class: 'chips' }, pill(`${r.mailboxes} mailboxes`, 'info'), pill(`${r.messages} messages${dry ? ' to import' : ' imported'}`, 'ok'),
      pill(`${r.existing} already here`), pill(`${r.greetings} greetings`), pill(`${r.pins} PINs`), r.skipped ? pill(`${r.skipped} skipped`, 'warn') : null),
      ...(r.problems || []).map((p) => h('div', { class: 'mono small' }, p)));
  };
  modal('Import FreeSWITCH voicemail', [f, out], (close) => [btn('Close', 'btn-ghost', () => { close(); route(); }),
    btn('Check', 'btn-ghost', () => run(true)), btn('Import', 'btn-blue', () => run(false))], true);
}

function editAccount(a) {
  const isNew = !a; a = a || { enabled: true, pstn: true };
  const f = h('form', { class: 'form' },
    grid(field('Number', inp('number', a.number, { placeholder: '+442079460567' })), field('Username', inp('username', a.username, { readonly: !isNew, placeholder: 'defaults to the number' })),
      field('Name', inp('name', a.name)), field(isNew ? 'Password' : 'New password', inp('password', '', { type: 'password', autocomplete: 'new-password' }), isNew ? 'Leave empty to have a strong one made' : 'Leave empty to keep it')),
    toggle('enabled', a.enabled, 'Enabled'), toggle('pstn', a.pstn, 'May call numbers outside the network'));
  modal(isNew ? 'Add a SIP account' : 'SIP account ' + a.username, f, (close) => [
    !isNew && btn('Remove', 'btn-danger', () => confirmBox('Remove account', `Remove ${a.username}? Its phones stop working.`, 'Remove', async () => {
      await act(() => api.del('/api/v1/accounts/' + enc(a.username)), 'Account removed'); close(); route(); })),
    btn('Cancel', 'btn-ghost', close),
    btn('Save', 'btn-blue', async () => {
      if (isNew) {
        const r = await act(() => api.post('/api/v1/accounts', { number: val(f, 'number'), username: val(f, 'username'), name: val(f, 'name'),
          password: $('[name=password]', f).value, enabled: val(f, 'enabled'), pstn: val(f, 'pstn') }));
        close(); showPhoneSettings(r); route();
        return;
      }
      await act(() => api.put('/api/v1/accounts/' + enc(a.username), { number: val(f, 'number'), name: val(f, 'name'), password: val(f, 'password'), enabled: val(f, 'enabled'), pstn: val(f, 'pstn') }), 'Account saved');
      close(); route();
    })]);
}

// showPhoneSettings shows a new account's settings, with its password
// this once.
function showPhoneSettings(r) {
  const st = r.settings || {};
  const lines = [`Username: ${r.account.username}`, `Authentication name: ${r.account.username}`, `Password: ${r.password}`, `Domain: ${st.domain}`,
    ...(st.servers || []).map((x) => `Server (${x.transport}): ${x.host}:${x.port}`), `Number: ${r.account.number || ''}`];
  const text = lines.join('\n');
  modal('Account ' + r.account.username + ' created', [
    h('p', null, 'Set the phone up with these. The password is shown only now: store it or give it to the customer.'),
    h('pre', { class: 'mono' }, text), ...(st.notes || []).map((n) => h('p', { class: 'small muted' }, n))],
  (close) => [btn('Copy', 'btn-ghost', async () => { try { await navigator.clipboard.writeText(text); toast('Copied'); } catch { toast('Copy it by hand'); } }), btn('Done', 'btn-blue', close)]);
}

// ---------------------------------------------------------------- API keys
async function apiKeysTab(main) {
  const r = await api.get('/api/v1/apikeys');
  main.append(kicker('Programs', 'API keys', btn('Create key', 'btn-lime', () => createKey(r.scopes))),
    h('p', { class: 'muted' }, 'Provisioning and billing systems call the API with "Authorization: Bearer <key>". Scopes: read (status, registrations, calls, call records and events; not the configuration, recordings, voicemail, faxes or traces), accounts (SIP accounts), services (subscribers\' services, voicemail and faxes), content (recordings, voicemail and faxes), trace (SIP traces), admin (everything). Only a hash of each key is kept.'),
    table([{ label: 'Name', render: (k) => h('b', null, k.name) }, { label: 'Scopes', render: (k) => h('div', { class: 'chips' }, k.scopes.map((x) => pill(x, x === 'admin' ? 'warn' : 'info'))) },
      { label: 'Created', render: (k) => fmt.time(k.created) },
      { label: '', render: (k) => btn('Delete', 'btn-danger', () => confirmBox('Delete key', `Programs using ${k.name} stop working at once.`, 'Delete', async () => {
        await act(() => api.del('/api/v1/apikeys/' + enc(k.name)), 'Key deleted'); route(); })) }],
    r.keys, { empty: 'No API keys.' }));
}

function createKey(scopes) {
  const f = h('form', { class: 'form' }, field('Name', inp('name', '', { placeholder: 'home-voice-provisioning' })),
    field('Scopes', h('div', { class: 'chips' }, scopes.map((x) => h('label', { class: 'chip' }, h('input', { type: 'checkbox', name: 'scope', value: x, checked: x === 'accounts' }), ' ' + x)))));
  modal('Create an API key', f, (close) => [btn('Cancel', 'btn-ghost', close), btn('Create', 'btn-blue', async () => {
    const chosen = [...f.querySelectorAll('[name=scope]:checked')].map((x) => x.value);
    const r = await act(() => api.post('/api/v1/apikeys', { name: val(f, 'name'), scopes: chosen }));
    close();
    modal('Key ' + r.name, [h('p', null, r.note), h('pre', { class: 'mono' }, r.key)], (c2) => [btn('Done', 'btn-blue', () => { c2(); route(); })]);
  })]);
}

function importAccounts() {
  const ta = h('textarea', { rows: 10, class: 'mono', placeholder: 'username,ha1,enabled,pstn\n442079460567,0123456789abcdef0123456789abcdef,1,1' });
  modal('Import SIP accounts', [h('p', null, 'CSV with a header row: username, and password or ha1 (MD5 of username:realm:password, as Kamailio stores it); optionally number, name, enabled, pstn.'), ta],
    (close) => [btn('Cancel', 'btn-ghost', close), btn('Import', 'btn-blue', async () => {
      const r = await act(() => api.req('POST', '/api/v1/accounts/import', ta.value, 'text/csv'));
      toast(`Imported ${r.imported} accounts`); close(); route();
    })], true);
}

// ---------------------------------------------------------------- routing
PAGES.routing = async (page, tab = 'trunks') => {
  const nav = localNav([['trunks', 'Trunks'], ['rules', 'Routing rules'], ['numbers', 'Numbers and voicemail'], ['test', 'Route tester']], tab, (t) => { location.hash = '#/routing/' + t; });
  const main = h('div', { class: 'shell' });
  page.replaceChildren(phead({ eyebrow: 'Routing', title: 'Trunks and routing rules',
    lead: 'Declarative routing replaces route scripts: numbers are normalised to E.164, on-net numbers go to the home network, and ordered rules pick trunks with automatic failover.' }), nav, h('main', null, main));
  const cfg = state.cfg;
  if (tab === 'trunks') {
    const r = await api.get('/api/v1/trunks');
    main.append(kicker('Interconnects', 'Trunks', btn('Add trunk', 'btn-lime', () => editTrunk())),
      table([
        { label: 'Trunk', render: (t) => h('div', null, h('b', null, t.name || t.id), h('div', { class: 'muted mono small' }, `${t.id} · ${t.transport} ${t.address}`)) },
        { label: 'State', render: (t) => !t.enabled ? pill('disabled') : h('div', { class: 'chips' }, t.register ? statePill(t.registered ? 'registered' : 'unregistered') : null,
          t.options_ping && t.options_ping !== '0s' ? statePill(t.healthy ? 'up' : 'down') : null) },
        { label: 'Registration', render: (t) => t.register ? (t.registration_error ? h('span', { class: 'small', style: 'color:var(--danger)' }, t.registration_error) : t.registered_until ? fmt.until(t.registered_until) : none()) : h('span', { class: 'muted' }, 'IP trust') },
        { label: 'Calls', cls: 'num', render: (t) => `${t.active_calls} active · ${fmt.n(t.total_calls)} total · ${fmt.n(t.failed_calls)} failed` },
        { label: 'Numbers', render: (t) => h('span', { class: 'small' }, `dial ${t.dial_format}, caller ID ${t.cli_format}`) },
        { label: 'Media', render: (t) => [t.anchor_media && pill(t.require_media_relay ? 'relay required' : 'anchored', 'info'), t.transcode && pill('transcoded', 'ok'), t.codecs?.length ? pill(t.codecs.join('/')) : null] }],
      r.items, { empty: 'No trunks yet.', onRow: (t) => editTrunk(cfg.routing.trunks.find((x) => x.id === t.id)) }));
  } else if (tab === 'rules') {
    const rules = [...(cfg.routing.rules || [])].sort((a, b) => a.priority - b.priority);
    const trunkName = (id) => cfg.routing.trunks?.find((t) => t.id === id)?.name || id;
    const describe = (r) => {
      const m = r.match || {}, parts = [];
      if (m.direction) parts.push(m.direction === 'inbound' ? 'calls from trunks' : 'calls from subscribers');
      if (m.prefixes?.length) parts.push('numbers starting ' + m.prefixes.join(' or '));
      if (m.number) parts.push('numbers matching ' + m.number);
      if (m.from) parts.push('callers matching ' + m.from);
      if (m.trunk) parts.push('arriving on ' + trunkName(m.trunk));
      if (m.source?.length) parts.push('from ' + m.source.join(', '));
      if (m.emergency != null) parts.push(m.emergency ? 'emergency calls' : 'non-emergency calls');
      if (m.days?.length) parts.push('on ' + m.days.join(', '));
      if (m.hours) parts.push('between ' + m.hours);
      const what = { route: 'route to ' + (r.trunks || []).map(trunkName).join(', then '), reject: `reject with ${r.code} ${r.reason || ''}`, voicemail: 'send to voicemail', onnet: 'deliver on-net' }[r.action] || r.action;
      return [h('b', null, r.name || r.id), ' ', !r.enabled && pill('disabled', 'warn'), h('div', null, (parts.length ? 'When ' + parts.join(', ') : 'Always') + ': ' + what,
        r.rewrite ? ` (rewrite ${r.rewrite.pattern} → ${r.rewrite.replacement})` : '')];
    };
    main.append(kicker('Policy', 'Routing rules', btn('Add rule', 'btn-lime', () => editRule())),
      h('p', { class: 'muted' }, 'Rules are checked in priority order for calls that are not on-net (and for calls arriving from trunks). The first match wins; no match sends the call to the home network.'),
      rules.length ? h('div', { class: 'rules' }, rules.map((r) => h('div', { class: 'rule-row' }, h('div', { class: 'rule-prio' }, r.priority), h('div', { class: 'rule-desc' }, describe(r)),
        h('div', { class: 'btn-row' }, btn('Edit', 'btn-ghost btn-sm', () => editRule(r)))))) : h('div', { class: 'rules' }, h('div', { class: 'empty' }, 'No rules: every number is offered to the home network.')));
  } else if (tab === 'numbers') {
    const ims = cfg.ims, rt = cfg.routing, vm = rt.voicemail || {};
    main.append(...settingsForm([
      fieldset('Number plan',
        grid(field('Country code', inp('cc', ims.country_code), 'E.164 country code, for example 44'),
          field('National prefix', inp('np', ims.national_prefix), 'Trunk prefix dialled nationally, for example 0'),
          field('International prefix', inp('ip', ims.international_prefix), 'For example 00')),
        field('On-net prefixes', inp('onnet', csv(rt.on_net)), 'E.164 prefixes served by this network (comma separated): calls go to the home network before any rule'),
        toggle('fallback', rt.fallback_to_rules, 'If the home network does not know a number (404/604), try the routing rules')),
      fieldset('Voicemail',
        toggle('vm_enabled', vm.enabled, 'Divert unanswered calls to voicemail'),
        grid(field('Voicemail platform', inp('vm_uri', vm.uri, { placeholder: 'sip:vm@voicemail.example' })),
          field('Reach it through trunk', sel('vm_trunk', vm.trunk, [['', 'Direct (DNS / hosts)'], ...(rt.trunks || []).map((t) => [t.id, t.name || t.id])])),
          field('No-answer timeout', inp('vm_noanswer', vm.no_answer), 'Ring time before diverting, for example 25s')),
        h('div', { class: 'chips' }, ['busy', 'no-answer', 'unavailable'].map((c) => chk('vm_on', (vm.on || []).includes(c), c, c))))],
    (c, f) => {
      c.ims.country_code = val(f, 'cc'); c.ims.national_prefix = val(f, 'np'); c.ims.international_prefix = val(f, 'ip');
      c.routing.on_net = list(f, 'onnet'); c.routing.fallback_to_rules = val(f, 'fallback');
      c.routing.voicemail = { enabled: val(f, 'vm_enabled'), uri: val(f, 'vm_uri'), trunk: val(f, 'vm_trunk'), no_answer: val(f, 'vm_noanswer') || '25s', on: checked(f, 'vm_on') };
    }, 'Number plan and voicemail'));
  } else {
    const outBox = h('div', { class: 'tester-out' });
    const f = h('form', { class: 'form', onsubmit: async (e) => {
      e.preventDefault();
      const r = await act(() => api.post('/api/v1/routing/test', { number: val(f, 'number'), from: val(f, 'from'), direction: val(f, 'direction'), source: val(f, 'source'), trunk: val(f, 'trunk') }));
      outBox.replaceChildren(card('Result', kv([['Normalised', h('span', { class: 'mono' }, numberLabel(r.normalised))], ['On-net', r.on_net ? 'yes' : 'no'],
        ['Outcome', h('b', null, r.outcome)], ['Rules checked', h('div', { class: 'mono-list' }, (r.trail || []).map((t) => h('div', null, t)))]])));
    } },
    grid(field('Dialled number', inp('number', '', { placeholder: '07700 900123 or +447700900123', required: true })),
      field('Caller', inp('from', '', { placeholder: 'sip:+447700900001@…' })),
      field('Direction', sel('direction', 'originating', [['originating', 'From a subscriber'], ['inbound', 'From a trunk']])),
      field('Source address', inp('source', '', { placeholder: 'for source rules' })),
      field('Inbound trunk', sel('trunk', '', [['', 'None'], ...(cfg.routing.trunks || []).map((t) => [t.id, t.name || t.id])]))),
    h('div', { class: 'btn-row' }, h('button', { class: 'btn btn-blue', type: 'submit' }, 'Test route')));
    main.append(kicker('Dry run', 'Route tester'), card(null,
      h('p', { class: 'muted' }, 'Routing hooks are skipped. Open a routing rule to compare unsaved edits on a batch of synthetic calls.'), f), outBox);
  }
};

function editTrunk(t) {
  const isNew = !t;
  t = t ? clone(t) : { id: '', name: '', enabled: true, address: '', transport: 'udp', cli_format: 'e164', dial_format: 'e164', register_expires: 3600, codecs: [], inbound_ips: [], dids: [], headers: [] };
  const formats = [['e164', 'E.164 (447700900123)'], ['plus', 'With + (+447700900123)'], ['national', 'National (07700900123)'], ['asis', 'As dialled']];
  const f = h('form', { class: 'form' },
    grid(field('Id', inp('id', t.id, { readonly: !isNew, required: true }), 'Short identifier used by rules'), field('Name', inp('name', t.name)),
      field('Address', inp('address', t.address, { placeholder: 'sip.carrier.example:5060', required: true })),
      field('Transport', sel('transport', t.transport, ['udp', 'tcp', 'tls'])),
      field('S-CSCF listener', sel('listener', t.listener, [['', 'Default'], ...(state.cfg.listeners || []).filter((l) => (state.cfg.scscf.listeners || []).includes(l.name)).map((l) => [l.name, l.name])]))),
    toggle('enabled', t.enabled, 'Enabled'),
    fieldset('Authentication',
      grid(field('Username', inp('username', t.username)), field('Password', h('input', { type: 'password', name: 'password', value: t.password || '', autocomplete: 'new-password' }), 'Left as ******** keeps the stored password'),
        field('Auth username', inp('auth_user', t.auth_user), 'If different from the username'), field('Realm', inp('realm', t.realm))),
      toggle('register', t.register, 'Register with the carrier'), field('Registration expiry (s)', num('register_expires', t.register_expires)),
      field('Health check (OPTIONS interval)', inp('options_ping', t.options_ping, { placeholder: '30s, empty to disable' }))),
    fieldset('Numbers and identity',
      grid(field('Dial format', sel('dial_format', t.dial_format, formats)), field('Caller ID format', sel('cli_format', t.cli_format, formats)),
        field('From domain', inp('from_domain', t.from_domain, { placeholder: 'defaults to the trunk host' }))),
      toggle('send_pai', t.send_pai, 'Send P-Asserted-Identity'), toggle('honour_privacy', t.honour_privacy, 'Honour caller privacy (anonymous From)'),
      field('Inbound DIDs', h('textarea', { name: 'dids', rows: 3, placeholder: '442079460567 = sip:+447700900001@ims.example' }, (t.dids || []).map((d) => `${d.did} = ${d.impu}`).join('\n')),
        'Map carrier numbers to subscriber identities, one per line')),
    fieldset('Media and limits',
      toggle('anchor_media', t.anchor_media, 'Anchor media through the relay'),
      toggle('require_media_relay', t.require_media_relay, 'Require the relay on outbound calls and backup trunks (needs anchored media)'),
      toggle('transcode', t.transcode, 'Transcode: offer the carrier only the codecs below and translate (AMR-WB phones to G.711 carriers) instead of refusing the call'),
      toggle('early_ringback', t.early_ringback, 'Play ringback while the carrier\'s early media is silent (needs anchored media)'),
      grid(field('Allowed codecs', inp('codecs', csv(t.codecs), { placeholder: 'PCMA, PCMU (empty: any)' })), field('Maximum calls', num('max_calls', t.max_calls)),
        field('Inbound addresses', inp('inbound_ips', csv(t.inbound_ips), { placeholder: 'IPs or CIDRs the carrier calls from' })))));
  modal(isNew ? 'Add trunk' : 'Trunk ' + (t.name || t.id), f, (close) => [
    !isNew && btn('Delete', 'btn-danger', () => confirmBox('Delete trunk?', 'Rules that use this trunk must be changed first.', 'Delete', async () => {
      const c = clone(state.cfg); c.routing.trunks = c.routing.trunks.filter((x) => x.id !== t.id);
      if (await applyCfg(c, 'Delete trunk ' + t.id)) { close(); route(); }
    })),
    h('span', { class: 'spacer' }), btn('Cancel', 'btn-ghost', close),
    btn(isNew ? 'Add trunk' : 'Apply', 'btn-blue', async () => {
      const n = { ...t, id: val(f, 'id'), name: val(f, 'name'), enabled: val(f, 'enabled'), address: val(f, 'address'), transport: val(f, 'transport'), listener: val(f, 'listener'),
        username: val(f, 'username'), password: $('[name=password]', f).value, auth_user: val(f, 'auth_user'), realm: val(f, 'realm'), register: val(f, 'register'),
        register_expires: intv(f, 'register_expires'), options_ping: val(f, 'options_ping') || '0s', dial_format: val(f, 'dial_format'), cli_format: val(f, 'cli_format'),
        from_domain: val(f, 'from_domain'), send_pai: val(f, 'send_pai'), honour_privacy: val(f, 'honour_privacy'), anchor_media: val(f, 'anchor_media'), require_media_relay: val(f, 'require_media_relay'), transcode: val(f, 'transcode'),
        early_ringback: val(f, 'early_ringback'), codecs: list(f, 'codecs'), max_calls: intv(f, 'max_calls'), inbound_ips: list(f, 'inbound_ips'),
        dids: (val(f, 'dids') || '').split('\n').map((l) => l.split('=').map((x) => x.trim())).filter((p) => p.length === 2 && p[0]).map(([did, impu]) => ({ did, impu })) };
      const c = clone(state.cfg);
      c.routing.trunks = c.routing.trunks || [];
      if (isNew) c.routing.trunks.push(n); else c.routing.trunks = c.routing.trunks.map((x) => x.id === t.id ? n : x);
      if (await applyCfg(c, (isNew ? 'Add' : 'Update') + ' trunk ' + n.id)) { close(); route(); }
    })], true);
}

// Keep the editor and preview on the same draft, including rule fields which
// have no control here, such as header operations and portability filters.
function readRuleDraft(f, original) {
  const tri = (v) => v === '' ? null : v === 'true';
  const rule = { ...original, id: val(f, 'id'), name: val(f, 'name'), enabled: val(f, 'enabled'), priority: intv(f, 'priority'),
    action: val(f, 'action'), trunks: list(f, 'trunks'), code: intv(f, 'code') || undefined, reason: val(f, 'reason') || undefined, charge: tri(val(f, 'charge')),
    match: { ...original.match, direction: val(f, 'direction'), prefixes: list(f, 'prefixes'), number: val(f, 'number'), from: val(f, 'from'),
      source: list(f, 'source'), trunk: val(f, 'trunk'), emergency: tri(val(f, 'emergency')), days: list(f, 'days'), hours: val(f, 'hours') } };
  if (val(f, 'rw_pattern')) rule.rewrite = { pattern: val(f, 'rw_pattern'), replacement: val(f, 'rw_repl') };
  else delete rule.rewrite;
  return rule;
}

function showRouteReplay(replay) {
  const actions = { local_prefix: 'Home prefix', onnet: 'On-net', none: 'No match, try home network', route: 'Send to trunks', reject: 'Reject', voicemail: 'Voicemail' };
  const side = (d) => h('div', null,
    h('b', null, actions[d.action] || d.action, d.code ? ' ' + d.code : ''), d.rule && h('div', null, 'Rule ' + d.rule),
    h('div', { class: 'mono' }, d.number),
    (d.trunks || []).map((tr, i) => h('div', null, (i + 1) + '. ' + tr.id + '  ' + tr.dialled, !tr.enabled && pill('disabled', 'warn'))),
    d.charge != null && h('div', null, d.charge ? 'Online charging' : 'No online charging'),
    d.record && h('div', null, 'Recording requested'),
    d.trail?.length > 0 && h('details', null, h('summary', null, 'Rules checked'), d.trail.map((line) => h('div', { class: 'mono' }, line))));
  return h('div', { class: 'form' },
    h('b', null, replay.changed + ' of ' + replay.results.length + ' sample decisions changed'),
    h('small', { class: 'muted' }, 'Evaluated on the selected node at ' + replay.when),
    (replay.warnings || []).map((msg) => h('small', { class: 'muted' }, msg)),
    table([{ label: 'Normalised number', render: (r) => h('span', { class: 'mono' }, numberLabel(r.normalised)) },
      { label: 'Active rules', render: (r) => side(r.active) }, { label: 'Unsaved rules', render: (r) => side(r.candidate) },
      { label: 'Changes', render: (r) => r.changes.length ? r.changes.join(', ') : 'Unchanged' }], replay.results));
}

function addRuleReplay(f, readRules, trunkOpts) {
  const result = h('div', { 'aria-live': 'polite' });
  let revision = 0;
  f.addEventListener('input', () => { revision++; result.replaceChildren(); });
  const preview = btn('Compare routes', 'btn-ghost', async () => {
    const current = ++revision;
    const numbers = list(f, 'sample_numbers');
    if (!numbers.length || numbers.length > 32) {
      result.replaceChildren('Enter 1 to 32 synthetic numbers.');
      return;
    }
    const direction = val(f, 'sample_direction');
    const calls = numbers.map((number) => ({ number, direction, from: val(f, 'sample_from'), source: val(f, 'sample_source'),
      trunk: direction === 'inbound' ? val(f, 'sample_trunk') : '', routing_number: direction === 'originating' ? val(f, 'sample_rn') : '' }));
    const at = val(f, 'sample_time');
    preview.disabled = true;
    result.replaceChildren('Checking the draft…');
    try {
      const rules = readRules().map(({ headers, ...rule }) => rule);
      const response = await api.post('/api/v1/routing/preview', { calls, rules, inherit_headers: true, when: at ? new Date(at).toISOString() : undefined });
      if (current === revision) result.replaceChildren(showRouteReplay(response));
    } catch (err) {
      if (current === revision) result.replaceChildren(err.message);
    } finally { preview.disabled = false; }
  });
  f.append(h('details', null, h('summary', null, 'Preview calls before applying'),
    fieldset('Synthetic calls',
      h('p', { class: 'muted' }, 'Use invented numbers only. Compare the current rules with this unsaved edit using the active number plan and trunks. No calls are placed or settings saved.'),
      field('Dialled numbers', h('textarea', { name: 'sample_numbers', rows: 2, placeholder: '020 7946 0123, 07700 900123' }), 'Up to 32 numbers, separated by commas or new lines'),
      grid(field('Direction', sel('sample_direction', 'originating', [['originating', 'From a subscriber'], ['inbound', 'From a trunk']])),
        field('Inbound trunk', sel('sample_trunk', '', [['', 'Choose for inbound calls'], ...trunkOpts])),
        field('Caller', inp('sample_from', ''), 'Subscriber identity or inbound caller number'),
        field('Source IP', inp('sample_source', '', { placeholder: '192.0.2.10' })),
        field('Portability routing number', inp('sample_rn', ''), 'Optional for originating calls'),
        field('Call time', inp('sample_time', '', { type: 'datetime-local' }), 'Your local time. Leave blank for now.')),
      h('div', { class: 'btn-row' }, preview), result)));
}

function editRule(r) {
  const isNew = !r;
  const rules = state.cfg.routing.rules || [];
  r = r ? clone(r) : { id: '', name: '', enabled: true, priority: (Math.max(0, ...rules.map((x) => x.priority)) + 10), match: { direction: 'originating' }, action: 'route', trunks: [] };
  const m = r.match || {};
  const trunkOpts = (state.cfg.routing.trunks || []).map((t) => [t.id, t.name || t.id]);
  const f = h('form', { class: 'form' },
    grid(field('Id', inp('id', r.id, { readonly: !isNew, required: true })), field('Name', inp('name', r.name)), field('Priority', num('priority', r.priority), 'Lower runs first')),
    toggle('enabled', r.enabled, 'Enabled'),
    fieldset('When',
      grid(field('Direction', sel('direction', m.direction, [['', 'Any'], ['originating', 'From subscribers'], ['inbound', 'From trunks']])),
        field('Number prefixes', inp('prefixes', csv(m.prefixes), { placeholder: '44, 447 (E.164 without +)' })),
        field('Number pattern', inp('number', m.number, { placeholder: 'regular expression' })),
        field('Caller pattern', inp('from', m.from, { placeholder: 'regular expression' })),
        field('Source addresses', inp('source', csv(m.source), { placeholder: 'CIDRs' })),
        field('Inbound trunk', sel('trunk', m.trunk, [['', 'Any'], ...trunkOpts])),
        field('Emergency', sel('emergency', m.emergency == null ? '' : String(m.emergency), [['', 'Any'], ['true', 'Emergency only'], ['false', 'Not emergency']])),
        field('Days', inp('days', csv(m.days), { placeholder: 'mon, tue, …' })), field('Hours', inp('hours', m.hours, { placeholder: '08:00-18:00' })))),
    fieldset('Then',
      grid(field('Action', sel('action', r.action, [['route', 'Route to trunks'], ['reject', 'Reject'], ['voicemail', 'Voicemail'], ['onnet', 'Deliver on-net']])),
        field('Trunks in failover order', inp('trunks', csv(r.trunks), { placeholder: trunkOpts.map((t) => t[0]).join(', ') })),
        field('Reject code', num('code', r.code), '400-699'), field('Reject reason', inp('reason', r.reason)),
        field('Rewrite pattern', inp('rw_pattern', r.rewrite?.pattern, { placeholder: '^44(.*)' })), field('Rewrite to', inp('rw_repl', r.rewrite?.replacement, { placeholder: '0$1' })),
        field('Charge with Ro', sel('charge', r.charge == null ? '' : String(r.charge), [['', 'Default'], ['true', 'Yes'], ['false', 'No']])))));
  const withDraft = (draft) => isNew ? [...rules, draft] : rules.map((x) => x.id === r.id ? draft : x);
  addRuleReplay(f, () => withDraft(readRuleDraft(f, r)), trunkOpts);
  modal(isNew ? 'Add routing rule' : 'Rule ' + (r.name || r.id), f, (close) => [
    !isNew && btn('Delete', 'btn-danger', () => confirmBox('Delete this rule?', 'Calls it matched fall through to the next rule.', 'Delete', async () => {
      const c = clone(state.cfg); c.routing.rules = c.routing.rules.filter((x) => x.id !== r.id);
      if (await applyCfg(c, 'Delete rule ' + r.id)) { close(); route(); }
    })),
    h('span', { class: 'spacer' }), btn('Cancel', 'btn-ghost', close),
    btn(isNew ? 'Add rule' : 'Apply', 'btn-blue', async () => {
      const n = readRuleDraft(f, r);
      const c = clone(state.cfg);
      c.routing.rules = withDraft(n);
      if (await applyCfg(c, (isNew ? 'Add' : 'Update') + ' rule ' + n.id)) { close(); route(); }
    })], true);
}

// ---------------------------------------------------------------- CSCFs
const diaFields = (d, prefix) => grid(field('Origin-Host', inp(prefix + '_oh', d?.origin_host)), field('Origin-Realm', inp(prefix + '_or', d?.origin_realm)),
  field('Diameter listener', inp(prefix + '_listen', d?.listen, { placeholder: 'optional, tcp://0.0.0.0:3869' })));
const readDia = (f, prefix) => ({ origin_host: val(f, prefix + '_oh'), origin_realm: val(f, prefix + '_or'), listen: val(f, prefix + '_listen') });
const regFields = (r, prefix) => grid(field('Minimum expiry (s)', num(prefix + '_min', r?.min_expires)), field('Maximum expiry (s)', num(prefix + '_max', r?.max_expires)),
  field('Default expiry (s)', num(prefix + '_def', r?.default_expires)));
const readReg = (f, prefix) => ({ min_expires: intv(f, prefix + '_min'), max_expires: intv(f, prefix + '_max'), default_expires: intv(f, prefix + '_def') });
const anchorOpts = [['none', 'No anchoring'], ['builtin', 'Built-in relay'], ['rtpengine', 'rtpengine']];

PAGES.functions = async (page, tab = 'pcscf') => {
  const nav = localNav([['pcscf', 'P-CSCF'], ['icscf', 'I-CSCF'], ['scscf', 'S-CSCF']], tab, (t) => { location.hash = '#/functions/' + t; });
  const c = state.cfg;
  const main = h('div', { class: 'shell' });
  const heads = { pcscf: ['Proxy CSCF', 'The UE\'s first hop: security agreement and IPsec, identity assertion, Service-Route enforcement, QoS over Rx and emergency handling.'],
    icscf: ['Interrogating CSCF', 'Finds the S-CSCF for each user through the HSS (UAR/LIR) and re-selects when one fails.'],
    scscf: ['Serving CSCF', 'Registrar and service control: IMS AKA, reg event, iFC application servers, routing to the home network, trunks and voicemail, Ro charging.'] };
  page.replaceChildren(phead({ eyebrow: 'Call session control', title: heads[tab][0], lead: heads[tab][1] }), nav, h('main', null, main));
  if (tab === 'pcscf') {
    const p = c.pcscf, ip = p.ipsec || {}, rx = p.rx || {}, em = p.emergency || {};
    main.append(...settingsForm([
      fieldset('Function', toggle('enabled', p.enabled, 'Run the P-CSCF on this node (takes effect after a restart)'),
        field('Listeners', listenerChooser('listeners', p.listeners), 'Sockets UEs reach the P-CSCF on'),
        grid(field('Core listener', sel('core', p.core_listener, [['', 'First listener'], ...(p.listeners || []).map((l) => [l, l])]), 'Used towards the I-CSCF and S-CSCF'),
          field('Next hop for REGISTER', inp('icscf', p.icscf, { placeholder: 'sip:' + c.ims.domain })), field('Aliases', inp('aliases', csv(p.aliases), { placeholder: 'pcscf.' + c.ims.domain })))),
      fieldset('Security agreement (TS 33.203)', toggle('ipsec', ip.enabled, 'Offer IPsec to UEs (Security-Server)'),
        grid(field('Protected client port', num('port_c', ip.port_c)), field('Protected server port', num('port_s', ip.port_s)), field('Address on the UE side', inp('ipsec_addr', ip.address, { placeholder: 'defaults to the listener address' }))),
        h('div', { class: 'chips' }, ['hmac-sha-1-96', 'hmac-md5-96'].map((a) => chk('integrity', (ip.integrity || []).includes(a), a, a)),
          ['null', 'aes-cbc', 'des-ede3-cbc'].map((a) => chk('encryption', (ip.encryption || []).includes(a), 'ealg ' + a, a))),
        field('Requests and replies outside the security association',
          sel('unprotected', p.unprotected, [['allow', 'Allow'], ['reject', 'Reject requests and drop replies']]),
          'For protected handsets, the reject policy returns 403 for affected requests. It silently discards affected ACKs and replies. This check exempts BYE so a call can end if protection is lost.')),
      fieldset('QoS over Rx', toggle('rx', rx.enabled, 'Request dedicated bearers from the PCRF for each call'),
        grid(field('PCRF realm', inp('pcrf_realm', rx.pcrf_realm)), field('PCRF host', inp('pcrf_host', rx.pcrf_host, { placeholder: 'optional' }))),
        h('p', { class: 'explain' }, 'If the PCRF refuses or does not answer, the call continues on the default bearer and the event is logged.'),
        toggle('sig_aar', rx.signalling_aar, 'Signalling AAR at registration (detects loss of the IMS bearer)'),
        toggle('release_abort', rx.release_on_abort, 'End calls (BYE to both parties) when the PCRF reports their media bearer lost'),
        toggle('dereg_loss', rx.dereg_on_bearer_loss, 'Deregister UEs when their IMS bearer is lost')),
      fieldset('Emergency calls', toggle('em', em.enabled, 'Detect emergency calls'),
        grid(field('Emergency numbers', inp('em_numbers', csv(em.numbers))), field('E-CSCF', inp('ecscf', em.ecscf, { placeholder: 'empty: redirect to CS with 380' })))),
      fieldset('UEs and NAT', h('p', { class: 'explain' }, 'Registration lifetimes are decided by the S-CSCF.'), toggle('nat', p.nat, 'UEs may be behind NAT (match by address and port)'),
        toggle('subscribe', p.subscribe_reg_event, 'Subscribe to each UE\'s registration state at the S-CSCF'),
        field('Media anchoring', sel('media', p.media, anchorOpts)),
        toggle('transcode', p.transcode, 'Transcode for phones and peers with no codec in common (built-in relay)'),
        field('Headers removed from UE requests', inp('strip', csv(p.headers?.strip_from_ue)))),
      fieldset('Diameter (Rx)', diaFields(p.diameter, 'dia'))],
    (cfg, f) => {
      const n = cfg.pcscf;
      n.enabled = val(f, 'enabled'); n.listeners = checked(f, 'listeners'); n.core_listener = val(f, 'core'); n.icscf = val(f, 'icscf'); n.aliases = list(f, 'aliases');
      n.ipsec = { ...n.ipsec, enabled: val(f, 'ipsec'), port_c: intv(f, 'port_c'), port_s: intv(f, 'port_s'), address: val(f, 'ipsec_addr'), integrity: checked(f, 'integrity'), encryption: checked(f, 'encryption') };
      n.unprotected = val(f, 'unprotected');
      n.rx = { enabled: val(f, 'rx'), pcrf_realm: val(f, 'pcrf_realm'), pcrf_host: val(f, 'pcrf_host'), signalling_aar: val(f, 'sig_aar'),
        release_on_abort: val(f, 'release_abort'), dereg_on_bearer_loss: val(f, 'dereg_loss') };
      n.emergency = { enabled: val(f, 'em'), numbers: list(f, 'em_numbers'), ecscf: val(f, 'ecscf') };
      n.nat = val(f, 'nat'); n.subscribe_reg_event = val(f, 'subscribe'); n.media = val(f, 'media'); n.transcode = val(f, 'transcode');
      n.headers = { strip_from_ue: list(f, 'strip') }; n.diameter = readDia(f, 'dia');
    }, 'P-CSCF settings'));
  } else if (tab === 'icscf') {
    const i = c.icscf;
    main.append(...settingsForm([
      fieldset('Function', toggle('enabled', i.enabled, 'Run the I-CSCF on this node (takes effect after a restart)'), field('Listeners', listenerChooser('listeners', i.listeners)),
        field('Aliases', inp('aliases', csv(i.aliases)))),
      fieldset('HSS', grid(field('HSS realm', inp('hss_realm', i.hss_realm)), field('HSS host', inp('hss_host', i.hss_host, { placeholder: 'optional' })))),
      fieldset('S-CSCF selection', h('p', { class: 'explain' }, 'Used when the HSS returns capabilities instead of a name. One per line: "sip:scscf1.example:6060 = 1, 2, 5" (capabilities optional). A co-located S-CSCF is always the last resort.'),
        h('textarea', { name: 'scscfs', rows: 4 }, (i.scscfs || []).map((x) => x.name + (x.capabilities?.length ? ' = ' + x.capabilities.join(', ') : '')).join('\n')),
        h('p', { class: 'explain' }, 'Numbers the HSS does not know are answered with 404; the S-CSCF can then try the routing rules (Routing, Numbers and voicemail).')),
      fieldset('Diameter (Cx)', diaFields(i.diameter, 'dia'))],
    (cfg, f) => {
      const n = cfg.icscf;
      n.enabled = val(f, 'enabled'); n.listeners = checked(f, 'listeners'); n.aliases = list(f, 'aliases'); n.hss_realm = val(f, 'hss_realm'); n.hss_host = val(f, 'hss_host');
      n.scscfs = val(f, 'scscfs').split('\n').map((l) => l.trim()).filter(Boolean).map((l) => { const [name, caps] = l.split('='); return { name: name.trim(), capabilities: (caps || '').split(',').map((x) => parseInt(x, 10)).filter(Number.isFinite) }; });
      n.diameter = readDia(f, 'dia');
    }, 'I-CSCF settings'));
  } else {
    const sc = c.scscf, au = sc.auth || {}, ch = sc.charging || {};
    main.append(...settingsForm([
      fieldset('Function', toggle('enabled', sc.enabled, 'Run the S-CSCF on this node (takes effect after a restart)'), field('Listeners', listenerChooser('listeners', sc.listeners)),
        grid(field('Server-Name', inp('name', sc.name), 'Must match the S-CSCF name the HSS assigns'), field('Aliases', inp('aliases', csv(sc.aliases))),
          field('I-CSCF for on-net calls', inp('icscf', sc.icscf, { placeholder: 'sip:' + c.ims.domain })))),
      fieldset('HSS', grid(field('HSS realm', inp('hss_realm', sc.hss_realm)), field('HSS host', inp('hss_host', sc.hss_host, { placeholder: 'optional' })))),
      fieldset('Authentication', grid(field('Default scheme', sel('scheme', au.default_scheme, ['Digest-AKAv1-MD5', 'Digest-AKAv2-SHA-256', 'SIP Digest'])),
        field('Challenge lifetime', inp('nonce_ttl', au.nonce_ttl)), field('Vectors per MAR', num('vectors', au.vectors))),
        toggle('skip_protected', au.skip_protected, 'Skip the challenge for re-registrations over an integrity protected channel')),
      fieldset('Registrar', regFields(sc.registration, 'reg'), field('Contacts per user', num('max_contacts', sc.max_contacts)),
        toggle('reg_event', sc.reg_event, 'Reg event package (RFC 3680 NOTIFY to UEs, P-CSCFs and application servers)'),
        toggle('third_party', sc.third_party_registration, 'Third-party registration to application servers named by iFCs')),
      fieldset('Application servers (ISC)', toggle('isc', sc.isc?.enabled, 'Evaluate initial filter criteria and route to application servers'),
        field('Application server timeout', inp('isc_timeout', sc.isc?.timeout), 'After this, the iFC default handling decides (continue or terminate)')),
      fieldset('Online charging (Ro)', toggle('ro', ch.enabled, 'Ask the OCS for credit (CCR-I/U/T)'),
        grid(field('OCS realm', inp('ocs_realm', ch.ocs_realm)), field('OCS host', inp('ocs_host', ch.ocs_host)), field('Charge', sel('scope', ch.scope, [['offnet', 'Calls leaving the network'], ['all', 'All calls']])),
          field('If the OCS is unreachable', sel('fail', ch.fail_policy, [['continue', 'Allow the call'], ['reject', 'Reject the call']])), field('Interim updates', inp('interim', ch.interim)),
          field('Service-Identifier', num('service_id', ch.service_id)), field('Rating-Group', num('rating_group', ch.rating_group)))),
      fieldset('Media', field('Anchor trunk calls through', sel('media', sc.media, anchorOpts))),
      fieldset('Diameter (Cx, Ro)', diaFields(sc.diameter, 'dia'))],
    (cfg, f) => {
      const n = cfg.scscf;
      n.enabled = val(f, 'enabled'); n.listeners = checked(f, 'listeners'); n.name = val(f, 'name'); n.aliases = list(f, 'aliases'); n.icscf = val(f, 'icscf');
      n.hss_realm = val(f, 'hss_realm'); n.hss_host = val(f, 'hss_host');
      n.auth = { default_scheme: val(f, 'scheme'), nonce_ttl: val(f, 'nonce_ttl'), vectors: intv(f, 'vectors'), skip_protected: val(f, 'skip_protected') };
      n.registration = readReg(f, 'reg'); n.max_contacts = intv(f, 'max_contacts'); n.reg_event = val(f, 'reg_event'); n.third_party_registration = val(f, 'third_party');
      n.isc = { enabled: val(f, 'isc'), timeout: val(f, 'isc_timeout') };
      n.charging = { enabled: val(f, 'ro'), ocs_realm: val(f, 'ocs_realm'), ocs_host: val(f, 'ocs_host'), scope: val(f, 'scope'), fail_policy: val(f, 'fail'), interim: val(f, 'interim'),
        service_id: intv(f, 'service_id'), rating_group: intv(f, 'rating_group') };
      n.media = val(f, 'media'); n.diameter = readDia(f, 'dia');
    }, 'S-CSCF settings'));
  }
};

// ---------------------------------------------------------------- network
PAGES.network = async (page, tab = 'listeners') => {
  const nav = localNav([['listeners', 'SIP listeners'], ['diameter', 'Diameter'], ['hosts', 'Hosts'], ['identity', 'Network identity']], tab, (t) => { location.hash = '#/network/' + t; });
  const c = state.cfg;
  const main = h('div', { class: 'shell' });
  page.replaceChildren(phead({ eyebrow: 'Network', title: 'Listeners, Diameter and identity', lead: 'Sockets open and close as you apply; Diameter connections are rebuilt when an identity or peer changes.' }), nav, h('main', null, main));
  const roleName = { pcscf: 'P-CSCF', icscf: 'I-CSCF', scscf: 'S-CSCF', tas: 'TAS', accounts: 'SIP accounts', sms: 'SMS server' };
  const usedBy = (name) => Object.keys(roleName).filter((k) => c[k] && c[k].enabled !== false && (c[k].listeners || []).includes(name)).map((k) => roleName[k]).join(', ');
  if (tab === 'listeners') {
    const t = await api.get('/api/v1/transport');
    main.append(kicker('SIP', 'Listeners', btn('Add listener', 'btn-lime', () => editListener())),
      table([{ label: 'Name', render: (l) => h('b', null, l.name) }, { label: 'Protocol', render: (l) => l.proto.toUpperCase() },
        { label: 'Address', render: (l) => h('span', { class: 'mono' }, l.address) }, { label: 'Advertised as', render: (l) => l.advertise || none() },
        { label: 'Used by', render: (l) => usedBy(l.name) || h('span', { class: 'muted' }, 'nothing') },
        { label: 'Open', render: (l) => (t.listeners || []).some((x) => x.name === l.name) ? pill('open', 'ok') : pill('closed', usedBy(l.name) ? 'bad' : '') }],
      c.listeners, { onRow: (l) => editListener(l) }),
      h('div', { class: 'section mt' }, kicker('Connections', 'Stream connections'),
        table([{ label: 'Proto', key: 'proto' }, { label: 'Remote', render: (x) => h('span', { class: 'mono' }, x.remote) }, { label: 'Local', render: (x) => h('span', { class: 'mono' }, x.local) },
          { label: 'Direction', render: (x) => x.inbound ? 'inbound' : 'outbound' }, { label: 'Messages', cls: 'num', render: (x) => `${fmt.n(x.rx_messages)} in / ${fmt.n(x.tx_messages)} out` },
          { label: 'Last used', render: (x) => fmt.ago(x.last_used) }], t.connections, { empty: 'No TCP, TLS or WebSocket connections.' })),
      h('div', { class: 'section' }, kicker('Counters', 'Transport'), kv(Object.entries(t.stats).map(([k, v]) => [k.replace(/_/g, ' '), fmt.n(v)]))));
  } else if (tab === 'diameter') {
    const d = await api.get('/api/v1/diameter/peers');
    main.append(kicker('Live', 'Peers'),
      table([{ label: 'Function', render: (p) => p.function.toUpperCase() }, { label: 'Peer', render: (p) => h('div', null, h('b', null, p.host), h('div', { class: 'muted small' }, p.realm)) },
        { label: 'State', render: (p) => statePill(p.state) }, { label: 'Address', render: (p) => h('span', { class: 'mono small' }, `${p.transport || ''} ${p.address || ''}`) },
        { label: 'Applications', render: (p) => h('div', { class: 'chips' }, (p.applications || []).map((a) => h('span', { class: 'chip on' }, a))) },
        { label: 'Messages', cls: 'num', render: (p) => `${fmt.n(p.rx_messages)} / ${fmt.n(p.tx_messages)}` }], d.peers, { empty: 'No Diameter peers configured.' }),
      h('div', { class: 'section mt' }, ...settingsForm([
        fieldset('Peers', h('p', { class: 'explain' }, 'One per line: host, realm, ip:port, transport (tcp or sctp), applications. For example "hss01.example, example, 10.0.0.5:3868, tcp, Cx Rx".'),
          h('textarea', { name: 'peers', rows: 5 }, (c.diameter.peers || []).map((p) => [p.host, p.realm, p.address, p.transport || 'tcp', (p.applications || []).join(' ')].join(', ')).join('\n'))),
        fieldset('Timers', grid(field('Watchdog interval', inp('watchdog', c.diameter.watchdog_interval)), field('Request timeout', inp('timeout', c.diameter.request_timeout))))],
      (cfg, f) => {
        // Settings the form does not show (a peer's sources) stay with the peer of the same host.
        const kept = new Map((cfg.diameter.peers || []).map((p) => [p.host, p]));
        cfg.diameter.peers = val(f, 'peers').split('\n').map((l) => l.split(',').map((x) => x.trim())).filter((p) => p[0]).map(([host, realm, address, transport, apps]) =>
          ({ ...kept.get(host), host, realm: realm || '', address: address || '', transport: transport || 'tcp', applications: (apps || '').split(/\s+/).filter(Boolean) }));
        cfg.diameter.watchdog_interval = val(f, 'watchdog'); cfg.diameter.request_timeout = val(f, 'timeout');
      }, 'Diameter peers')));
  } else if (tab === 'hosts') {
    main.append(...settingsForm([fieldset('Static hosts', h('p', { class: 'explain' }, 'Resolved before DNS: name the CSCFs, application servers and carriers here when DNS does not. One per line: "mmtel.ims.example = 10.0.0.9:5060, tcp:10.0.0.10:5060".'),
      h('textarea', { name: 'hosts', rows: 8 }, (c.hosts || []).map((x) => `${x.host} = ${(x.addresses || []).join(', ')}`).join('\n')))],
    (cfg, f) => { cfg.hosts = val(f, 'hosts').split('\n').map((l) => l.split('=')).filter((p) => p.length === 2 && p[0].trim()).map(([host, a]) => ({ host: host.trim(), addresses: a.split(',').map((x) => x.trim()).filter(Boolean) })); }, 'Static hosts'));
  } else {
    main.append(...settingsForm([fieldset('Home network', grid(field('IMS domain', inp('domain', c.ims.domain), 'ims.mncXXX.mccYYY.3gppnetwork.org'),
      field('Other home domains', inp('extra', csv(c.ims.extra_domains))), field('MCC', inp('mcc', c.ims.mcc)), field('MNC', inp('mnc', c.ims.mnc)))),
    fieldset('Allowed subscribers', h('p', { class: 'explain' }, 'Only these subscribers may register. One pattern per line, matched against the IMSI, private identity and public identity, with * and ? wildcards: "001010*214", "sip:+447700900001@*". Leave empty to allow everyone the HSS knows.'),
      h('textarea', { name: 'allowed', rows: 3, placeholder: 'everyone' }, (c.ims.allowed_subscribers || []).join('\n'))),
    fieldset('This node', grid(field('Node name', inp('node', c.node.name)), field('Site', inp('site', c.node.site))))],
    (cfg, f) => { cfg.ims.domain = val(f, 'domain'); cfg.ims.extra_domains = list(f, 'extra'); cfg.ims.mcc = val(f, 'mcc'); cfg.ims.mnc = val(f, 'mnc'); cfg.ims.allowed_subscribers = list(f, 'allowed'); cfg.node.name = val(f, 'node'); cfg.node.site = val(f, 'site'); }, 'Network identity'));
  }
};

function editListener(l) {
  const isNew = !l;
  l = l ? clone(l) : { name: '', proto: 'udp', address: '0.0.0.0:5060' };
  const f = h('form', { class: 'form' }, grid(field('Name', inp('name', l.name, { readonly: !isNew, required: true })), field('Protocol', sel('proto', l.proto, ['udp', 'tcp', 'tls', 'ws', 'wss'])),
    field('Address', inp('address', l.address, { placeholder: '10.0.0.1:5060' })), field('Advertise as', inp('advertise', l.advertise, { placeholder: 'public IP or name for Via/Record-Route' })),
    field('UDP workers', num('workers', l.workers), 'Sockets sharing the port (0 = automatic)'), field('DSCP', num('dscp', l.dscp), '46 (EF) is common for signalling'),
    field('TLS certificate file', inp('tls_cert', l.tls_cert)), field('TLS key file', inp('tls_key', l.tls_key))));
  modal(isNew ? 'Add listener' : 'Listener ' + l.name, f, (close) => [
    !isNew && btn('Delete', 'btn-danger', () => confirmBox('Delete listener?', 'Remove it from the CSCFs that use it first.', 'Delete', async () => {
      const c = clone(state.cfg); c.listeners = c.listeners.filter((x) => x.name !== l.name);
      if (await applyCfg(c, 'Delete listener ' + l.name)) { close(); route(); }
    })),
    h('span', { class: 'spacer' }), btn('Cancel', 'btn-ghost', close),
    btn(isNew ? 'Add listener' : 'Apply', 'btn-blue', async () => {
      const n = { name: val(f, 'name'), proto: val(f, 'proto'), address: val(f, 'address'), advertise: val(f, 'advertise'), workers: intv(f, 'workers'), dscp: intv(f, 'dscp'),
        tls_cert: val(f, 'tls_cert'), tls_key: val(f, 'tls_key') };
      const c = clone(state.cfg);
      if (isNew) c.listeners.push(n); else c.listeners = c.listeners.map((x) => x.name === l.name ? n : x);
      if (await applyCfg(c, (isNew ? 'Add' : 'Update') + ' listener ' + n.name)) { close(); route(); }
    })]);
}

// ---------------------------------------------------------------- media and timers
PAGES.media = async (page) => {
  const c = state.cfg, b = c.media.builtin || {}, r = c.media.rtpengine || {}, t = c.timers, pf = c.performance, tr = c.trace;
  const [m, codecs] = await Promise.all([api.get('/api/v1/media'), api.get('/api/v1/codecs').catch(() => ({}))]);
  const sessions = Object.entries(m.anchors || {}).flatMap(([k, v]) => (v || []).map((x) => ({ ...x, engine: k })));
  page.replaceChildren(phead({ eyebrow: 'Media and timers', title: 'Media anchoring, SIP timers and tuning',
    lead: 'Defaults suit mobile networks: a terminating INVITE waits 32 seconds for the first response, so paging an idle handset never drops the call.' }),
  h('main', null, h('div', { class: 'shell' },
    h('div', { class: 'section' }, kicker('Media', 'Anchored sessions'), table([{ label: 'Engine', key: 'engine' },
      { label: 'Call leg', render: (x) => h('span', { class: 'mono small' }, x.key || x.call_id) },
      { label: 'Streams', key: 'streams', cls: 'num' }, { label: 'Audio', render: (x) => x.engine === 'builtin' ? audio(x.stats) : none() },
      { label: 'State', render: (x) => x.held ? pill('on hold', 'warn') : pill('active', 'ok') },
      { label: 'Transcoding', render: (x) => x.transcoding ? pill(x.transcoding, 'info') : none() }, { label: 'SRTP', render: (x) => x.srtp ? pill(x.srtp, 'ok') : none() },
      { label: 'Last packet', render: (x) => fmt.ago(x.last_seen) }],
    sessions, { empty: 'No anchored media right now.' })),
    ...settingsForm([
      fieldset('Built-in RTP relay', h('p', { class: 'explain' }, 'Replaces rtpengine: a relay in this process, nothing else to install. It anchors each call leg, follows re-INVITEs and UPDATEs from either party, bridges IPv4 and IPv6, removes ICE, and measures each direction (loss, jitter, one-way audio). Leave the address empty to disable.'),
        grid(field('Bind address', inp('b_addr', b.address, { placeholder: '10.0.0.1' })), field('Address in SDP', inp('b_adv', b.advertise, { placeholder: 'defaults to the bind address' }), 'For a relay behind NAT'),
          field('First port', num('b_min', b.port_min)), field('Last port', num('b_max', b.port_max))),
        grid(field('Media stops after', inp('b_timeout', b.timeout), 'No RTP or RTCP either way (default 60s)'), field('On hold', inp('b_hold', b.hold_timeout), 'Calls on hold may go quiet (default 1h)'),
          field('When media stops', sel('b_action', b.timeout_action, [['end', 'End the call (BYE to both parties)'], ['release', 'Free the relay ports only']]))),
        field('Interfaces', h('textarea', { name: 'b_ifaces', rows: 3, placeholder: 'access = 10.46.0.1\nexternal = 192.0.2.10 198.51.100.7' },
          (b.interfaces || []).map((x) => `${x.name} = ${x.address}${x.advertise ? ' ' + x.advertise : ''}`).join('\n')),
          'Optional extra addresses, one per line: name = address [address in SDP]. "access" faces handsets, "core" other network elements, "external" SIP trunks; a missing one uses the bind address.')),
      fieldset('Played by the relay, and SRTP', h('p', { class: 'explain' }, 'The hold announcement plays to a party put on hold by a phone or handset this node serves; what the holding party sends is held back while it plays. Ringback fills a caller\'s silence while a carrier\'s early media is silent (switch it on per trunk and for SIP accounts). The SRTP suites are offered to phones that use SRTP.'),
        grid(field('Hold announcement', inp('b_hold_audio', b.hold_audio, { placeholder: '/usr/local/share/hyperion-ims/hold-intro-alice.wav' }), 'A WAV file or a tone (tone:425); empty for none'),
          field('Plays', num('b_hold_repeat', b.hold_repeat || 1), 'How many times'),
          field('Ringback', inp('b_ringback', b.ringback, { placeholder: 'ringback (UK)' }), 'A tone (ringback, ringback-us) or a WAV file')),
        toggle('b_hold_loop', b.hold_loop, 'Loop the hold announcement until the call is taken off hold'),
        field('SRTP suites offered', inp('b_srtp', csv(b.srtp_suites), { placeholder: 'AES_CM_128_HMAC_SHA1_80, AES_CM_128_HMAC_SHA1_32, AEAD_AES_256_GCM, AEAD_AES_128_GCM, AES_256_CM_HMAC_SHA1_80, AES_256_CM_HMAC_SHA1_32' }), 'In order of preference; empty for these defaults')),
      fieldset('Transcoding', h('p', { class: 'explain' }, 'The relay translates between these codecs when two parties have none in common (switch it on per trunk, and for phones under CSCFs → P-CSCF). G.711 and G.722 are built in; AMR, AMR-WB, G.729 and Opus come from the standard codec libraries; EVS runs in its AMR-WB mode, or in all its modes with a licensed EVS plug-in (media.builtin.codec_plugins).'),
        h('div', { class: 'chips' }, (codecs.available || []).map((x) => h('span', { class: 'chip on', title: x.source }, x.name))),
        (codecs.plugins || []).length ? h('p', { class: 'small muted' }, 'Plug-ins: ' + codecs.plugins.map((p) => `${p.name} from ${p.path}${p.version ? ' (' + p.version + ')' : ''}`).join('; ')) : null,
        Object.keys(codecs.missing || {}).length ? h('p', { class: 'small muted' }, `Not available: ${Object.keys(codecs.missing).join(', ')}. Install with: ${codecs.install}`) : null,
        field('Codec library folders', inp('b_codecdirs', csv(b.codec_dirs), { placeholder: 'searched before the system paths (restart to apply)' }))),
      fieldset('rtpengine', grid(field('ng control address', inp('r_addr', r.address, { placeholder: '127.0.0.1:2223' })), field('Timeout', inp('r_timeout', r.timeout)),
        field('Flags', inp('r_flags', csv(r.flags), { placeholder: 'trust-address, replace-origin' })))),
      fieldset('SIP timers', grid(
        field('T1', inp('t1', t.t1), 'Round-trip estimate (500ms)'), field('T2', inp('t2', t.t2), 'Maximum retransmit interval (4s)'), field('T4', inp('t4', t.t4), 'Maximum network lifetime (5s)'),
        field('No response', inp('no_response', t.no_response), 'Wait for any first response; covers paging (Kamailio fr_timer). Default 32s'),
        field('Ringing', inp('ringing', t.ringing), 'How long a call may ring (Timer C / fr_inv_timer). Default 180s'),
        field('Linger', inp('linger', t.linger), 'Finished transactions absorb retransmissions this long (wt_timer). Default 5s'))),
      fieldset('Trace', toggle('trace', tr.enabled, 'Capture SIP messages for the live trace'), grid(field('Messages kept', num('trace_buf', tr.buffer)),
        field('HEP collector (Homer)', inp('hep', tr.hep, { placeholder: 'host:9060' })), field('HEP capture id', num('hep_id', tr.hep_id)))),
      fieldset('Runtime', grid(field('GOGC', num('gogc', pf.gogc), 'Higher uses more memory for less GC work'), field('Memory limit (MB)', num('memlimit', pf.memory_limit_mb)),
        field('UDP workers per listener', num('workers', pf.udp_workers), '0 = one per core, up to 8')),
        field('Log level', sel('log', c.log.level, ['debug', 'info', 'warn', 'error'])))],
    (cfg, f) => {
      cfg.media.builtin = { address: val(f, 'b_addr'), advertise: val(f, 'b_adv'), port_min: intv(f, 'b_min'), port_max: intv(f, 'b_max'),
        timeout: val(f, 'b_timeout'), hold_timeout: val(f, 'b_hold'), timeout_action: val(f, 'b_action'), codec_dirs: list(f, 'b_codecdirs'),
        hold_audio: val(f, 'b_hold_audio'), hold_repeat: intv(f, 'b_hold_repeat'), hold_loop: val(f, 'b_hold_loop'), ringback: val(f, 'b_ringback'), srtp_suites: list(f, 'b_srtp'),
        interfaces: val(f, 'b_ifaces').split('\n').map((l) => l.split('=')).filter((p) => p.length === 2 && p[0].trim()).map(([name, rest]) => {
          const [address, advertise] = rest.trim().split(/\s+/); return { name: name.trim(), address: address || '', advertise: advertise || '' }; }) };
      cfg.media.rtpengine = { address: val(f, 'r_addr'), timeout: val(f, 'r_timeout'), flags: list(f, 'r_flags') };
      cfg.timers = { t1: val(f, 't1'), t2: val(f, 't2'), t4: val(f, 't4'), no_response: val(f, 'no_response'), ringing: val(f, 'ringing'), linger: val(f, 'linger') };
      cfg.trace = { enabled: val(f, 'trace'), buffer: intv(f, 'trace_buf'), hep: val(f, 'hep'), hep_id: intv(f, 'hep_id') };
      cfg.performance = { gogc: intv(f, 'gogc'), memory_limit_mb: intv(f, 'memlimit'), udp_workers: intv(f, 'workers') };
      cfg.log.level = val(f, 'log');
    }, 'Media, timers and runtime'))));
};

// ---------------------------------------------------------------- trace
function ladder(entries) {
  // Each message: arrow from sender to receiver. Loopback hops are captured
  // on both sides; keep one copy.
  const seen = new Set();
  const msgs = [];
  for (const e of [...entries].sort((a, b) => a.seq - b.seq)) {
    const from = e.out ? e.local : e.remote, to = e.out ? e.remote : e.local;
    const key = from + '>' + to + '|' + e.summary + '|' + e.text.length;
    if (seen.has(key)) continue;
    seen.add(key);
    msgs.push({ ...e, from, to });
  }
  const nodes = [];
  for (const m of msgs) for (const n of [m.from, m.to]) if (!nodes.includes(n)) nodes.push(n);
  const names = {};
  for (const hst of state.cfg.hosts || []) for (const a of hst.addresses || []) names[a.replace(/^(udp|tcp|tls):/i, '')] = hst.host.split('.')[0];
  for (const t of state.cfg.routing?.trunks || []) names[t.address] = t.name || t.id;
  for (const l of state.cfg.listeners || []) {
    const owner = ['pcscf', 'icscf', 'scscf'].find((k) => (state.cfg[k].listeners || []).includes(l.name));
    if (owner) names[l.address] = owner.toUpperCase().replace('CSCF', '-CSCF');
  }
  const colW = 190, top = 44, rowH = 30, w = Math.max(600, nodes.length * colW), ht = top + msgs.length * rowH + 20;
  const x = (n) => nodes.indexOf(n) * colW + colW / 2;
  const svg = s('svg', { width: w, height: ht, viewBox: `0 0 ${w} ${ht}` },
    s('defs', null, s('marker', { id: 'arr', viewBox: '0 0 10 10', refX: 9, refY: 5, markerWidth: 7, markerHeight: 7, orient: 'auto' }, s('path', { d: 'M0 0L10 5L0 10z', fill: '#168eb3' }))),
    nodes.map((n) => [s('text', { x: x(n), y: 16, 'text-anchor': 'middle', class: 'node-label' }, names[n] || 'UE / peer'),
      s('text', { x: x(n), y: 32, 'text-anchor': 'middle', class: 'time' }, n), s('line', { x1: x(n), y1: top - 6, x2: x(n), y2: ht, class: 'lifeline' })]),
    msgs.map((m, i) => {
      const y = top + i * rowH + 14, x1 = x(m.from), x2 = x(m.to);
      const isResp = /^\d{3}/.test(m.summary), err = isResp && parseInt(m.summary, 10) >= 400;
      const g = s('g', { class: 'msg' }, s('line', { x1, y1: y, x2, y2: y, class: 'arrow' + (isResp ? ' resp' : '') + (err ? ' err' : ''), 'marker-end': 'url(#arr)' }),
        s('text', { x: (x1 + x2) / 2, y: y - 5, 'text-anchor': 'middle' }, m.summary.length > 34 ? m.summary.slice(0, 33) + '…' : m.summary),
        s('text', { x: 4, y: y + 4, class: 'time' }, fmt.clock(m.time)));
      g.addEventListener('click', () => showMsg(m));
      return g;
    }));
  return h('div', { class: 'ladder' }, svg);
}
function showMsg(e) {
  modal(`${e.out ? 'Sent' : 'Received'} ${e.summary}`, h('div', null, h('p', { class: 'muted small' }, `${fmt.time(e.time)} · ${e.proto} · local ${e.local} · remote ${e.remote}`), h('pre', { class: 'code' }, e.text)),
    (close) => [e.call_id && btn('Ladder for this call', 'btn-ghost', () => { close(); location.hash = '#/trace?call=' + enc(e.call_id); }), btn('Close', 'btn-blue', close)], true);
}
PAGES.trace = async (page) => {
  const params = new URLSearchParams(location.hash.split('?')[1] || '');
  const callID = params.get('call') || '';
  const q = h('input', { type: 'search', placeholder: 'Filter by text (number, IMPU, method)', 'aria-label': 'Filter' });
  const out = h('div');
  const liveBox = toggle('live', !callID, 'Live');
  let items = [];
  const row = (e) => h('tr', { class: 'clickable', onclick: () => showMsg(e) },
    h('td', { class: 'nowrap-cell' }, fmt.clock(e.time)), h('td', null, h('span', { class: 'dir-pill ' + (e.out ? 'out' : 'in') }, e.out ? 'OUT' : 'IN')),
    h('td', { class: 'mono small' }, e.proto + ' ' + e.remote), h('td', { class: 'summary' }, e.summary),
    h('td', null, e.call_id && h('a', { href: '#/trace?call=' + enc(e.call_id), class: 'mono small', onclick: (ev) => ev.stopPropagation() }, e.call_id.slice(0, 20))));
  const draw = () => {
    if (callID) { out.replaceChildren(items.length ? ladder(items) : h('div', { class: 'empty card' }, 'No messages for this call in the trace buffer.')); return; }
    out.replaceChildren(h('div', { class: 'table-wrap trace-list' }, h('table', null, h('thead', null, h('tr', null, ['Time', '', 'Peer', 'Message', 'Call-ID'].map((c) => h('th', null, c)))),
      h('tbody', null, items.slice(0, 400).map(row)))));
  };
  const load = async () => { const r = await api.get(`/api/v1/trace?limit=${callID ? 2000 : 400}&call_id=${enc(callID)}&q=${enc(q.value.trim())}`); items = r.items; draw(); if (!r.enabled) toast('Tracing is off: enable it on Media & timers.', 'err'); };
  q.addEventListener('input', debounce(load, 300));
  page.replaceChildren(phead({ eyebrow: 'Diagnostics', title: callID ? 'Call ladder' : 'Live SIP trace',
    lead: callID ? 'Call-ID ' + callID : 'Every SIP message through this node (also mirrored to Homer with HEP when configured). Click a message to see it in full, or a Call-ID for its ladder diagram.' }),
  h('main', null, h('div', { class: 'shell' }, h('div', { class: 'toolbar' }, !callID && q, !callID && liveBox, callID && btn('Back to the trace', 'btn-ghost btn-sm', () => { location.hash = '#/trace'; }),
    btn('Refresh', 'btn-ghost btn-sm', load)), out)));
  await load();
  if (!callID) {
    stream('/api/v1/trace/stream', (e) => {
      if (!$('[name=live]')?.checked) return;
      const f = q.value.trim().toLowerCase();
      if (f && !e.text.toLowerCase().includes(f)) return;
      items.unshift(e); if (items.length > 400) items.length = 400;
      const tb = $('.trace-list tbody'); if (tb) { tb.prepend(row(e)); while (tb.children.length > 400) tb.lastChild.remove(); }
    });
  }
};

// ---------------------------------------------------------------- activity
PAGES.activity = async (page) => {
  const filter = sel('type', '', [['', 'Everything'], ['reg', 'Registrations'], ['auth', 'Authentication'], ['call', 'Calls'], ['trunk', 'Trunks'], ['diameter', 'Diameter'],
    ['rx', 'QoS (Rx)'], ['isc', 'Application servers'], ['config', 'Configuration'], ['system', 'System']]);
  const out = h('div');
  const render = (items) => out.replaceChildren(table([{ label: 'When', render: (e) => h('span', { title: fmt.time(e.time) }, fmt.ago(e.time)) },
    { label: 'Function', render: (e) => e.function ? pill(e.function.toUpperCase()) : '' }, { label: 'Event', render: (e) => h('span', { class: 'mono small' }, e.type) },
    { label: 'What', render: (e) => h('div', null, e.text, e.subject && h('div', { class: 'muted mono small' }, e.subject)) }], items, { empty: 'Nothing yet.' }));
  let items = [];
  const load = async () => { items = (await api.get('/api/v1/events?limit=300&type=' + enc(filter.value))).items; render(items); };
  filter.addEventListener('change', load);
  page.replaceChildren(phead({ eyebrow: 'Diagnostics', title: 'Activity', lead: 'Registrations, failures, trunk and Diameter peer changes and configuration changes, as they happen.' }),
    h('main', null, h('div', { class: 'shell' }, h('div', { class: 'toolbar' }, filter), out)));
  await load();
  stream('/api/v1/events/stream', (e) => { if (filter.value && !e.type.startsWith(filter.value)) return; items.unshift(e); items = items.slice(0, 300); render(items); });
};

// ---------------------------------------------------------------- node maintenance
const maintenancePath = '/api/v1/maintenance';
const maintenanceCounters = [
  ['active_legs', 'Active legs'], ['answered_legs', 'Answered legs'], ['invite_transactions', 'INVITE transactions'],
  ['active_relays', 'Active relays'], ['standby_relays', 'Standby relays'], ['pending_records', 'Pending records'], ['rejected', 'Rejected attempts'],
];
const maintenanceFlags = ['rating_enabled', 'rating_degraded', 'n5_enabled'];
const maintenanceJobs = ['rating_active', 'rating_pending', 'rating_unresolved', 'n5_creates', 'n5_deletes'];
const maintenanceDetails = [...maintenanceFlags, ...maintenanceJobs, 'n5_sessions'];

// Keep one write in flight, even when an operator leaves and reopens the page.
let maintenanceWrite = null;

function maintenanceSnapshot(s, target) {
  if (!s || typeof s.node !== 'string' || !s.node.trim() || (target && s.node !== target) ||
      typeof s.draining !== 'boolean' || typeof s.quiet !== 'boolean' || typeof s.records_degraded !== 'boolean' ||
      typeof s.expected !== 'string' || !/^[0-9a-f]{32}$/.test(s.expected) ||
      maintenanceCounters.some(([key]) => !Number.isSafeInteger(s[key]) || s[key] < 0)) return false;
  if (s.draining && (typeof s.since !== 'string' || s.since.startsWith('0001') || !Number.isFinite(Date.parse(s.since)))) return false;
  if (s.quiet && (!s.draining || s.records_degraded || s.active_legs || s.answered_legs || s.invite_transactions ||
      s.active_relays || s.pending_records)) return false;
  // An older peer sends none of the extra fields. Never interpret a partial
  // response as evidence of zero work. A disabled service may still be draining.
  if (!maintenanceDetails.some(key => Object.hasOwn(s, key))) return true;
  if (maintenanceFlags.some(key => typeof s[key] !== 'boolean') ||
      [...maintenanceJobs, 'n5_sessions'].some(key => !Number.isSafeInteger(s[key]) || s[key] < 0)) return false;
  // Long-lived registration sessions alone do not prevent local quiet.
  return !(s.quiet && (s.rating_degraded || maintenanceJobs.some(key => s[key] > 0)));
}

function maintenanceDiagnostics(s) {
  if (!Object.hasOwn(s, 'rating_enabled')) {
    return h('p', { class: 'callout' }, 'This node runs an older version. Billing and policy status are unavailable.');
  }
  const billing = s.rating_enabled || s.rating_degraded || s.rating_active || s.rating_pending || s.rating_unresolved;
  const policy = s.n5_enabled || s.n5_sessions || s.n5_creates || s.n5_deletes;
  const blocks = [];
  if (billing) blocks.push(h('div', { class: 'callout' + (s.rating_degraded || s.rating_unresolved ? '' : ' info') },
    h('strong', null, 'Billing', !s.rating_enabled && ' (disabled)'),
    h('p', null, `Authorising or active ${fmt.n(s.rating_active)}, pending ${fmt.n(s.rating_pending)}, unresolved ${fmt.n(s.rating_unresolved)}.`),
    s.rating_degraded && h('p', { role: 'alert' }, 'Billing is degraded. Check the rating service before maintenance.'),
    s.rating_unresolved > 0 && h('p', null, 'Reconcile unresolved charges before maintenance.')));
  if (policy) blocks.push(h('div', { class: 'callout' + (s.n5_sessions ? '' : ' info') },
    h('strong', null, 'N5 policy', !s.n5_enabled && ' (disabled)'),
    h('p', null, `Sessions ${fmt.n(s.n5_sessions)}, creates ${fmt.n(s.n5_creates)}, deletes ${fmt.n(s.n5_deletes)}.`),
    s.n5_sessions > 0 && h('p', null, 'Sessions can include registrations and pending deletes. Check continuity even when local calls have settled.')));
  return blocks.length ? h('div', { class: 'maintenance-services' }, blocks) : null;
}

async function maintenancePanel(panel) {
  const node = state.node, me = state.me;
  const target = node || state.cluster?.status?.node;
  const current = () => panel.isConnected && /^#\/?cluster(?:[/?]|$)/.test(location.hash) &&
    node === state.node && me === state.me && operationsRead();
  // Each view consumes its actions once. Cancel, refresh, and any attempted
  // change invalidate all handlers that closed over the previous snapshot.
  let version = 0, checkedAt;
  const effect = 'During a drain, /readyz and new ordinary incoming calls return 503. Health checks, registrations and existing calls continue.';
  const reset = 'A restart clears the drain. These controls never restart the process.';
  const refresh = () => {
    const view = version;
    return btn('Refresh status', 'btn-ghost btn-sm', () => { if (view === version) return load(); });
  };
  function unavailable(message) {
    panel.replaceChildren(h('h2', null, 'Node maintenance'), h('p', { role: 'alert', class: 'callout' }, message),
      h('div', { class: 'btn-row' }, refresh()));
  }
  function show(s, review = false, refocus = false) {
    const view = ++version;
    const valid = () => current() && version === view && operationsAdmin();
    const label = s.draining ? 'End drain' : 'Start drain';
    const controls = h('div', { class: 'btn-row' }, refresh());
    const status = h('div', { class: 'maintenance-head' },
      h('div', { class: 'btn-row' }, h('h2', null, 'Node maintenance'), pill(s.draining ? 'Draining' : 'Drain off', s.draining ? 'warn' : 'info')),
      controls);
    let confirmation;
    if (!operationsAdmin()) controls.append(h('span', { class: 'muted small' }, 'Read only'));
    else if (review) {
      const cancel = btn('Cancel', 'btn-ghost', () => { if (valid()) show(s, false, true); });
      confirmation = h('div', { class: 'callout maintenance-confirm', role: 'group',
        'aria-labelledby': 'maintenance-question', 'aria-describedby': 'maintenance-risk' },
        h('strong', { id: 'maintenance-question' }, label + ' on ' + s.node + '?'),
        h('p', { id: 'maintenance-risk' }, s.draining ? 'This removes the maintenance block on new calls. Check readiness and routing before sending traffic back.' :
          'Check that another route can take calls first. Callers without another route may lose service.'),
        h('div', { class: 'btn-row' }, cancel, btn('Confirm ' + label.toLowerCase(), s.draining ? 'btn-blue' : 'btn-danger', async () => {
          if (!valid()) return;
          if (maintenanceWrite) { ++version; unavailable('A maintenance change is in progress. Refresh before trying again.'); return; }
          await load(s);
        })));
    } else controls.append(btn(label, s.draining ? 'btn-blue btn-sm' : 'btn-danger btn-sm', () => {
      if (valid()) show(s, true);
    }));
    panel.replaceChildren(status,
      h('div', { class: 'btn-row small' }, h('strong', { class: 'mono' }, s.node),
        s.draining && h('span', null, 'Since ', opsTime(s.since)),
        h('span', { class: 'muted' }, 'Checked ', opsTime(checkedAt))),
      h('dl', { class: 'maintenance-counts' }, maintenanceCounters.map(([key, label]) =>
        h('div', null, h('dt', null, label), h('dd', null, fmt.n(s[key]))))),
      h('div', { class: 'maintenance-advice' },
        s.rejected > 0 && h('p', { class: 'muted small' }, 'Rejected attempts include retries during all drains since startup. A single call can count more than once.'),
        maintenanceDiagnostics(s),
        s.records_degraded && h('p', { class: 'callout', role: 'alert' }, 'Call record processing is degraded. Investigate missing or delayed records before maintenance.'),
        s.standby_relays > 0 && h('p', { class: 'callout' }, 'This node provides standby media. Check redundancy before taking it offline.'),
        h('p', { class: 'small' }, h('strong', null, s.quiet ? 'Observed call activity has settled. ' :
          s.draining ? 'Local drain checks are still pending. ' : 'Drain checks are inactive. '),
          'Check other services and traffic routing separately before maintenance.')),
      h('p', { class: s.draining ? 'callout' : 'callout info' }, effect, ' ', reset));
    if (confirmation) {
      panel.append(confirmation);
      confirmation.querySelector('button').focus();
    } else if (refocus) controls.querySelector('button').focus();
  }
  async function load(previous) {
    if (!current()) return;
    ++version;
    panel.replaceChildren(h('h2', null, 'Node maintenance'),
      h('p', null, previous ? 'Applying maintenance change…' : 'Checking maintenance status…'));
    try {
      let snapshot;
      if (previous) {
        maintenanceWrite = api.post(maintenancePath, { draining: !previous.draining, expected: previous.expected });
        try { snapshot = await maintenanceWrite; } finally { maintenanceWrite = null; }
      } else {
        if (maintenanceWrite) await maintenanceWrite.catch(() => {});
        if (!current()) return;
        snapshot = await api.get(maintenancePath);
      }
      if (!current()) return;
      if (!maintenanceSnapshot(snapshot, previous?.node || target) || (previous && snapshot.draining === previous.draining)) {
        throw new Error('Unverified maintenance status');
      }
      checkedAt = new Date().toISOString();
      show(snapshot, false, !!previous);
    } catch (e) {
      if (!current()) return;
      unavailable(previous && e.status === 409 ? 'Maintenance status changed. Refresh and review the new status before trying again.' :
        previous ? 'The change could not be confirmed. Refresh to check this node before trying again.' :
          'Maintenance status unavailable. Check the selected node and your access, then refresh.');
    }
  }
  await load();
}

// ---------------------------------------------------------------- cluster
PAGES.cluster = async (page) => {
  const me = state.me, node = state.node;
  const head = phead({ eyebrow: 'Cluster', title: 'Nodes and maintenance',
    lead: 'Check call activity and manage new calls on the selected node. Cluster membership is shown from the local server.' });
  const panel = h('section', { class: 'card flat maintenance', 'aria-label': 'Node maintenance', 'aria-live': 'polite' });
  const main = h('div', { class: 'shell' }, panel);
  page.replaceChildren(head, h('main', null, main));
  if (!operationsRead()) {
    panel.append(h('p', { role: 'alert' }, 'Read access is required to view node maintenance.'));
    return;
  }
  panel.append(h('p', null, 'Checking node selection…'));
  let c;
  try { c = await api.get('/api/v1/cluster'); }
  catch {
    if (panel.isConnected && me === state.me && node === state.node) panel.replaceChildren(
      h('p', { role: 'alert' }, 'Could not verify the selected node.'), btn('Retry', 'btn-ghost btn-sm', route));
    return;
  }
  if (!panel.isConnected || me !== state.me || node !== state.node || !operationsRead()) return;
  state.cluster = c;
  if (!c.enabled) state.node = '';
  updateNodePicker();
  if (!c.enabled) {
    main.append(card('This node is on its own',
      h('p', null, 'To start a cluster here, run on this server:'), h('pre', { class: 'mono' }, 'hyperion-ims cluster init -config /etc/hyperion-ims/hyperion-ims.yaml -name lodestar'),
      h('p', null, 'then set cluster.enabled, cluster.listen and the S-CSCF pool name in the configuration and restart. Other nodes join with a token made here. See docs/CLUSTER.md.')));
    await maintenancePanel(panel);
    return;
  }
  const st = c.status;
  const forget = (m) => modal('Remove ' + m.name, h('p', null, `Remove ${m.name} from this node's list? It comes back if it reconnects; revoke it to refuse it everywhere.`), (close) => [
    btn('Cancel', 'btn-ghost', close), btn('Remove', 'btn-danger', async () => { await act(() => api.del('/api/v1/cluster/members/' + enc(m.name)), 'Removed'); close(); route(); })]);
  const revoke = (m) => modal('Revoke ' + m.name, h('p', null, `Every node will refuse ${m.name} from now on. Use this for a server that is retired or lost.`), (close) => [
    btn('Cancel', 'btn-ghost', close), btn('Revoke', 'btn-danger', async () => { await act(() => api.post('/api/v1/cluster/members/' + enc(m.name) + '/revoke'), 'Revoked'); close(); route(); })]);
  const token = async () => {
    const r = await act(() => api.post('/api/v1/cluster/tokens', { hours: 24 }));
    modal('Join token', [h('p', null, 'Valid for one node, for 24 hours. On the new server, set node.name and node.site, then run:'), h('pre', { class: 'mono', style: 'white-space:pre-wrap;word-break:break-all' }, r.command)],
      (close) => [btn('Done', 'btn-blue', close)], true);
  };
  const stat = (m, k) => fmt.n(m.stats?.[k] ?? 0);
  const members = table([
    { label: 'Node', render: (m) => h('div', null, h('b', null, m.name), m.self && h('div', { class: 'muted small' }, 'this node')) },
    { label: 'Site', key: 'site' },
    { label: 'State', render: memberState },
    { label: 'Functions', render: (m) => (m.roles || []).map((r) => pill(r.toUpperCase().replace('CSCF', '-CSCF'))) },
    { label: 'Floating addresses', render: (m) => (m.floating || []).map((f) => floatingState(f, m)) },
    { label: 'Registrations', cls: 'num', render: (m) => stat(m, 'registrations') },
    { label: 'Calls', cls: 'num', render: (m) => stat(m, 'calls') },
    { label: 'Phones', cls: 'num', render: (m) => stat(m, 'phones') },
    { label: 'Round trip', cls: 'num', render: (m) => m.self ? '' : m.rtt_us ? (m.rtt_us / 1000).toFixed(1) + ' ms' : '' },
    { label: 'Version', render: (m) => h('span', { class: 'small' }, m.version || '') },
    { label: '', render: (m) => m.self || !operationsAdmin() ? '' : h('span', null,
      m.state === 'alive' && btn('Manage', 'btn-ghost btn-sm', (e) => { e.stopPropagation(); chooseNode(m.name); location.hash = '#/overview'; }),
      m.state !== 'alive' && btn('Remove', 'btn-ghost btn-sm', (e) => { e.stopPropagation(); forget(m); }),
      btn('Revoke', 'btn-ghost btn-sm', (e) => { e.stopPropagation(); revoke(m); })) },
  ], st.members);
  const items = Object.entries(st.items || {}).sort().map(([k, v]) => [k, fmt.n(v)]);
  const auths = st.authorities || [];
  const renew = async () => { await act(() => api.post('/api/v1/cluster/renew'), 'Certificate renewed'); route(); };
  const rotate = () => confirmBox('Rotate the cluster authority', 'Make a new authority on this node? Every node then renews its certificate from it by itself; finish the rotation once all have.', 'Rotate', async () => {
    await act(() => api.post('/api/v1/cluster/authority/rotate'), 'Rotation started: nodes are renewing'); route(); });
  const finish = () => confirmBox('Retire the old authority', 'Stop trusting the old authority? Nodes that have not renewed (down ones included) would have to join again.', 'Retire it', async () => {
    await act(() => api.post('/api/v1/cluster/authority/finish'), 'The old authority is retired'); route(); });
  main.append(
    operationsAdmin() ? h('div', { class: 'toolbar' }, st.can_admit && btn('Make a join token', 'btn-blue btn-sm', token), btn('Renew certificate', 'btn-ghost btn-sm', renew),
      st.can_admit && auths.length < 2 && btn('Rotate authority', 'btn-ghost btn-sm', rotate),
      st.can_admit && auths.length > 1 && btn('Finish rotation', 'btn-ghost btn-sm', finish), btn('Refresh', 'btn-ghost btn-sm', () => route())) : btn('Refresh cluster', 'btn-ghost btn-sm', route),
    members,
    h('div', { class: 'grid two', style: 'margin-top:18px' },
      card('This node', kv([['Cluster', st.cluster], ['Node', st.site ? st.node + ' (site ' + st.site + ')' : st.node], ['Cluster address', h('span', { class: 'mono' }, st.addr)],
        ['Admits nodes', st.can_admit ? 'Yes (holds the authority key)' : 'No'], ['Certificate expires', fmt.time(st.cert_expiry) + ' (renewed automatically 30 days before)'],
        ['Authority', h('span', { class: 'mono small', title: st.cert_issuer }, (st.cert_issuer || '').slice(0, 16))],
        ['Trusted authorities', auths.length > 1 ? `${auths.length} (rotation in progress)` : String(auths.length)],
        ['Last full sync', fmt.ago(st.last_sync)], ['Items applied from others', fmt.n(st.items_applied)]])),
      card('Shared', kv([['Settings kept the same everywhere', csv(c.share) || none()],
        ['S-CSCF pool', c.pools?.scscf || none()], ['I-CSCF pool', c.pools?.icscf || none()],
        ...items.map(([k, v]) => ['Replicated ' + k, v])]))));
  const replies = st.replies;
  if (replies) {
    main.append(card('Cluster requests since startup',
      h('p', { class: 'muted small' }, 'Counts for this server. A lost connection can also interrupt a large reply. These totals can overlap.'),
      kv([
        ['Requests without a usable connection', fmt.n(replies.unavailable)],
        ['Requests interrupted by a lost connection', fmt.n(replies.lost)],
        ['Large replies received in full', fmt.n(replies.decoded)],
        ...(replies.binary == null ? [] : [['Of those, received in binary pieces', fmt.n(replies.binary)]]),
        ['Large replies discarded', fmt.n(replies.discarded)],
        ['Heartbeats sent during large replies', fmt.n(replies.priority)],
      ])));
  }
  await maintenancePanel(panel);
};

// ---------------------------------------------------------------- configuration history
PAGES.config = async (page, tab = 'history') => {
  const nav = localNav([['history', 'Versions'], ['releases', 'Upgrade trials'], ['yaml', 'YAML editor'], ['keys', 'API keys']], tab, (t) => { location.hash = '#/config/' + t; });
  const main = h('div', { class: 'shell' });
  page.replaceChildren(phead({ eyebrow: 'Configuration', title: 'Versions and raw configuration',
    lead: 'Compare saved settings with the active configuration, check the effect of a rollback and review staged upgrade trials.' }), nav, h('main', null, main));
  if (tab === 'keys') {
    await apiKeysTab(main);
  } else if (tab === 'releases') {
    releaseTrials(main);
  } else if (tab === 'history') {
    const r = await api.get('/api/v1/config/versions');
    main.append(table([{ label: 'Version', render: (v) => h('b', null, v.id) }, { label: 'When', render: (v) => fmt.time(v.time) }, { label: 'Who', key: 'user' },
      { label: 'Change', render: (v) => v.comment || h('span', { class: 'muted' }, 'Startup') }, { label: 'Fingerprint', render: (v) => h('span', { class: 'mono small' }, v.hash) }],
    r.items, { empty: 'No versions yet.', onRow: (v) => showVersion(v) }));
  } else {
    const text = await api.req('GET', '/api/v1/config/yaml');
    const ta = h('textarea', { class: 'yaml', spellcheck: 'false', 'aria-label': 'Configuration YAML' }, text);
    const comment = inp('comment', '', { placeholder: 'What changed and why' });
    main.append(h('div', { class: 'callout info' }, 'Passwords show as ******** and are kept unless you type a new one. The whole document is validated before anything changes.'),
      h('div', { class: 'section mt' }, ta), h('div', { class: 'btn-row' }, comment, btn('Validate and apply', 'btn-blue', async () => {
        try {
          const r = await api.req('PUT', '/api/v1/config/yaml?comment=' + enc(comment.value || 'YAML edit'), ta.value, 'text/yaml');
          toast(`Applied as version ${r.version.id}`, 'ok', r.notes);
        } catch (e) { fail(e); }
      })));
  }
};
async function showVersion(v) {
  const node = state.node;
  const d = await act(() => api.get('/api/v1/config/versions/' + v.id));
  if (state.node !== node) return;
  const p = d.preview, safe = p?.allowed === true && typeof p.expected === 'string' && /^[a-f0-9]{64}$/.test(p.expected) &&
    Array.isArray(p.changes) && Array.isArray(p.shared);
  const changed = d.diff.some((l) => !l.startsWith('  '));
  const diff = h('pre', { class: 'code diff' }, changed
    ? d.diff.map((l) => h('span', { class: l.startsWith('+ ') ? 'add' : l.startsWith('- ') ? 'del' : 'ctx' }, l)) : 'Identical to the running configuration.');
  const impact = safe ? kv([['Member', p.node || 'Local'], ['Active call legs', fmt.n(p.active_legs)],
    ['Affected sections', p.changes.join(', ') || 'No changes'], ['Shared with peers', p.shared.join(', ') || 'None']])
    : h('div', {class:'callout warn'}, p?.reason || 'This member cannot verify a rollback preview. Review its software version.');
  let saving = false;
  modal('Review version ' + v.id, h('div', null, impact,
    h('p', {class:'muted'}, 'Saved lines have a minus sign. Running lines have a plus sign. Validation does not test the reachability of other services.'), diff),
    (close) => [btn('Close', 'btn-ghost', close), safe && changed && btn('Restore this version', 'btn-danger', () =>
      confirmBox('Restore version ' + v.id + '?',
        'Apply the reviewed settings to ' + (p.node || 'this member') + '. ' +
        (p.shared.length ? 'The following sections may also change on peers. ' + p.shared.join(', ') + '.' : 'No shared sections change.'),
        'Restore', async () => {
          if (saving) return;
          if (state.node !== node) { toast('The selected member changed. Review the version again.', 'err'); return; }
          saving = true;
          try {
            const saved = await act(() => api.post(`/api/v1/config/versions/${v.id}/restore?expected=${enc(p.expected)}`));
            if (saved.notes?.length) toast('Applied with warnings. Review the saved state.', 'err', saved.notes);
            else toast('Restored as version ' + saved.version.id);
            close();
            route();
          } finally { saving = false; }
        }))], true);
}

boot();
