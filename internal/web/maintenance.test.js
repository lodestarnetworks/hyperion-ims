'use strict';
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { test } = require('node:test');
const vm = require('node:vm');

const source = readFileSync(join(__dirname, 'static/assets/app.js'), 'utf8');
const path = '/api/v1/maintenance';
const flush = () => new Promise(resolve => setImmediate(resolve));

// Use the console router, HTTP wrapper and real button handlers. Detached
// subtrees lose their connection, as they do when switching nodes in a browser.
class Element {
  constructor(tag) { this.tag = tag; this.children = []; this.handlers = {}; this.attrs = {}; this.style = {}; }
  setAttribute(k, v) { this.attrs[k] = v; }
  addEventListener(k, fn) { this.handlers[k] = fn; }
  append(...items) {
    for (const child of items) if (child instanceof Element) child.parent = this;
    this.children.push(...items);
  }
  replaceChildren(...items) {
    for (const child of this.children) if (child instanceof Element) child.parent = null;
    this.children = [];
    this.append(...items);
  }
  get textContent() { return this.children.map(c => c instanceof Element ? c.textContent : c).join(' '); }
  get isConnected() { return this.tag === 'page' || !!this.parent?.isConnected; }
  all() { return [this, ...this.children.flatMap(c => c instanceof Element ? c.all() : [])]; }
  querySelector(tag) { return this.all().find(c => c.tag === tag); }
  focus() { this.focused = true; }
}

const snapshot = (props = {}) => ({
  node: 'west', draining: false, expected: 'a'.repeat(32), quiet: false,
  active_legs: 8, answered_legs: 6, invite_transactions: 2, active_relays: 4,
  standby_relays: 3, records_degraded: false, pending_records: 7, rejected: 1001, ...props,
});
const draining = () => snapshot({
  draining: true, since: '2026-12-21T13:00:01Z', expected: 'b'.repeat(32), quiet: true,
  active_legs: 0, answered_legs: 0, invite_transactions: 0, active_relays: 0, standby_relays: 0, pending_records: 0,
});

function consoleView({ me = { role: 'admin' }, node = '', clustered = false, members = [], replies } = {}) {
  const page = new Element('page'), requests = [], sent = [];
  const ctx = vm.createContext({
    window: { addEventListener() {} }, location: { hash: '#/cluster' },
    Node: Element, document: {
      createElement: tag => new Element(tag), createTextNode: String,
      querySelector: sel => sel === '#page' ? page : null, querySelectorAll: () => [],
    },
    setInterval() {}, clearInterval() {}, fetch: () => new Promise(() => {}),
    AbortSignal: { timeout: ms => ({ ms }) },
  });
  vm.runInContext(source, ctx);
  const state = vm.runInContext('state', ctx);
  state.me = me;
  state.node = node;
  const response = (value, status = 200) => ({ status, ok: status === 200, text: async () => JSON.stringify(value) });
  ctx.fetch = async (url, options) => {
    requests.push(url);
    if (url === '/api/v1/overview') return response({});
    if (url === '/api/v1/cluster') {
      assert.equal(options.headers['X-Hyperion-Node'], undefined);
      return response(clustered ? { enabled: true, status: { node: 'west', replies, members: [
        { name: 'west', self: true }, { name: 'east', state: 'alive' }, ...members,
      ] } } : { enabled: false });
    }
    assert.equal(url, path);
    return new Promise(resolve => sent.push({ options, finish: (data, status) => resolve(response(data, status)) }));
  };
  const button = label => page.all().find(c => c.tag === 'button' && c.textContent === label);
  const click = label => button(label).handlers.click({ type: 'click' });
  const open = async data => {
    const initial = ctx.route();
    await flush();
    if (data) { assert.ok(sent.length, page.textContent); sent.at(-1).finish(data); }
    await initial;
  };
  return { state, ctx, page, button, click, sent, requests, open };
}

test('standalone status supports read access without configuration or write access', async () => {
  const v = consoleView({ me: { role: 'key', scopes: ['read'] } });
  await v.open(snapshot());
  assert.deepEqual(v.requests, ['/api/v1/overview', '/api/v1/cluster', path]);
  assert.equal(v.sent[0].options.method, 'GET');
  assert.equal(v.sent[0].options.cache, 'no-store');
  assert.equal(v.sent[0].options.signal.ms, 15000);
  for (const phrase of ['This node is on its own', 'Node maintenance', 'west', 'Active legs 8', 'Answered legs 6',
    'INVITE transactions 2', 'Active relays 4', 'Standby relays 3', 'Pending records 7', 'Rejected attempts 1,001', 'Drain off', 'Read only',
    '/readyz', '503', 'registrations and existing calls continue', 'A restart clears the drain']) {
    assert.ok(v.page.textContent.includes(phrase), phrase);
  }
  assert.doesNotMatch(v.page.textContent, /Start drain|End drain|aaaaaa/);
  const refresh = v.click('Refresh status');
  v.sent[1].finish(draining());
  await refresh;
  assert.match(v.page.textContent, /Draining.*Since.*13:00:01 UTC.*Observed call activity has settled/);
  assert.doesNotMatch(v.page.textContent, /End drain|safe to restart/i);
});

test('unrelated scopes cannot open this page directly', async () => {
  for (const me of [{ role: 'key', scopes: ['trace'] }, { role: 'key', scopes: 'admin' }, { role: 'other' }]) {
    const v = consoleView({ me });
    await v.open();
    assert.deepEqual(v.requests, ['/api/v1/overview']);
    assert.match(v.page.textContent, /Read access is required/);
  }
});

test('cluster admin confirms each direction and duplicate clicks cannot repeat a POST', async () => {
  const v = consoleView({ me: { role: 'key', scopes: ['admin'] }, clustered: true, node: 'east' });
  await v.open(snapshot({ node: 'east' }));
  assert.equal(v.sent[0].options.headers['X-Hyperion-Node'], 'east');
  v.click('Start drain');
  assert.match(v.page.textContent, /Start drain on east\?.*another route/);
  assert.equal(v.button('Cancel').focused, true);
  assert.equal(v.page.all().find(c => c.attrs.role === 'group').attrs['aria-labelledby'], 'maintenance-question');
  const stale = v.button('Confirm start drain');
  v.click('Cancel');
  await stale.handlers.click();
  assert.equal(v.sent.length, 1);
  v.click('Start drain');
  const confirm = v.button('Confirm start drain');
  const pending = confirm.handlers.click();
  await confirm.handlers.click();
  assert.equal(v.sent.length, 2);
  const { options, finish } = v.sent[1];
  assert.equal(options.method, 'POST');
  assert.equal(options.headers['X-Hyperion-Node'], 'east');
  assert.equal(options.headers['X-Hyperion-CSRF'], '1');
  assert.equal(options.headers['Content-Type'], 'application/json');
  assert.deepEqual(JSON.parse(options.body), { draining: true, expected: snapshot().expected });
  finish({ ...draining(), node: 'east' });
  await pending;
  await confirm.handlers.click();
  v.click('End drain');
  assert.equal(v.sent.length, 2);
  assert.match(v.page.textContent, /End drain on east\?.*Check readiness/);
  const resume = v.click('Confirm end drain');
  assert.deepEqual(JSON.parse(v.sent[2].options.body), { draining: false, expected: draining().expected });
  v.sent[2].finish(snapshot({ node: 'east' }));
  await resume;
  assert.match(v.page.textContent, /Drain off/);
});

test('stale expected and uncertain write outcomes require manual refresh and another review', async () => {
  for (const status of [409, 403, 502, 200]) {
    const v = consoleView();
    await v.open(snapshot());
    v.click('Start drain');
    const pending = v.click('Confirm start drain');
    v.sent[1].finish({ ...snapshot(), error: 'internal diagnostic' }, status);
    await pending;
    assert.equal(v.sent.length, 2);
    assert.match(v.page.textContent, status === 409 ? /status changed/ : /could not be confirmed/);
    assert.doesNotMatch(v.page.textContent, /Start drain|End drain|internal diagnostic/);
    const refresh = v.click('Refresh status');
    v.sent[2].finish(draining());
    await refresh;
    assert.ok(v.button('End drain'));
  }
});

test('invalid or wrong-node evidence never enables actions or invents empty counters', async () => {
  for (const props of [{ node: 'east' }, { expected: 'F'.repeat(32) }, { expected: 'a'.repeat(31) },
    { quiet: null }, { quiet: true }, { ...draining(), records_degraded: true }, { draining: true }, { active_legs: -1 }, { pending_records: undefined }, { rejected: '0' }]) {
    const v = consoleView({ clustered: true });
    await v.open(snapshot(props));
    assert.match(v.page.textContent, /Maintenance status unavailable/);
    assert.doesNotMatch(v.page.textContent, /Start drain|End drain|Observed call activity/);
  }
});

test('a node switch invalidates stale snapshots and confirmations, including away and back', async () => {
  const v = consoleView({ clustered: true });
  const first = v.ctx.route();
  await flush();
  v.state.node = 'east';
  await v.open(snapshot({ node: 'east' }));
  v.click('Start drain');
  const confirm = v.button('Confirm start drain');
  v.state.node = '';
  await v.open(draining());
  v.sent[0].finish(snapshot());
  await first;
  assert.ok(v.button('End drain'));
  v.state.node = 'east';
  await confirm.handlers.click();
  assert.equal(v.sent.length, 3);
});

test('a pending change cannot overwrite the next node or be repeated after navigation', async () => {
  const v = consoleView({ clustered: true });
  await v.open(snapshot());
  v.click('Start drain');
  const pending = v.click('Confirm start drain');
  v.state.node = 'east';
  const east = v.ctx.route();
  await flush();
  assert.equal(v.sent.length, 2);
  v.sent[1].finish(draining());
  await pending;
  await flush();
  assert.doesNotMatch(v.page.textContent, /Draining/);
  assert.equal(v.sent[2].options.headers['X-Hyperion-Node'], 'east');
  v.sent[2].finish(snapshot({ node: 'east' }));
  await east;
  assert.ok(v.button('Start drain'));
});

test('refresh invalidates a confirmation and access is checked again immediately before writing', async () => {
  const v = consoleView();
  await v.open(snapshot());
  v.click('Start drain');
  const confirm = v.button('Confirm start drain');
  const refresh = v.click('Refresh status');
  v.sent[1].finish(snapshot());
  await refresh;
  await confirm.handlers.click();
  v.click('Start drain');
  v.state.me.role = 'key';
  v.state.me.scopes = ['read'];
  await v.click('Confirm start drain');
  assert.equal(v.sent.length, 2);
});

test('recording failures and standby media carry explicit operational warnings', async () => {
  const v = consoleView();
  await v.open({ ...draining(), quiet: false, records_degraded: true, standby_relays: 5 });
  assert.match(v.page.textContent, /Call record processing is degraded.*Check redundancy/);
  assert.doesNotMatch(v.page.textContent, /Observed call activity has settled/);
  assert.ok(v.button('End drain'));
});

const services = {
  rating_enabled: false, rating_degraded: false, rating_active: 0, rating_pending: 0, rating_unresolved: 0,
  n5_enabled: false, n5_sessions: 0, n5_creates: 0, n5_deletes: 0,
};

test('older peers keep guarded controls and warn about unavailable billing and policy data', async () => {
  const v = consoleView();
  await v.open(snapshot());
  assert.match(v.page.textContent, /older version.*Billing and policy status are unavailable/);
  assert.match(v.page.textContent, /attempts include retries.*since startup.*single call can count more than once/);
  v.click('Start drain');
  const pending = v.click('Confirm start drain');
  v.sent[1].finish(draining());
  await pending;
  assert.ok(v.button('End drain'));
  assert.match(v.page.textContent, /older version/);
});

test('full idle data hides disabled services and counts every enabled service without claiming settlement', async () => {
  const v = consoleView();
  await v.open({ ...draining(), ...services, rejected: 0 });
  assert.doesNotMatch(v.page.textContent, /Billing|N5 policy|older version|include retries/);
  const refresh = v.click('Refresh status');
  v.sent[1].finish({ ...draining(), ...services, rating_enabled: true, n5_enabled: true });
  await refresh;
  assert.match(v.page.textContent, /Billing.*Authorising or active 0.*pending 0.*unresolved 0/);
  assert.match(v.page.textContent, /N5 policy.*Sessions 0.*creates 0.*deletes 0/);
  assert.doesNotMatch(v.page.textContent, /Reconcile|degraded|Check continuity|older version/);
  assert.ok(v.button('End drain'));
});

test('disabled services still show outstanding work, degradation and residual sessions to read-only users', async () => {
  const v = consoleView({ me: { role: 'key', scopes: ['read'] } });
  await v.open({ ...draining(), ...services, quiet: false, rating_degraded: true, rating_active: 6,
    rating_pending: 4, rating_unresolved: 1, n5_sessions: 1024, n5_creates: 3, n5_deletes: 2 });
  assert.match(v.page.textContent, /Billing.*disabled.*Authorising or active 6.*pending 4.*unresolved 1/);
  assert.match(v.page.textContent, /Billing is degraded.*Reconcile unresolved/);
  assert.match(v.page.textContent, /N5 policy.*disabled.*Sessions 1,024.*creates 3.*deletes 2/);
  assert.match(v.page.textContent, /Local drain checks are still pending/);
  assert.doesNotMatch(v.page.textContent, /Observed call activity has settled|Start drain|End drain/);
});

test('long-lived policy sessions warn but do not contradict local quiet', async () => {
  const v = consoleView();
  await v.open({ ...draining(), ...services, n5_enabled: true, n5_sessions: 12 });
  assert.match(v.page.textContent, /Sessions 12.*registrations and pending deletes.*Check continuity/);
  assert.match(v.page.textContent, /Observed call activity has settled/);
  assert.ok(v.button('End drain'));
});

test('partial billing and policy data and contradictions with quiet prevent changes', async () => {
  const v = consoleView();
  const trials = [
    { rating_enabled: true }, { n5_sessions: 0 }, { ...services, n5_creates: -1 },
    { ...services, rating_enabled: 0 }, { ...services, n5_sessions: '0' }, { ...services, rating_pending: 1.5 },
    { ...services, rating_unresolved: Number.MAX_SAFE_INTEGER + 1 },
    ...Object.keys(services).map(key => ({ ...services, [key]: undefined })),
    ...['rating_degraded', 'rating_active', 'rating_pending', 'rating_unresolved', 'n5_creates', 'n5_deletes']
      .map(key => ({ ...services, [key]: key === 'rating_degraded' ? true : 1 })),
  ];
  for (const fields of trials) {
    await v.open({ ...draining(), ...fields });
    assert.match(v.page.textContent, /Maintenance status unavailable/);
    assert.doesNotMatch(v.page.textContent, /Observed call activity has settled|Start drain|End drain/);
  }
  assert.ok(v.sent.every(req => req.options.method === 'GET'));
});

test('a lost member that others still hear is told apart from one that is gone', async () => {
  const v = consoleView({ clustered: true, members: [
    { name: 'north', state: 'dead', heard_by: ['east', 'south'] }, { name: 'old', state: 'dead' },
  ] });
  await v.open(snapshot());
  const text = v.page.textContent;
  assert.match(text, /still heard by east, south\. Check the path from here to north/);
  assert.equal(text.match(/still heard by/g).length, 1);
});

test('cluster request counters are read-only and omitted on older servers', async () => {
  const options = { me: { role: 'key', scopes: ['read'] }, clustered: true };
  const old = consoleView(options);
  await old.open(snapshot());
  assert.doesNotMatch(old.page.textContent, /Cluster requests since startup/);
  const v = consoleView({ ...options, replies: { unavailable: 7, lost: 4, decoded: 16, discarded: 0, priority: 53 } });
  await v.open(snapshot());
  const text = v.page.textContent;
  assert.match(text, /Requests without a usable connection\s*7/);
  assert.match(text, /Requests interrupted by a lost connection\s*4/);
  assert.match(text, /Large replies received in full\s*16/);
  assert.doesNotMatch(text, /received in binary pieces/);
  assert.match(text, /Large replies discarded\s*0/);
  assert.match(text, /Heartbeats sent during large replies\s*53/);
  assert.deepEqual(v.requests, old.requests);
  assert.equal(v.sent[0].options.method, 'GET');
});

test('the cluster view shows binary transfers as part of completed replies', async () => {
  for (const count of [0, 7]) {
    const v = consoleView({ clustered: true, me: { role: 'key', scopes: ['read'] },
      replies: { unavailable: 0, lost: 0, decoded: 11, binary: count, discarded: 1, priority: 5 } });
    await v.open(snapshot());
    assert.match(v.page.textContent, /Large replies received in full\s*11/);
    assert.match(v.page.textContent, new RegExp('Of those, received in binary pieces\\s*' + count));
    assert.equal(v.sent[0].options.method, 'GET');
  }
});
