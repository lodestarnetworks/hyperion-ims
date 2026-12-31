'use strict';
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { test } = require('node:test');
const vm = require('node:vm');

const source = readFileSync(join(__dirname, 'static/assets/app.js'), 'utf8');

// Keep the real h(), event handlers and HTTP wrapper. No browser, server,
// subscriber records or third-party DOM dependency are needed.
class Element {
  constructor(tag) {
    this.tag = tag;
    this.children = [];
    this.attrs = {};
    this.handlers = {};
    this.isConnected = true;
    this.value = '';
  }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  removeAttribute(k) { delete this.attrs[k]; }
  addEventListener(k, v) { this.handlers[k] = v; }
  append(...items) { this.children.push(...items); }
  replaceChildren(...items) { this.children = items; }
  focus() { this.focused = true; }
  set textContent(v) { this.children = [v]; }
  get textContent() { return this.children.map((c) => c instanceof Element ? c.textContent : c).join(' '); }
  all() { return [this, ...this.children.flatMap((c) => c instanceof Element ? c.all() : [])]; }
}

async function consoleView(me = { role: 'admin' }) {
  const page = new Element('div'), sent = [];
  const location = { hash: '#/operations' };
  const view = vm.createContext({
    window: { addEventListener() {} }, location,
    Node: Element, document: {
      createElement: (tag) => new Element(tag), createTextNode: String,
      querySelector: (sel) => sel === '#page' ? page : null, querySelectorAll: () => [],
    },
    fetch: () => new Promise(() => {}), setInterval() {}, clearInterval() {},
  });
  vm.runInContext(source, view);
  const state = vm.runInContext('state', view);
  state.me = me;
  state.node = 'edge-west';
  view.fetch = (url, options) => {
    if (url === '/api/v1/overview') return Promise.resolve({ ok: true, text: async () => '{}' });
    return new Promise((resolve) => sent.push({ url, options, finish(data, status = 200) {
      resolve({ status, ok: status === 200, text: async () => JSON.stringify(data) });
    } }));
  };
  await view.route();
  const find = (tag) => page.all().find((el) => el.tag === tag);
  const input = find('input');
  const search = (value = '+44 7700 900123') => {
    input.value = value;
    input.handlers.input();
    return find('form').handlers.submit({ preventDefault() {} });
  };
  const links = () => page.all().map((el) => el.attrs.href).filter(Boolean);
  return { page, state, input, sent, search, links, location, audio: view.audio, functions: vm.runInContext('PAGES.functions', view) };
}

test('lookup uses a single node-selected POST without fetching configuration', async () => {
  const { sent, input, search, location, links } = await consoleView();
  assert.equal(sent.length, 0);
  assert.equal(input.attrs.autocomplete, 'off');
  assert.equal(input.attrs.name, undefined);
  const pending = search();
  assert.equal(sent.length, 1);
  const { url, options, finish } = sent[0];
  assert.equal(url, '/api/v1/operations/lookup');
  assert.equal(options.method, 'POST');
  assert.equal(options.headers['X-Hyperion-Node'], 'edge-west');
  assert.equal(options.headers['X-Hyperion-CSRF'], '1');
  assert.deepEqual(JSON.parse(options.body), { number: '+447700900123' });
  finish({});
  await pending;
  assert.equal(location.hash, '#/operations');
  assert.ok(links().includes('#/routing/test'));
  assert.ok(!links().join().includes('7700'));
});

test('local format checks block partial and non-telephone queries', async () => {
  const { sent, search, input, page } = await consoleView();
  for (const value of ['123', '+000000000', 'sip:+447700900123@example.invalid', '+447700900123;ext=1', '+1234567890123456', '07700)900123', '+44-7700--900123', '+4407700900123']) {
    await search(value);
    assert.equal(input.attrs['aria-invalid'], 'true');
    assert.match(page.textContent, /country code/);
  }
  assert.equal(sent.length, 0);
});

test('failed and forbidden lookups never echo proxy errors', async () => {
  const { page, sent, search } = await consoleView();
  for (const status of [400, 403, 429, 502]) {
    const result = search();
    sent.at(-1).finish({ error: 'private error with identity', problems: ['secret'] }, status);
    await result;
    const alert = page.all().find((el) => el.attrs.role === 'alert');
    assert.ok(alert?.textContent);
    assert.doesNotMatch(page.textContent, /private|secret/i);
  }
});

test('denied roles cannot submit a direct navigation to the lookup', async () => {
  for (const me of [{ role: 'key', scopes: ['trace', 'content'] }, { role: 'key', scopes: 'admin' }, { role: 'other' }]) {
    const { input, sent, links } = await consoleView(me);
    assert.equal(input, undefined);
    assert.equal(sent.length, 0);
    assert.deepEqual(links(), []);
  }
});

function snapshot() {
  const at = '2026-12-15T12:00:00Z';
  const failure = { at, step: 'policy', summary: 'Reservation refused', code: 488, action: 'Inspect the policy response.', latest: false };
  return { node: 'edge-west', site: 'West', at,
    registration: { node: 'serving-north', site: 'North', state: 'registered', contacts: 2, source: 'replica' },
    last_failure: failure,
    last_call: { at, state: 'answered', policy: 'authorised', charging: 'initial_grant',
      media: { state: 'one_way', from_caller: 1300, from_callee: 0 } },
    change: { state: 'near_failure', id: 57, at: '2026-12-15T11:54:00Z' },
    faults: [failure, { at, step: 'media', summary: 'No return packets', action: 'Inspect the return path.' }],
    limits: ['Recent records only'] };
}

function failedCall(code, step = 'signalling') {
  const r = snapshot();
  r.last_failure = { at: r.at, step, code, latest: true,
    summary: 'Call failed.', action: 'Check service health.' };
  r.faults = [r.last_failure];
  r.last_call = { at: r.at, state: 'failed', code, policy: 'unknown', charging: 'unknown' };
  return r;
}

test('a failed call points to matching evidence without assigning blame to a server', async () => {
  const { page, sent, search, links } = await consoleView({ role: 'key', scopes: ['read'] });
  const r = failedCall(503);
  r.servers = { asked: 3, answered: 2 };
  r.last_call.path = [
    { node: 'edge-a', function: 'pcscf', leg: 'orig', state: 'failed', code: 503 },
    { node: 'core-b', function: 'scscf', leg: 'exit', state: 'failed', code: 503, reason: 'sensitive' },
  ];
  const result = search();
  sent[0].finish(r);
  await result;
  assert.match(page.textContent, /Incomplete/);
  assert.match(page.textContent, /carrier leg recorded the same response/);
  assert.match(page.textContent, /Check the outbound route/);
  assert.doesNotMatch(page.textContent, /sensitive|carrier caused|Check service health/);
  assert.equal(sent.length, 1);
  assert.deepEqual(links(), []);
});

test('earlier attempts, other branches and incomplete evidence keep the original advice', async () => {
  const { page, sent, search } = await consoleView();
  for (const [latest, state, code, partState, partCode] of [
    [false, 'failed', 503, 'failed', 503],
    [undefined, 'failed', 503, 'failed', 503],
    [true, 'ended', 503, 'failed', 503],
    [true, 'failed', 408, 'failed', 503],
    [true, 'failed', 503, 'failed', 408],
    [true, 'failed', 503, 'ended', 503],
    [true, 'failed', 503, 'failed', '503'],
  ]) {
    const r = failedCall(503);
    r.last_failure.latest = latest;
    r.last_call = { ...r.last_call, state, code, path: [
      null, { node: 'core', function: 'scscf', leg: 'exit', state: partState, code: partCode },
    ] };
    const result = search();
    sent.at(-1).finish(r);
    await result;
    assert.match(page.textContent, /Check service health/);
    assert.doesNotMatch(page.textContent, /carrier leg recorded|Check the outbound route/);
  }
});

test('specific follow-up checks distinguish credit, access, routing and authentication outcomes', async () => {
  const { page, sent, search } = await consoleView();
  for (const [code, step, details, evidence, action] of [
    [403, 'charging', { charging: 'refused' }, /declined the credit request/, /reason for refusal/],
    [503, 'charging', { charging: 'unavailable' }, /unavailable at setup/, /charging service connection/],
    [488, 'media negotiation', { policy: 'rejected' }, /voice reservation was also refused/, /policy decision/],
    [408, 'signalling', { path: [{ function: 'pcscf', leg: 'term', state: 'failed', code: 408 }] },
      /called phone recorded a timeout/, /phone was reachable/],
    [407, 'signalling', {}, /Authentication was requested/, /authenticated retry/],
    [483, 'signalling', {}, /too many hops/, /forwarding rules/],
    [484, 'signalling', {}, /incomplete destination address/, /country code and prefix/],
    [513, 'signalling', {}, /too large/, /message size and transport/],
    [580, 'signalling', {}, /required condition/, /voice reservation at setup/],
  ]) {
    const r = failedCall(code, step);
    Object.assign(r.last_call, details);
    const result = search();
    sent.at(-1).finish(r);
    await result;
    const box = page.all().find(el => el.className?.includes('ops-diagnosis'));
    assert.match(box.textContent, evidence);
    assert.match(box.textContent, action);
    assert.doesNotMatch(box.textContent, /Check service health/);
  }
});

test('shows the path of a call through the servers, and which of them did not answer', async () => {
  const { page, sent, search } = await consoleView();
  let pending = search();
  const r = snapshot();
  r.servers = { asked: 4, answered: 3, missing: ['edge-b'] };
  r.limits.push('No answer from edge-b. What only they have recorded is missing here.');
  r.faults.push({ at: r.at, step: 'cluster', summary: 'This server lost contact with edge-b around this call.', action: 'Check that server.' });
  r.last_call.path = [
    { node: 'edge-a', site: 'West', function: 'pcscf', leg: 'orig', state: 'ended', code: 200, media: { state: 'two_way' } },
    { node: 'core-c', site: 'North', function: 'scscf', leg: 'orig', state: 'ended', code: 200, taken_over: true },
    { node: 'core-a', site: 'West', function: 'scscf', leg: 'exit', state: 'failed', code: 503, media: { state: 'one_way' } },
    { node: '', function: 'constructor', leg: 'toString', state: 'answered' },
  ];
  sent[0].finish(r);
  await pending;
  for (const term of ['Evidence from 3 of 4 servers', 'Incomplete', 'Path through the servers', 'Access edge, caller', 'edge-a , West', 'Packets both ways',
    'Core, caller', 'Taken over', 'Core, on the way to the carrier', 'SIP 503', 'Packets one way', 'Server, other part', 'Server unknown',
    'No answer from edge-b.', 'lost contact with edge-b']) {
    assert.ok(page.textContent.includes(term), term + ' in ' + page.textContent);
  }
  // One server on its own, or one of an earlier version, says nothing of others.
  pending = search();
  sent[1].finish(snapshot());
  await pending;
  assert.ok(page.textContent.includes('Evidence on this node'));
  for (const term of ['Path through the servers', 'Incomplete']) assert.ok(!page.textContent.includes(term), term);
});

test('shows the distinct serving and local nodes, earlier failure, media and charging limits', async () => {
  const { page, sent, links, search } = await consoleView();
  const pending = search('07700 900123');
  const r = snapshot();
  assert.equal(JSON.parse(sent[0].options.body).number, '+447700900123');
  sent[0].finish(r);
  await pending;
  for (const term of ['edge-west', 'West', 'Registered', 'serving-north', 'North', 'Replicated records', 'Contacts 2',
    'Reservation refused', 'Inspect the policy response.', '488', 'earlier call', 'Authorised', 'One direction only',
    'From caller 1,300', 'From callee 0', 'Initial grant', 'Confirm final settlement', 'Version 57', '11:54:00 UTC',
    '6m 0s before the failure', 'before attributing a cause', 'No return packets', 'Recent records only']) {
    assert.ok(page.textContent.includes(term), term);
  }
  assert.equal(page.textContent.match(/Reservation refused/g)?.length, 1);
  assert.deepEqual(links(), ['#/routing/test', '#/config/history']);
  assert.doesNotMatch(page.textContent, /Max RTP gap|Estimated missing packets|silence suppression/);
});

test('lookup pairs each observed gap with its own sender and distinguishes measured zero loss', async () => {
  const { page, sent, search, links } = await consoleView({ role: 'key', scopes: ['read'] });
  const r = snapshot();
  r.last_call.media = { state: 'two_way', from_caller: 1300, from_callee: 560,
    max_gap_from_caller_ms: 21.375, max_gap_from_callee_ms: 608.25, lost_from_caller: 0, lost_from_callee: 7,
    caller: 'hidden-sender', source: 'hidden-address', call_id: 'hidden-id' };
  const pending = search();
  sent[0].finish(r);
  await pending;
  const [caller, callee] = page.all().find((el) => el.className === 'ops-counts').children;
  assert.match(caller.textContent, /From caller 1,300\s+packets Max RTP gap 21\.375 ms Estimated missing packets 0$/);
  assert.match(callee.textContent, /From callee 560\s+packets Max RTP gap 608\.25 ms Estimated missing packets 7$/);
  const step = page.all().find((el) => el.tag === 'li' && el.textContent.includes('Audio at the relay'));
  assert.match(step.textContent, /Packets both ways/);
  assert.match(step.textContent, /relay measures.*Silence suppression.*source changes or failover.*what either party heard/);
  assert.ok(!step.all().some((el) => /\b(bad|warn)\b/.test(el.className)));
  assert.doesNotMatch(page.textContent, /hidden-|7700/);
  assert.ok(!links().some((link) => /hidden-|7700/.test(link)));
  assert.equal(sent.length, 1);
});

test('lookup shows only supported measurements and hides contradictory or malformed evidence', async () => {
  const { page, sent, search } = await consoleView();
  const lookup = async (media) => {
    const r = snapshot();
    r.last_call.media = media;
    const pending = search();
    sent.at(-1).finish(r);
    await pending;
    assert.doesNotMatch(page.textContent, /Lookup unavailable|hidden-|NaN|Infinity/);
    return page.textContent;
  };
  const both = { state: 'two_way', from_caller: 1, from_callee: 2, max_gap_from_caller_ms: 999,
    max_gap_from_callee_ms: 0.000001, lost_from_caller: 0 };
  const partial = await lookup(both);
  assert.match(partial, /From caller 1\s+packet/);
  assert.match(partial, /From callee 2\s+packets Max RTP gap <0\.001 ms/);
  assert.doesNotMatch(partial, /999 ms/);
  assert.doesNotMatch(partial, /Estimated missing packets/);
  const one = await lookup({ ...both, state: 'one_way', from_caller: 0, lost_from_caller: 9 });
  assert.match(one, /One direction only/);
  assert.doesNotMatch(one, /999 ms|Estimated missing packets/);
  for (const value of ['608', null, -1, true, ['hidden-id'], { name: 'hidden-name' }, 1e14]) {
    const text = await lookup({ ...both, from_caller: 42, max_gap_from_caller_ms: value, max_gap_from_callee_ms: 0,
      lost_from_caller: 0.5, lost_from_callee: value === 1e14 ? Number.MAX_SAFE_INTEGER + 1 : value });
    assert.match(text, /Packets both ways/);
    assert.doesNotMatch(text, /Max RTP gap|Estimated missing packets|silence suppression/);
  }
  for (const invalid of [{ state: 'one_way' }, { from_caller: 'hidden-count' }, { from_callee: null }]) {
    const text = await lookup({ ...both, ...invalid });
    assert.match(text, /No reliable packet counts/);
    assert.doesNotMatch(text, /Max RTP gap|Estimated missing packets/);
  }
});

test('general audio summary labels both directions and keeps older loss and jitter without invented gaps', async () => {
  const { audio } = await consoleView();
  const older = { from_caller: { packets: 99, lost: 1, jitter_ms: 4.25 }, from_callee: { packets: 100, lost: 0, jitter_ms: 2 } };
  const before = audio(older);
  assert.match(before.textContent, /99 \/ 100 pkts.*loss 1\.0%.*jitter 4\.3 ms/);
  assert.doesNotMatch(before.textContent, /Max RTP gap|silence suppression/);
  const now = audio({ from_caller: { ...older.from_caller, max_gap_ms: 600.125 },
    from_callee: { ...older.from_callee, max_gap_ms: 25 } });
  assert.equal(now.all().find((el) => el.tag === 'summary').textContent, 'Max RTP gap from caller 600.125 ms, from callee 25 ms');
  assert.match(now.textContent, /relay measures.*Silence suppression.*failover/);
  assert.ok(!now.all().some((el) => /\b(bad|warn)\b/.test(el.className)));
  const one = audio({ from_caller: { packets: 0, max_gap_ms: 50 }, from_callee: { packets: 12, max_gap_ms: 26.5 } });
  assert.match(one.textContent, /One-way: nothing from the caller/);
  assert.match(one.textContent, /Max RTP gap from callee 26\.5 ms/);
  assert.doesNotMatch(one.textContent, /50 ms|loss|jitter/);
});

test('general audio treats absent and untrusted directions as unknown and never prints raw metadata', async () => {
  const { audio } = await consoleView();
  for (const value of [0, 0.0000001, -1, NaN, Infinity, 9223372036855, 'hidden-id', ['hidden-name'], null, true]) {
    const row = audio({ from_caller: { packets: 5, max_gap_ms: value, lost: -1, jitter_ms: 'hidden-value' },
      from_callee: { packets: 'hidden-packets', max_gap_ms: 70, lost: 'hidden-count' } });
    assert.match(row.textContent, /5 \/ Unknown pkts/);
    assert.doesNotMatch(row.textContent, /One-way|loss|jitter|Max RTP gap|hidden-|NaN|Infinity/);
  }
  const row = audio({ from_caller: { packets: 2, lost: 0, jitter_ms: 0, max_gap_ms: 20.5 } });
  assert.match(row.textContent, /2 \/ Unknown pkts.*loss 0\.0%.*jitter 0\.0 ms.*Max RTP gap from caller 20\.5 ms/);
  assert.doesNotMatch(row.textContent, /One-way|from callee/);
});

test('read permission excludes admin actions and ignores unrelated data', async () => {
  const { page, sent, search, links } = await consoleView({ role: 'key', scopes: ['read'] });
  const result = search('0044 (0)7700-900123');
  const r = snapshot();
  r.change = { state: 'restricted', id: 123 };
  r.last_call.recording = r.last_call.call_id = r.password = r.change.comment = r.registration.impi = 'hidden-token';
  r.last_failure.summary = '<img src=x>';
  assert.equal(JSON.parse(sent[0].options.body).number, '+447700900123');
  sent[0].finish(r);
  await result;
  assert.deepEqual(links(), []);
  assert.ok(page.textContent.includes('<img src=x>'));
  assert.equal(page.all().some((el) => el.tag === 'img'), false);
  assert.doesNotMatch(page.textContent, /hidden-token|Version 123|Configuration history/);
});

test('empty and incomplete evidence stays unknown without inventing zeroes or successful service', async () => {
  const { page, sent, search } = await consoleView();
  const result = search('447700900123');
  sent[0].finish({ registration: { state: 'unknown' }, faults: [], limits: [] });
  await result;
  assert.match(page.textContent, /Registration unknown/);
  assert.match(page.textContent, /No matching failure/);
  assert.match(page.textContent, /No matching call/);
  assert.doesNotMatch(page.textContent, /Contacts 0|Registered|Authorised|Initial grant|both ways|No packets/);
  const next = search();
  const r = snapshot();
  r.last_call = { state: 'ended', media: { state: 'two_way', from_caller: 15 } };
  sent[1].finish(r);
  await next;
  assert.match(page.textContent, /No reliable packet counts/);
  assert.doesNotMatch(page.textContent, /Packets both ways|Authorised|Initial grant/);
  const invalid = search();
  sent[2].finish({});
  await invalid;
  assert.match(page.textContent, /Lookup unavailable/);
  assert.doesNotMatch(page.textContent, /serving-north/);
});

test('late results cannot overwrite a new number, cleared field, changed node or expired access', async () => {
  const { page, sent, search, input, state } = await consoleView();
  const first = search(), second = search('+447700900124');
  sent[1].finish({ ...snapshot(), site: 'Northwest' });
  await second;
  sent[0].finish({ ...snapshot(), site: 'Stale' });
  await first;
  assert.match(page.textContent, /Northwest/);
  assert.doesNotMatch(page.textContent, /Stale/);
  const third = search();
  page.all().find((el) => el.tag === 'button' && el.textContent === 'Clear').handlers.click();
  sent[2].finish(snapshot());
  await third;
  assert.equal(input.value, '');
  assert.ok(input.focused);
  assert.doesNotMatch(page.textContent, /Northwest|serving-north/);
  const fourth = search();
  state.node = 'another-edge';
  sent[3].finish(snapshot());
  await fourth;
  assert.doesNotMatch(page.textContent, /serving-north/);
  state.node = 'edge-west';
  const fifth = search();
  state.me = null;
  sent[4].finish(snapshot());
  await fifth;
  assert.doesNotMatch(page.textContent, /serving-north/);
});

test('compares two saved versions on this server and flags a save during the failed attempt', async () => {
  const { page, sent, search } = await consoleView();
  const r = snapshot();
  r.last_call.at = '2026-12-15T12:10:00Z';
  r.servers = { asked: 3, answered: 3 };
  Object.assign(r.change, { previous_id: 56, sections: ['routing', 'timers'], during_attempt: true, comment: 'hidden' });
  const result = search();
  sent[0].finish(r);
  await result;
  assert.match(page.textContent, /saved on edge-west 6m 0s before the failure/);
  assert.match(page.textContent, /attempt had already started/);
  assert.match(page.textContent, /Changes from version 56 to 57 Routing Timers/);
  assert.doesNotMatch(page.textContent, /hidden/);
  assert.equal(sent.length, 1);

  delete r.last_failure;
  r.change = { ...r.change, state: 'near_call', at: r.last_call.at, sections: [] };
  const second = search();
  sent[1].finish(r);
  await second;
  assert.match(page.textContent, /No visible differences/);
  assert.doesNotMatch(page.textContent, /attempt had already started/);
});

test('missing, invalid and non-admin history never reveals a partial comparison', async () => {
  const { page, sent, search } = await consoleView();
  for (const pair of [
    {}, { previous_id: 55, sections: ['routing'] }, { previous_id: 56 },
    { previous_id: 56, sections: ['routing', 'unknown-field'] },
    { previous_id: 56, sections: ['routing', 'routing'] },
    { previous_id: 56, sections: ['routing'], at: '2026-12-16T12:00:00Z' },
  ]) {
    const r = snapshot();
    Object.assign(r.change, pair);
    const result = search();
    sent.at(-1).finish(r);
    await result;
    assert.match(page.textContent, pair.at ? /No configuration evidence available/ : /comparison with the previous version is unavailable/);
    assert.doesNotMatch(page.textContent, /Changes from version|unknown-field/);
  }
  const reader = await consoleView({ role: 'key', scopes: ['read'] });
  const r = snapshot();
  Object.assign(r.change, { previous_id: 56, sections: ['routing'], during_attempt: true });
  const result = reader.search();
  reader.sent[0].finish(r);
  await result;
  assert.doesNotMatch(reader.page.textContent, /Configuration history|Changes from version|Version 57|attempt had already started/);
});

test('P-CSCF explains both request refusal and reply handling while preserving existing choices', async () => {
  const { state, page, functions, sent } = await consoleView();
  for (const value of ['reject', 'allow']) {
    state.cfg = { ims: { domain: 'ims.test' }, pcscf: { unprotected: value } };
    await functions(page, 'pcscf');
    const select = page.all().find(el => el.attrs.name === 'unprotected');
    assert.deepEqual(select.children.map(el => el.value), ['allow', 'reject']);
    assert.equal(select.children.find(el => el.attrs.selected === '').value, value);
    assert.match(page.textContent, /Requests and replies outside the security association/);
    assert.match(page.textContent, /silently discards affected ACKs and replies/);
    assert.match(page.textContent, /exempts BYE/);
  }
  assert.equal(sent.length, 0);
});

test('path keeps measurements with the matching relay even if the other has no evidence', async () => {
  const { page, sent, search } = await consoleView({ role: 'key', scopes: ['read'] });
  const r = snapshot();
  r.last_call.path = [
    { function: 'pcscf', node: 'first-edge', media: { state: 'two_way', from_caller: 13, from_callee: 14,
      max_gap_from_caller_ms: 52, lost_from_caller: 1 } },
    { function: 'pcscf', node: 'second-edge', media: { state: 'unknown', max_gap_from_callee_ms: 98, lost_from_callee: 7 } },
  ];
  const pending = search();
  sent[0].finish(r);
  await pending;
  const first = page.all().find(el => el.tag === 'li' && el.textContent.includes('first-edge'));
  const second = page.all().find(el => el.tag === 'li' && el.textContent.includes('second-edge'));
  assert.match(first.textContent, /Relay measurements From caller 13\s+packets Max RTP gap 52 ms Estimated missing packets 1/);
  assert.doesNotMatch(second.textContent, /Relay measurements|Max RTP gap|Estimated missing packets/);
});

async function compareRelays(path, media = path?.[0]?.media, servers) {
  const { page, sent, search, links } = await consoleView({ role: 'key', scopes: ['read'] });
  const r = snapshot();
  r.servers = servers;
  Object.assign(r.last_call, { path, media });
  const pending = search();
  sent[0].finish(r);
  await pending;
  assert.equal(sent.length, 1);
  assert.deepEqual(links(), []);
  assert.doesNotMatch(page.textContent, /Lookup unavailable|hidden-|7700|NaN|Infinity/);
  const panel = page.all().find(el => el.className?.split(' ').includes('ops-continuity'));
  const table = panel?.all().find(el => el.className === 'ops-compare');
  const rows = table?.children.find(el => el.tag === 'tbody').children || [];
  return { page, panel, table, rows };
}

test('continuity compares the same sender across named relay legs without counting the summary twice', async () => {
  const a = { state: 'two_way', from_caller: 150, from_callee: 201,
    max_gap_from_caller_ms: 125.5, lost_from_caller: 0, max_gap_from_callee_ms: 20, lost_from_callee: 3,
    uri: 'hidden-caller', relay: 'hidden-endpoint' };
  const b = { ...a, from_caller: 141, max_gap_from_caller_ms: 29, max_gap_from_callee_ms: 96, lost_from_caller: 5, lost_from_callee: 2 };
  const { panel, table, rows } = await compareRelays([
    { node: 'edge-a', function: 'pcscf', leg: 'orig', media: a },
    { node: 'core', function: 'scscf', leg: 'term' },
    { node: 'edge-b', function: 'pcscf', leg: 'term', media: b },
  ], b);
  assert.equal(rows.length, 2);
  assert.match(table.textContent, /Relay leg From caller From callee/);
  assert.equal(table.all().filter(el => el.attrs.scope === 'col').length, 3);
  assert.equal(rows[0].children[0].attrs.scope, 'row');
  assert.match(rows[0].textContent, /Leg 1 edge-a Access edge, caller 125.5 ms gap 0 missing 150 packets 20 ms gap 3 missing 201 packets/);
  assert.match(rows[1].textContent, /Leg 3 edge-b Access edge, phone called 29 ms gap 5 missing 141 packets 96 ms gap 2 missing 201 packets/);
  assert.match(panel.textContent, /From caller Highest loss estimate on leg 3. Longest gap on leg 1/);
  assert.match(panel.textContent, /From callee Highest loss estimate on leg 1. Longest gap on leg 3/);
  assert.match(panel.textContent, /Match streams and time windows.*Never add the losses/);
  assert.doesNotMatch(panel.textContent, /10 missing|earlier call|caused|quality good/);
});

test('one-way traffic, absent counters and unavailable peers remain distinct across a handover', async () => {
  const { panel, rows } = await compareRelays([
    { node: 'edge-a', media: { state: 'one_way', from_caller: 210, from_callee: 0, lost_from_callee: 888 } },
    { node: 'edge-b', taken_over: true, media: { state: 'two_way', from_caller: 207, from_callee: 201, max_gap_from_caller_ms: 80, lost_from_caller: 0 } },
    { node: 'edge-c', media: { state: 'unknown', lost_from_caller: 777 } },
  ], undefined, { asked: 4, answered: 3 });
  assert.match(panel.textContent, /Some servers did not answer.*takeover can reset sampling.*Check both owners/);
  assert.equal(rows[0].children[2].textContent, '0 packets');
  assert.match(rows[0].children[1].textContent, /Gap unknown Loss unknown 210 packets/);
  assert.match(rows[1].textContent, /Taken over.*80 ms gap 0 missing/);
  assert.match(rows[2].textContent, /Unknown Unknown/);
  assert.match(panel.textContent, /From callee No packets on leg 1.*check the media route/);
  assert.doesNotMatch(panel.textContent, /888|777|Longest gap on|Highest loss/);
});

test('display ties, unsupported zero loss and unsampled older estimates do not invent comparisons', async () => {
  const data = { state: 'two_way', from_caller: 25, from_callee: 14,
    max_gap_from_caller_ms: 20.000001, lost_from_caller: 0, lost_from_callee: 2 };
  const { panel, rows } = await compareRelays([{ media: data }, { media: { ...data, max_gap_from_caller_ms: 20.000002 } },
    { media: { ...data, max_gap_from_caller_ms: 0, lost_from_callee: 0 } }]);
  assert.match(rows[0].textContent, /20 ms gap 0 missing 25 packets Gap unknown 2 missing 14 packets/);
  assert.match(rows[2].textContent, /Gap unknown Loss unknown 25 packets Gap unknown Loss unknown 14 packets/);
  assert.match(panel.textContent, /From caller Check packet spacing.*From callee Estimated packet loss/);
  assert.doesNotMatch(panel.textContent, /Highest|Longest/);
});

test('invalid or contradictory counters cannot claim a direction or rank a relay', async () => {
  const { page, rows, panel } = await compareRelays([
    { media: { state: 'one_way', from_caller: 5, from_callee: 10, max_gap_from_caller_ms: 555, lost_from_caller: 555 } },
    { media: { state: 'two_way', from_caller: 'hidden-count', from_callee: 5, max_gap_from_callee_ms: 666 } },
    { media: { state: 'two_way', from_caller: 1, from_callee: 2, max_gap_from_caller_ms: 333,
      max_gap_from_callee_ms: 0.000001, lost_from_caller: Number.MAX_SAFE_INTEGER + 1, lost_from_callee: -1 } },
  ]);
  assert.doesNotMatch(page.textContent, /333|555|666|Packets one way/);
  assert.match(rows[0].textContent, /Unknown Unknown/);
  assert.match(rows[1].textContent, /Unknown Unknown/);
  assert.match(rows[2].textContent, /Gap unknown Loss unknown 1 packet <0.001 ms gap Loss unknown 2 packets/);
  assert.doesNotMatch(panel.textContent, /Longest|Highest|0 missing|No packets/);
});

test('an older single-relay report gives one shared check and cannot identify a second relay', async () => {
  const old = await compareRelays(undefined, { state: 'two_way', from_caller: 125, from_callee: 120 });
  assert.equal(old.table, undefined);
  assert.match(old.panel.textContent, /Only the selected relay has usable counts.*Both directions Packet counts only/);
  assert.doesNotMatch(old.panel.textContent, /leg 1|0 missing|Highest|Longest/);
  const none = await compareRelays([{ media: { state: 'unknown' } }]);
  assert.equal(none.panel, undefined);
});

test('the comparison obeys the 24-leg path limit and identifies multiple measured zeroes', async () => {
  const legs = Array.from({ length: 25 }, (_, i) => ({ node: i === 24 ? 'hidden-extra-leg' : 'edge',
    media: { state: i < 2 ? 'no_packets' : 'two_way', from_caller: i < 2 ? 0 : 10, from_callee: i < 2 ? 0 : 10 } }));
  const { rows, page, panel } = await compareRelays(legs);
  assert.equal(rows.length, 24);
  assert.match(page.textContent, /at most 24 call legs/);
  assert.match(panel.textContent, /Both directions No packets on 2 legs/);
});

async function serviceEvidence(path, servers, policy = 'unknown', state = 'ended') {
  const { page, sent, search, links } = await consoleView({ role: 'key', scopes: ['read'] });
  const r = snapshot();
  r.servers = servers;
  r.last_call = { at: r.at, state, policy, charging: 'unknown', path };
  const pending = search();
  sent[0].finish(r);
  await pending;
  assert.equal(sent.length, 1);
  assert.deepEqual(links(), []);
  assert.match(page.textContent, /Latest call/);
  assert.doesNotMatch(page.textContent, /hidden-|7700|\[object Object\]|undefined/);
  const panel = page.all().find(el => el.attrs['aria-label'] === 'Policy and charging by leg');
  const table = panel?.all().find(el => el.tag === 'table');
  const rows = table?.children.find(el => el.tag === 'tbody').children || [];
  return { page, panel, table, rows };
}

test('policy and charging keep leg numbers, setup, later results and partial coverage distinct', async () => {
  const { panel, table, rows } = await serviceEvidence([
    { function: 'pcscf', leg: 'orig', node: 'edge-a', state: 'ended', policy_initial: 'authorised', policy_update: 'released' },
    { function: 'tas', leg: 'as', node: 'other-service' },
    { function: 'scscf', leg: 'orig', node: 'core-b', state: 'ended', taken_over: true,
      credit_initial: 'granted', credit_end: 'cut_off', usage_final: 'acknowledged', usage_outstanding: true,
      reason: 'hidden-reason', credit_amount: 'hidden-amount', session_id: 'hidden-id' },
  ], { asked: 4, answered: 3 });
  assert.equal(rows.length, 2);
  assert.equal(table.attrs['aria-label'], 'Service evidence by call leg');
  assert.equal(table.all().filter(el => el.attrs.scope === 'col').length, 3);
  assert.match(table.textContent, /Call leg At setup Later records/);
  assert.equal(rows[0].children[0].attrs.scope, 'row');
  assert.match(rows[0].textContent, /Leg 1 edge-a Access edge, caller Policy Authorised Policy update Release recorded/);
  assert.match(rows[1].textContent, /Leg 3 core-b Core, caller Taken over Credit Granted Credit Cut off/);
  assert.match(rows[1].children[2].textContent, /Final usage Acknowledged Earlier usage Unconfirmed at close/);
  assert.match(panel.textContent, /Some servers did not answer/);
  assert.match(panel.textContent, /radio bearer.*bandwidth/);
  assert.match(panel.textContent, /final report only.*earlier usage.*billed amount/i);
  assert.doesNotMatch(panel.textContent, /other-service|charged correctly|payment confirmed|settled/i);
});

test('policy pending on a closed leg is historical and release alone never implies a grant', async () => {
  const edge = { function: 'pcscf', leg: 'term', state: 'ended' };
  const { panel, rows } = await serviceEvidence([
    { ...edge, policy_initial: 'pending', policy_update: 'rejected' },
    { ...edge, policy_initial: 'error', policy_update: 'pending' },
    { ...edge, policy_update: 'released' },
    { ...edge, policy_initial: 'unknown' },
  ]);
  assert.equal(rows.length, 4);
  assert.match(rows[0].textContent, /phone called Policy Pending at setup Policy update Rejected/);
  assert.match(rows[1].textContent, /Policy Error Policy update Pending at close/);
  assert.match(rows[2].textContent, /Server unknown.*No record Policy update Release recorded/);
  assert.match(rows[3].textContent, /Policy Unknown No record/);
  assert.doesNotMatch(panel.textContent, /still waiting|authorised|granted|charging check/i);
  for (const value of ['pending', 'released']) {
    const result = await serviceEvidence([null, { ...edge, policy_update: value, node: ['hidden-server'] }], undefined, value);
    assert.match(result.rows[0].textContent, /Leg 2 Server unknown/);
    assert.match(result.page.textContent, value === 'pending' ? /Voice reservation Pending at close/ :
      /Voice reservation Release recorded/);
    assert.doesNotMatch(result.page.textContent, /The reservation ended|delayed response/);
  }
});

test('policy summaries stay accurate without a service table or with the policy leg outside the path limit', async () => {
  const truncated = Array.from({ length: 25 }, (_, i) => i === 24 ?
    { function: 'pcscf', leg: 'orig', policy_initial: 'authorised', node: 'hidden-edge' } :
    { function: 'tas', leg: 'as' });
  for (const path of [undefined, truncated]) {
    const release = await serviceEvidence(path, undefined, 'released');
    assert.equal(release.panel, undefined);
    assert.match(release.page.textContent, /Voice reservation Release recorded/);
    assert.doesNotMatch(release.page.textContent, /The reservation ended|Policy control granted/);
    for (const state of ['ended', 'failed']) {
      const closed = await serviceEvidence(path, undefined, 'pending', state);
      assert.equal(closed.panel, undefined);
      assert.match(closed.page.textContent, /Voice reservation Pending at close/);
      assert.doesNotMatch(closed.page.textContent, /delayed response/);
    }
    const live = await serviceEvidence(path, undefined, 'pending', 'answered');
    assert.equal(live.panel, undefined);
    assert.match(live.page.textContent, /Voice reservation Pending Check for a delayed response/);
    assert.doesNotMatch(live.page.textContent, /Pending at close/);
  }
});

test('refused or unavailable credit is a setup outcome and a grant on its own has no final result', async () => {
  const core = { function: 'scscf', leg: 'orig', state: 'failed', node: 'core' };
  const { rows, panel } = await serviceEvidence([
    { ...core, credit_end: 'refused' }, { ...core, credit_end: 'unavailable' },
    { ...core, credit_initial: 'granted' },
  ]);
  assert.equal(rows.length, 3);
  assert.match(rows[0].textContent, /Credit Refused No record/);
  assert.match(rows[1].textContent, /Credit Unavailable No record/);
  assert.match(rows[2].textContent, /Credit Granted No record/);
  assert.doesNotMatch(panel.textContent, /Policy check|Acknowledged|Unconfirmed at close|Cut off/);
});

test('final and earlier usage require an initial grant on the same closed core leg', async () => {
  const core = { function: 'scscf', leg: 'orig', state: 'ended' };
  const usage = { usage_final: 'acknowledged', usage_outstanding: true };
  const { rows, panel } = await serviceEvidence([
    { ...core, ...usage },
    { ...core, credit_initial: 'granted', credit_end: 'cut_off', state: 'answered', ...usage },
    { ...core, credit_initial: 'granted', state: 'failed', usage_final: 'unknown', usage_outstanding: 'true' },
    { ...core, credit_initial: 'granted', usage_final: 'rejected', usage_outstanding: false },
    { ...core, credit_initial: 'granted', usage_final: 'unanswered' },
    { ...core, credit_initial: 'granted', usage_final: 'hidden-outcome', usage_outstanding: true },
  ]);
  assert.equal(rows.length, 5);
  assert.match(rows[0].textContent, /Leg 2.*Credit Granted No record/);
  assert.match(rows[1].textContent, /Final usage Unknown/);
  assert.match(rows[2].textContent, /Final usage Rejected/);
  assert.match(rows[3].textContent, /Final usage Unanswered/);
  assert.match(rows[4].textContent, /Credit Granted No record/);
  assert.doesNotMatch(panel.textContent, /Unconfirmed at close|Acknowledged|Cut off/);
});

test('older reports, unrelated legs, impossible grants and malformed service states add no section', async () => {
  const edge = { function: 'pcscf', leg: 'orig', state: 'ended' };
  const core = { function: 'scscf', leg: 'orig', state: 'ended' };
  const evidence = { policy_initial: 'authorised', credit_initial: 'granted', usage_final: 'acknowledged' };
  for (const path of [undefined, [], [edge, core], [
    { ...edge, credit_initial: 'granted', credit_end: 'cut_off' },
    { ...core, policy_initial: 'authorised', policy_update: 'rejected' },
    { ...core, credit_initial: 'granted', credit_end: 'refused', usage_final: 'acknowledged' },
    { ...core, credit_initial: 'granted', credit_end: 'unavailable' },
    { ...core, state: 'setup', credit_end: 'refused' },
    { ...edge, policy_initial: ['authorised'], policy_update: 'constructor' },
    { ...core, credit_initial: ['granted'], credit_end: { toString: 'hidden-credit' }, usage_final: 'acknowledged' },
    ...['exit', 'term', 'inbound', 'vm', 'as', ['orig']].map(leg => ({ ...core, ...evidence, leg })),
    ...['tas', 'accounts', null, ['pcscf'], 'other'].map(fn => ({ ...edge, ...evidence, function: fn })),
    { ...edge, ...evidence, leg: 'exit' }, { ...edge, policy_initial: 'hidden-policy', policy_update: '__proto__' },
  ]]) {
    const { panel } = await serviceEvidence(path);
    assert.equal(panel, undefined);
  }
});

test('service evidence honours the 24-leg boundary and ignores unsafe usage values', async () => {
  const core = { function: 'scscf', leg: 'orig', credit_initial: 'granted', state: 'ended',
    usage_final: ['acknowledged'], usage_outstanding: 1 };
  const path = Array.from({ length: 25 }, (_, i) => i === 24 ? { ...core, node: 'hidden-extra-leg' } : core);
  const { panel, rows } = await serviceEvidence(path);
  assert.equal(rows.length, 24);
  assert.match(rows[23].textContent, /Leg 24.*Credit Granted No record/);
  assert.doesNotMatch(panel.textContent, /Final usage|Earlier usage|Leg 25/);
});
