'use strict';
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { test } = require('node:test');
const vm = require('node:vm');

// Run the actual rule editor with local controls and a captured API call.
test('preview and apply use the same draft, and stale responses are discarded', async () => {
  const page = vm.createContext({ window: { addEventListener() {} }, fetch: () => new Promise(() => {}) });
  vm.runInContext(readFileSync(join(__dirname, 'static/assets/app.js'), 'utf8'), page);
  const { api, state } = vm.runInContext('({api, state})', page);
  const rule = { id: 'main', priority: 10, enabled: true, record: true, action: 'route', trunks: ['old'],
    headers: [{ op: 'set', name: 'X-Token', value: 'secret-sip' }],
    match: { methods: ['INVITE'], routing_number: '^44' }, rewrite: { pattern: '44', replacement: '0' } };
  state.cfg = { routing: { rules: [rule], trunks: [{ id: 'old', password: 'secret-trunk' }, { id: 'new' }], hook: { secret: 'secret-hook' } } };
  const controls = {}, actions = {};
  let saved, previewed, input, finish;
  page.h = (tag, attrs, ...children) => {
    const el = { tag, ...attrs, children, value: String(attrs?.value ?? ''),
      addEventListener(type, fn) { if (type === 'input') input = fn; },
      querySelector(selector) { return controls[selector.split('"')[1]]; },
      append(child) { this.children.push(child); },
      replaceChildren(...values) { this.children = values; } };
    if (tag === 'select') el.value = children.flat().find((x) => x.selected)?.value || '';
    if (attrs?.name) controls[attrs.name] = el;
    if (tag === 'button') actions[children[0]] = el;
    if (attrs?.['aria-live']) controls.result = el;
    return el;
  };
  page.modal = (_title, _form, buttons) => buttons(() => {});
  page.applyCfg = async (cfg) => { saved = cfg; return false; };
  api.post = (path, body) => {
    assert.equal(path, '/api/v1/routing/preview');
    previewed = JSON.parse(JSON.stringify(body));
    return new Promise((resolve) => { finish = resolve; });
  };
  page.editRule(rule);
  controls.sample_numbers.value = '02079460123,\n07700900123';
  controls.trunks.value = 'new,old';
  controls.rw_pattern.value = '';
  const button = actions['Compare routes'];
  assert.equal(button.type, 'button');
  const pending = button.onclick();
  assert.equal(saved, undefined);
  assert.equal(previewed.calls.length, 2);
  assert.equal(previewed.calls[0].direction, 'originating');
  assert.ok(!JSON.stringify(previewed).includes('secret-'));
  assert.deepEqual(previewed.rules[0].trunks, ['new', 'old']);
  assert.equal(previewed.rules[0].rewrite, undefined);
  assert.equal(previewed.rules[0].record, true);
  assert.equal(previewed.rules[0].match.routing_number, '^44');
  assert.deepEqual(previewed.rules[0].match.methods, ['INVITE']);
  assert.deepEqual(state.cfg.routing.rules[0].trunks, ['old']);
  input();
  finish({ changed: 0, results: [] });
  await pending;
  assert.deepEqual(controls.result.children, []);
  const next = button.onclick();
  finish({ changed: 1, warnings: ['No lookups'], results: [
    { normalised: '442079460123', active: { action: 'none' }, candidate: { action: 'reject', code: 486 }, changes: ['action'] }
  ] });
  await next;
  assert.match(JSON.stringify(controls.result.children), /1 of 1 sample decisions changed/);
  await actions.Apply.onclick();
  assert.equal(previewed.inherit_headers, true);
  assert.deepEqual(JSON.parse(JSON.stringify(saved.routing.rules)), [{ ...previewed.rules[0], headers: rule.headers }]);
});
