'use strict';
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { test } = require('node:test');
const vm = require('node:vm');

test('address status distinguishes permission, availability and stale ownership', () => {
  const js = readFileSync(join(__dirname, 'static/assets/app.js'), 'utf8');
  const state = vm.runInNewContext('(' + js.slice(js.indexOf('function floatingState('), js.indexOf('const enc = encodeURIComponent;')) + ')',
    { pill: (label, colour) => [label, colour] });
  const live = { state: 'alive' };
  const expect = (claim, text, colour, member = live) =>
    assert.deepEqual(state({address: '192.0.2.10', ...claim}, member), ['192.0.2.10 ' + text, colour]);
  expect({}, 'standing by', 'info');
  expect({ held: true }, 'held', 'ok', { self: true });
  expect({ behind: 2 }, 'catching up', 'info');
  expect({ waiting: true }, 'waiting for election', 'info');
  expect({ permit: 'waiting' }, 'awaiting permit', 'warn');
  expect({ permit: 'unknown', held: true }, 'check ownership', 'bad');
  expect({ permit: 'granted' }, 'permitted, waiting for election', 'info');
  expect({ permit: 'granted', held: true }, 'held', 'ok');
  expect({ permit: 'granted', held: true }, 'ownership unknown', 'warn', { state: 'dead' });
  expect({ held: true }, 'ownership unknown', 'warn', { state: 'joining' });
});
