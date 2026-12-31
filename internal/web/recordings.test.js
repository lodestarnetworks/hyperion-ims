'use strict';
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { test } = require('node:test');
const vm = require('node:vm');

class Element {
  constructor(tag) { this.tag = tag; this.children = []; this.attrs = {}; }
  setAttribute(k, v) { this.attrs[k] = v; }
  append(...items) { this.children.push(...items); }
}
const page = vm.createContext({
  window: { addEventListener() {} }, fetch: () => new Promise(() => {}), Node: Element,
  document: { createElement: (tag) => new Element(tag), createTextNode: String },
});
vm.runInContext(readFileSync(join(__dirname, 'static/assets/app.js'), 'utf8'), page);
const state = vm.runInContext('state', page);
const links = (stats) => [].concat(page.recordings(stats) || []).map(({ children: [a] }) => [a.attrs.href, a.children.join('')]);

test('a call that stayed at one node has one link, to the node that is looked at', () => {
  const file = '/var/lib/hyperion-ims/recordings/2026-12-26/150405-a_b.wav';
  state.node = '';
  assert.deepEqual(links({ recording: file }), [['/api/v1/recordings?file=' + encodeURIComponent(file), 'Recording']]);
  state.node = 'core-b';
  assert.deepEqual(links({ recording: file }), [['/api/v1/recordings?file=' + encodeURIComponent(file) + '&node=core-b', 'Recording']]);
  for (const none of [undefined, null, {}, { recording_parts: [] }]) assert.deepEqual(links(none), []);
});

test('each part of a recording is fetched from the node that has it', () => {
  state.node = 'core-b';
  const parts = [{ node: 'core a&b', file: '/r/1 first.wav' }, { node: 'core-b', file: '/r/2.wav' }];
  assert.deepEqual(links({ recording: '/r/2.wav', recording_parts: parts }), [
    ['/api/v1/recordings?file=%2Fr%2F1%20first.wav&node=core%20a%26b', 'Recording, part 1 at core a&b'],
    ['/api/v1/recordings?file=%2Fr%2F2.wav&node=core-b', 'Recording, part 2 at core-b'],
  ]);
  // Nothing was heard at the node that has the call record.
  assert.deepEqual(links({ recording: '/r/2.wav', recording_parts: parts.slice(0, 1) }), [
    ['/api/v1/recordings?file=%2Fr%2F1%20first.wav&node=core%20a%26b', 'Recording at core a&b'],
  ]);
});
