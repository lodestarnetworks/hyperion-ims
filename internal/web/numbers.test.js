'use strict';
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { test } = require('node:test');
const vm = require('node:vm');

// Load the actual console with its initial request held locally.
const consolePage = vm.createContext({ window: { addEventListener() {} }, fetch: () => new Promise(() => {}) });
vm.runInContext(readFileSync(join(__dirname, 'static/assets/app.js'), 'utf8'), consolePage);
const { phoneLabel, numberLabel, publicIdentity } = consolePage;

test('UK phone fields and marked URIs retain their suffixes and exactly one plus', () => {
  for (const [input, expected] of [
    ['447700900123', '+447700900123'],
    ['441632960123', '+441632960123'],
    ['tel:441632960123;ext=9', 'tel:+441632960123;ext=9'],
    ['sip:447700900123@ims.example;user=phone', 'sip:+447700900123@ims.example;user=phone'],
    ['sips:447700900123;ext=2@ims.example;user=phone;lr', 'sips:+447700900123;ext=2@ims.example;user=phone;lr'],
  ]) {
    assert.equal(phoneLabel(input), expected);
    assert.equal(phoneLabel(expected), expected);
    assert.equal(numberLabel(expected), expected);
  }
});

test('short codes, private users and local numbers stay unchanged', () => {
  for (const input of [
    '999', '112', '1571', '44123', '440770090012', '07700900123', '4416329601234',
    'sip:447700900123@ims.example', 'sip:user+desk@ims.example', 'sip:447700900123@ims.example;user=ip',
    'sip:447700900123;phone-context=example.org@ims.example;user=phone',
    'tel:447700900123;phone-context=+44', 'sip:447700900123@ims.example?to=foo;user=phone',
    're:^44(.*)', 'withheld', '', null,
  ]) {
    assert.equal(phoneLabel(input), input);
    assert.equal(numberLabel(input), input);
  }
  assert.equal(phoneLabel('12025550123'), '12025550123');
  assert.equal(numberLabel('12025550123'), '+12025550123');
});

test('registration labels find telephone aliases without changing the raw identities', () => {
  const login = 'sip:447700900123@ims.example';
  const ids = Object.freeze(['sip:user+desk@ims.example', login, 'tel:447700900123']);
  assert.equal(publicIdentity(ids, login), 'tel:+447700900123');
  assert.equal(publicIdentity([login], login), login);
  assert.equal(publicIdentity(null, 'tel:447700900123'), 'tel:+447700900123');
  assert.equal(publicIdentity(['sip:guest@ims.example', 'tel:+12025550123'], login), 'tel:+12025550123');
});

test('registration lookup and deregistration still address the exact registered identity', async () => {
  const impu = 'sip:447700900123@ims.example';
  const path = '/api/v1/registrations/' + encodeURIComponent(impu);
  const requests = [];
  const api = vm.runInContext('api', consolePage);
  api.get = async (url) => {
    requests.push(['GET', url]);
    return { record: { impu, implicit: [impu, 'tel:447700900123'] } };
  };
  api.del = async (url) => requests.push(['DELETE', url]);
  let deregister;
  consolePage.h = (tag, attrs, ...children) => ({ tag, attrs, children });
  consolePage.modal = (title, body, actions) => {
    assert.equal(title, 'Registration tel:+447700900123');
    assert.ok(JSON.stringify(body).includes(impu));
    deregister = actions(() => {})[1].attrs.onclick;
  };
  consolePage.confirmBox = (title, message, label, ok) => ok();
  consolePage.toast = consolePage.route = () => {};
  await consolePage.regDetail(impu);
  await deregister();
  assert.deepEqual(requests, [['GET', path], ['DELETE', path]]);
});
