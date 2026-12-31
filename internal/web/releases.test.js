'use strict';
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { test } = require('node:test');
const vm = require('node:vm');

const asset = (name) => readFileSync(join(__dirname, 'static/assets', name), 'utf8');
const viewer = asset('releases.js'), app = asset('app.js');
const trial = vm.createContext({});
vm.runInContext(viewer, trial);
const read = (d) => trial.readReleaseTrial(JSON.stringify(d));
const sha = (c) => c.repeat(64);

// Local fixture data only. A replacement and a restoration each start a
// new process. Untouched members must stay on their first generation.
function report(outcome = 'rolled_back', rejectAt = null) {
  const nodes = [1, 2, 3], installed = nodes.slice(0, rejectAt ?? 3);
  const restored = outcome === 'promoted' ? [] : installed.slice().reverse();
  const check = (node, generation) => ({
    node, generation, release: generation === 2 ? 'candidate' : 'previous',
    health: 200, ready: 200, sip_options: 200, diameter_ready: 503,
  });
  const stages = [
    { stage: 'baseline', node: 0, passed: true, checks: nodes.map((i) => check(i, 1)) },
    ...installed.map((node) => ({
      stage: node === 1 ? 'canary' : 'promote', node, passed: node !== rejectAt,
      backup_sha256: sha(String(node)), checks: nodes.map((i) => check(i, i <= node ? 2 : 1)),
    })),
    ...restored.map((node) => ({
      stage: 'rollback', node, passed: true, checks: [check(node, 3)],
      backup_sha256: sha(String(node)), restored_sha256: sha(String(node)),
    })),
  ];
  if (restored.length) stages.push({ stage: 'restored', node: 0, passed: true,
    checks: nodes.map((i) => check(i, restored.includes(i) ? 3 : 1)) });
  return { schema: 'hyperion.staged-upgrade.v1', scope: 'disposable-loopback-only',
    previous_sha256: sha('a'), candidate_sha256: sha('b'), preflight: true, cleanup: true,
    outcome, reject_at: rejectAt, reason: rejectAt ? 'Node ' + rejectAt + ' required an online Diameter peer' : undefined,
    attempted: installed, promoted: rejectAt ? installed.slice(0, -1) : installed.slice(), rolled_back: restored, stages };
}

test('three-member promotion and reverse restoration show each observed check', () => {
  const promotion = read(report('promoted')), rollback = read(report());
  assert.equal(promotion.title, 'Promoted in lab');
  assert.equal(promotion.attempted, 3);
  assert.equal(promotion.restored, 0);
  assert.equal(promotion.rows.length, 12);
  assert.ok(promotion.rows.slice(-3).every((r) => r.release === 'candidate'));
  assert.equal(rollback.rows.length, 18);
  assert.equal(rollback.restored, 3);
  assert.equal(rollback.rows.filter((r) => r.gate === 'Backup matched').map((r) => r.member).join(), '3,2,1');
  assert.ok(rollback.rows.slice(-3).every((r) => r.release === 'previous'));
  assert.ok(rollback.rows.every((r) => r.checks === '200 / 200 / 200' && r.diameter === 503));
});

test('a failed trial restores every attempted member including the rejected one', () => {
  for (const stop of [1, 2, 3]) {
    const parsed = read(report('rejected', stop));
    assert.equal(parsed.title, 'Promotion stopped and restored');
    assert.equal(parsed.attempted, stop);
    assert.equal(parsed.restored, stop);
    assert.equal(parsed.rows.length, 6 + stop * 4);
    assert.equal(parsed.rows.filter((r) => r.gate === 'Stopped').length, 3);
    assert.equal(parsed.rows.find((r) => r.gate === 'Backup matched').member, stop);
  }
});

test('rejects malformed, oversized and contradictory reports', () => {
  for (const raw of [null, '[]', 'null', '{', ' '.repeat(65537) + JSON.stringify(report())]) {
    assert.throws(() => trial.readReleaseTrial(raw));
  }
  for (const changes of [
    { schema: 'other' }, { scope: 'other' }, { outcome: 'failed' }, { outcome: ['rolled_back'] },
    { outcome: '__proto__' }, { previous_sha256: 'short' }, { candidate_sha256: sha('a') },
    { preflight: false }, { cleanup: false }, { cleanup: 'yes' }, { cleanup_errors: ['left running'] },
    { reject_at: 2 }, { reason: 'interrupted' }, { error: 'partial' }, { stages: null },
  ]) assert.throws(() => read(Object.assign(report(), changes)), JSON.stringify(changes));
  for (const changes of [{ reason: undefined }, { reason: 'different gate' }, { reject_at: 1 }, { promoted: [1, 2] }]) {
    assert.throws(() => read(Object.assign(report('rejected', 2), changes)), JSON.stringify(changes));
  }
});

test('rejects reordered, incomplete and conflicting member evidence', () => {
  for (const change of [
    d => d.attempted.reverse(), d => d.promoted.pop(), d => d.rolled_back.reverse(),
    d => d.stages.splice(3, 1), d => d.stages.pop(), d => d.stages.push(d.stages[0]),
    d => { d.stages[1].stage = 'promote'; }, d => { d.stages[3].node = 2; },
    d => { d.stages[2].checks[1].node = 1; }, d => d.stages[1].checks.reverse(),
    d => { d.stages[4].error = 'backup failed'; }, d => { d.stages[7].passed = false; },
    d => { d.stages[4].candidate_stop = 'unclean'; }, d => { d.stages[6].checks[0].error = 'offline'; },
    d => { d.stages[4].restored_sha256 = sha('2'); },
    d => { d.stages[4].restored_sha256 = d.stages[4].backup_sha256 = sha('1'); },
    d => { delete d.stages[1].backup_sha256; }, d => { delete d.stages[0].checks[0].generation; },
    d => { d.stages[2].checks[2].generation = 2; }, d => { d.stages[4].checks[0].generation = 1; },
    d => { d.stages[7].checks[2].release = 'candidate'; }, d => { d.stages[2].checks[0].release = 'previous'; },
    d => { d.stages[0].checks[0].health = 503; }, d => { d.stages[6].checks[0].ready = 502; },
    d => { d.stages[1].checks[1].sip_options = '200'; }, d => { d.stages[2].checks[0].diameter_ready = 200; },
  ]) {
    const d = report();
    change(d);
    assert.throws(() => read(d), String(change));
  }
});

function consolePage() {
  const ctx = vm.createContext({ window: { addEventListener() {} }, fetch: () => new Promise(() => {}) });
  vm.runInContext(viewer, ctx);
  vm.runInContext(app, ctx);
  const { state, PAGES } = vm.runInContext('({state,PAGES})', ctx);
  state.me = { role: 'admin' };
  state.node = 'north';
  const requests = [], modals = [], notices = [], confirmations = [];
  let reloads = 0, closes = 0;
  const h = (tag, attrs, ...kids) => ({ tag, attrs, children: kids.flat(Infinity).filter(Boolean),
    replaceChildren(...next) { this.children = next; },
    append(...more) { this.children.push(...more); } });
  ctx.h = h;
  ctx.fetch = (path, opts) => new Promise((resolve) => requests.push({ path, opts,
    reply: (data, status = 200) => resolve({ status, ok: status === 200, text: async () => JSON.stringify(data) }) }));
  ctx.toast = (...args) => notices.push(args);
  ctx.route = () => reloads++;
  ctx.modal = (title, body, actions) => modals.push({ title, body, buttons: actions(() => closes++).filter(Boolean) });
  ctx.confirmBox = (title, message, action, submit) => confirmations.push({ title, message, action, submit });
  const restore = () => modals[0].buttons.find((b) => b.children[0] === 'Restore this version');
  const preview = async (changes = {}) => {
    const opened = ctx.showVersion({ id: 7 });
    assert.equal(requests[0].path, '/api/v1/config/versions/7');
    requests[0].reply({ id: 7, diff: ['- before', '+ after'], preview: allowed(), ...changes });
    await opened;
  };
  return { ctx, state, PAGES, h, requests, modals, notices, confirmations, restore, preview,
    closed: () => closes, reloaded: () => reloads };
}

test('the trial file stays local and a stale read cannot replace the latest review', async () => {
  const { requests, h, PAGES } = consolePage();
  const root = h('div');
  await PAGES.config(root, 'releases');
  const walk = (el) => [el, ...(el.children || []).flatMap(walk)];
  const nodes = walk(root), input = nodes.find((el) => el.attrs?.type === 'file');
  const output = nodes.find((el) => el.attrs?.['aria-live'] === 'polite');
  const pick = (...files) => input.attrs.onchange({ target: { files } });
  let finish;
  const pending = pick({ size: 16, text: () => new Promise((resolve) => { finish = resolve; }) });
  await pick({ size: 100, text: async () => JSON.stringify({ ...report(), command: '<script>unused</script>' }) });
  const good = JSON.stringify(output);
  assert.match(good, /Restored after trial/);
  assert.doesNotMatch(good, /unused/);
  finish(JSON.stringify(report('promoted')));
  await pending;
  assert.equal(JSON.stringify(output), good);
  let readFile = false;
  await pick({ size: 65537, text: () => { readFile = true; } });
  assert.equal(readFile, false);
  assert.match(JSON.stringify(output), /No verified sequence/);
  assert.doesNotMatch(JSON.stringify(output), /Restored after trial/);
  await pick();
  assert.equal(output.children.length, 0);
  assert.equal(requests.length, 0);
});

function allowed() {
  return { allowed: true, node: 'north', expected: sha('a'), active_legs: 12, changes: ['routing', 'media'], shared: ['routing'] };
}

test('blocked, missing, malformed and unchanged previews never offer restoration', async () => {
  for (const response of [
    { preview: undefined }, { preview: { allowed: false, reason: 'Drain required' } },
    { preview: { ...allowed(), expected: 'bad' } }, { preview: { ...allowed(), expected: [sha('a')] } },
    { preview: { ...allowed(), changes: null } }, { preview: { ...allowed(), shared: null } },
    { diff: ['  context only'] },
  ]) {
    const page = consolePage();
    await page.preview(response);
    assert.equal(page.restore(), undefined);
    assert.equal(page.requests.length, 1);
  }
});

test('switching member during preview or confirmation stops the operation', async () => {
  const stale = consolePage(), pending = stale.preview();
  stale.state.node = 'south';
  await pending;
  assert.equal(stale.modals.length, 0);
  const page = consolePage();
  await page.preview();
  page.restore().attrs.onclick();
  page.state.node = 'south';
  await page.confirmations[0].submit();
  assert.equal(page.requests.length, 1);
  assert.match(JSON.stringify(page.notices), /selected member changed/);
});

test('explicit confirmation sends one guarded restore for the reviewed member and version', async () => {
  const page = consolePage();
  await page.preview();
  assert.match(JSON.stringify(page.modals[0].body), /Active call legs/);
  assert.doesNotMatch(JSON.stringify(page.modals[0].body), new RegExp(sha('a')));
  page.restore().attrs.onclick();
  assert.equal(page.requests.length, 1);
  const confirm = page.confirmations[0];
  assert.match(confirm.message, /north/);
  assert.match(confirm.message, /routing/);
  const posted = confirm.submit();
  await confirm.submit();
  assert.equal(page.requests.length, 2);
  const request = page.requests[1];
  assert.equal(request.path, '/api/v1/config/versions/7/restore?expected=' + sha('a'));
  assert.equal(request.opts.method, 'POST');
  assert.equal(request.opts.headers['X-Hyperion-Node'], 'north');
  assert.equal(request.opts.headers['X-Hyperion-CSRF'], '1');
  request.reply({ version: { id: 8 } });
  await posted;
  assert.equal(page.closed(), 1);
  assert.equal(page.reloaded(), 1);
  assert.match(JSON.stringify(page.notices), /Restored as version 8/);
});

test('a stale history conflict cannot fall back to an unconditional restore', async () => {
  const page = consolePage();
  await page.preview();
  page.restore().attrs.onclick();
  const posted = page.confirmations[0].submit();
  page.requests[1].reply({ error: 'History changed' }, 409);
  await posted.catch(() => {});
  assert.match(JSON.stringify(page.notices), /History changed/);
  assert.equal(page.requests.length, 2);
  assert.equal(page.closed(), 0);
  assert.equal(page.reloaded(), 0);
});

test('a guarded restore with warnings tells the operator to check the saved state', async () => {
  const page = consolePage();
  await page.preview({ preview: { ...allowed(), shared: [] } });
  page.restore().attrs.onclick();
  assert.match(page.confirmations[0].message, /No shared sections/);
  const posted = page.confirmations[0].submit();
  page.requests[1].reply({ version: { id: 8 }, notes: ['Check the peer'] });
  await posted;
  assert.match(JSON.stringify(page.notices), /Applied with warnings.*Check the peer/);
  assert.equal(page.reloaded(), 1);
});
