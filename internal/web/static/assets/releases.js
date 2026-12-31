'use strict';

// Read local evidence only. An uploaded report cannot select a server,
// specify a command, provide markup or control a deployment.
function readReleaseTrial(raw) {
  const requireValue = ok => { if (!ok) throw new Error('Incomplete or inconsistent upgrade report.'); };
  requireValue(typeof raw === 'string' && raw.length <= 65536);
  const d = JSON.parse(raw);
  const digest = x => typeof x === 'string' && /^[a-f0-9]{64}$/.test(x);
  const equal = (a, b) => JSON.stringify(a) === JSON.stringify(b);
  requireValue(d?.schema === 'hyperion.staged-upgrade.v1' && d.scope === 'disposable-loopback-only' &&
    d.preflight === true && d.cleanup === true && digest(d.previous_sha256) && digest(d.candidate_sha256) &&
    d.previous_sha256 !== d.candidate_sha256 && !('error' in d) && !('cleanup_errors' in d) &&
    Array.isArray(d.stages) && d.stages.length >= 2 && d.stages.length <= 8);
  const names = { promoted: 'Promoted in lab', rolled_back: 'Restored after trial', rejected: 'Promotion stopped and restored' };
  requireValue(typeof d.outcome === 'string' && Object.hasOwn(names, d.outcome));
  const nodes = [1, 2, 3], count = d.attempted?.length;
  const attempts = nodes.slice(0, count);
  const rejected = d.outcome === 'rejected';
  const rollback = d.outcome !== 'promoted';
  requireValue(count >= 1 && count <= 3 && (rejected || count === 3) && equal(attempts, d.attempted));
  requireValue(rejected ? d.reject_at === count && d.reason === 'Node ' + count + ' required an online Diameter peer'
    : d.reject_at === null && !('reason' in d));
  requireValue(equal(d.promoted, attempts.slice(0, rejected ? count - 1 : count)));
  requireValue(equal(d.rolled_back, rollback ? [...attempts].reverse() : []));
  const order = [['baseline', 0], ...attempts.map(i => [i === 1 ? 'canary' : 'promote', i])];
  if (rollback) order.push(...d.rolled_back.map(i => ['rollback', i]), ['restored', 0]);
  requireValue(order.length === d.stages.length);
  const installed = new Set(), backups = new Map(), rows = [];
  const titles = {baseline: 'Before upgrade', canary: 'First member', promote: 'Promotion', rollback: 'Rollback', restored: 'Final check'};
  for (let i = 0; i < order.length; i++) {
    const s = d.stages[i], [step, node] = order[i];
    const failed = rejected && i === count;
    requireValue(s?.stage === step && s.node === node && s.passed === !failed && Array.isArray(s.checks) &&
      !('error' in s) && !('candidate_stop' in s));
    if (step === 'canary' || step === 'promote') {
      requireValue(digest(s.backup_sha256));
      backups.set(node, s.backup_sha256);
      installed.add(node);
    } else if (step === 'rollback') {
      requireValue(s.restored_sha256 === backups.get(node) && s.backup_sha256 === s.restored_sha256);
      installed.delete(node);
    }
    const expected = step === 'rollback' ? [node] : nodes;
    requireValue(equal(s.checks.map(c => c.node), expected));
    for (const c of s.checks) {
      const generation = installed.has(c.node) ? 2 : backups.has(c.node) ? 3 : 1;
      requireValue(c.generation === generation && !('error' in c));
      requireValue(c.release === (installed.has(c.node) ? 'candidate' : 'previous'));
      requireValue(c.health === 200 && c.ready === 200 && c.sip_options === 200 && c.diameter_ready === 503);
      rows.push({ stage: titles[step] + (node ? ' ' + node : ''), member: c.node, release: c.release,
        checks: [c.health, c.ready, c.sip_options].join(' / '), diameter: c.diameter_ready,
        gate: failed ? 'Stopped' : step === 'rollback' ? 'Backup matched' : 'Passed' });
    }
  }
  return {title: names[d.outcome], previous: d.previous_sha256, candidate: d.candidate_sha256,
    attempted: attempts.length, restored: d.rolled_back.length, rows};
}

function releaseTrials(main) {
  const output = h('div', {class:'section mt', 'aria-live':'polite'});
  let generation = 0;
  const input = h('input', {type:'file',accept:'.json,application/json', onchange:async e => {
    const id = ++generation, file = e.target.files?.[0];
    output.replaceChildren();
    if (!file) return;
    try {
      if (file.size > 65536) throw new Error();
      const d = readReleaseTrial(await file.text());
      if (id !== generation) return;
      output.replaceChildren(card(d.title, kv([['Members attempted', d.attempted], ['Backups restored', d.restored],
        ['Previous build', h('code', {style:'overflow-wrap:anywhere'}, d.previous)],
        ['Candidate', h('code', {style:'overflow-wrap:anywhere'}, d.candidate)]])),
        h('p',{class:'muted'},'The lab has no subscriber server. Strict Diameter readiness stays at 503. A trial that requires this peer must stop.'),
        table([{label:'Stage',key:'stage'}, {label:'Member',key:'member'}, {label:'Build',key:'release'},
          {label:'Health / ready / SIP',key:'checks'}, {label:'Diameter',key:'diameter'}, {label:'Stage check',key:'gate'}],d.rows));
    } catch {
      if (id === generation) output.replaceChildren(h('div',{class:'callout warn',role:'alert'},
        'No verified sequence to display. Review the original lab report for a failed check, missing backup or unsupported format.'));
    }
  }});
  main.append(card('Staged upgrade review',
    h('p',null,'Check the first member, each promotion and any restored backups from a three-member lab rehearsal.'),
    field('Trial report',input,'Select the JSON from deploy/lab/staged_upgrade.py. The file stays in this browser.'),
    h('p',{class:'muted'},'This view checks the reported sequence only. It cannot authenticate the file, install a binary or change the selected network.')),output);
}
