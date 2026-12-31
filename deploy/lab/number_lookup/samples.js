// Fixture-only wrapper. The copied number lookup is unchanged. The picker
// supplies a read-only example number. No call to a native fetch is possible.
const services = [
  ['usage', 'Earlier usage unconfirmed', 'On leg 2, the final report was acknowledged. An earlier report still needed confirmation when the call closed.'],
  ['policy', 'Policy refused at setup', 'The access edge recorded both a policy refusal and a media negotiation failure. Check the decision and the requested audio settings.'],
  ['grant', 'Initial credit granted', 'This call is active. The initial grant tells us nothing about the final amount.'],
  ['cutoff', 'Credit cut off', 'The call connected. Compare the initial credit grant with the later cutoff and the report of usage.'],
  ['unanswered', 'No final usage reply', 'The final usage report had no recorded reply. The policy update was still pending when the call closed.'],
  ['rejected', 'Final usage rejected', 'Check the provider response on leg 2. Leg 1 records a policy release with no setup decision.'],
  ['refused', 'Initial credit refused', 'Leg 2 shows a refused request before the call connected.'],
  ['unavailable', 'Charging unavailable', 'The charging service was unavailable at setup. Check the service connection and unanswered requests.'],
];
const older = [
  ['gaps', 'Compare relay gaps', 'Earlier records have no service history by leg. Compare the longest gap for each sender across relays.'],
  ['one', 'One-way audio', 'Compare the counts from the callee. Two relays recorded no packets in that direction.'],
  ['partial', 'Incomplete handover records', 'One server did not answer. A takeover can leave gaps in the available measurements.'],
  ['counts', 'Older packet counters', 'The relays recorded packet counts. The gap and loss estimates are missing.'],
  ['empty', 'No media measurements', 'The available records provide no reliable packet counts.'],
  ['quiet', 'Zero packets recorded', 'Each reporting relay measured zero packets from both parties.'],
  ['carrier', 'Carrier route failure', 'The outgoing leg also recorded SIP 503. Check local and carrier records before assigning a cause.'],
];
const examples = [...services, ...older];
const menu = document.getElementById('case');
for (const [title, choices] of [['Policy and charging',services], ['Earlier records',older]]) {
  const group = document.createElement('optgroup');
  group.label = title;
  for (const [id, name] of choices) group.append(new Option(name, id));
  menu.append(group);
}
const sampleNumber = () => '+44 7700 900' + (menu.selectedIndex < services.length ?
  130 + menu.selectedIndex : 123 + menu.selectedIndex - services.length);

function sample(id) {
  const through = (caller, callee, gapOut, gapBack, missingOut, missingBack) => ({
    state: 'two_way', from_caller: caller, from_callee: callee,
    max_gap_from_caller_ms: gapOut, max_gap_from_callee_ms: gapBack,
    lost_from_caller: missingOut, lost_from_callee: missingBack
  });
  const left = through(2850, 2843, 25.875, 146.25, 0, 7);
  const right = through(2839, 2850, 241.125, 24.625, 11, 0);
  const leg = (node, site, role, side, media) =>
    ({node, site, function: role, leg: side, state: 'ended', media});
  const path = [
    leg('edge-west', 'West', 'pcscf', 'orig', left),
    leg('core-west', 'West', 'scscf', 'orig', through(2850, 2843)),
    leg('core-east', 'East', 'scscf', 'term'),
    leg('edge-east', 'East', 'pcscf', 'term', right),
  ];
  const call = {at:'2026-12-31T11:57:30Z', state:'ended', policy:'authorised', charging:'initial_grant', path};
  const r = {
    at: '2026-12-31T12:00:00Z', site:'West', node:'edge-west',
    servers:{asked:4, answered:4},
    registration:{node:'core-west', site:'West', state:'registered', contacts:1, source:'replica'},
    last_call:call, change:{state:'restricted'}, faults:[],
    limits:[
      'Registration records describe unexpired bindings. They do not prove that a phone is reachable.',
      'Call history covers the latest 5,000 completed legs of each server asked.',
      'Media policy answers do not confirm radio bandwidth. Packet counts, estimated sequence loss and gaps between arrivals describe one relay leg. They cannot establish what a phone played. An initial credit grant does not confirm final billing.'
    ]
  };
  if (services.some(([name])=>id===name)) {
    const [edge, core] = path;
    edge.policy_initial = 'authorised';
    edge.policy_update = 'released';
    call.policy = 'released';
    core.credit_initial = 'granted';
    core.usage_final = 'acknowledged';
    for (const p of path) if (p.media) p.media = through(2850,2850,23.25,24.375,0,0);
    if (['policy','refused','unavailable'].includes(id)) {
      const decision = id === 'policy';
      const code = decision ? 488 : id === 'refused' ? 402 : 503;
      path.splice(decision ? 1 : 2);
      for (const p of path) { delete p.media; p.state='failed'; p.code=code; }
      delete core.credit_initial;
      delete core.usage_final;
      delete edge.policy_update;
      if (decision) edge.policy_initial = 'rejected';
      else core.credit_end = id;
      Object.assign(call,{state:'failed', code, policy:edge.policy_initial, charging:decision?'unknown':id});
      r.last_failure = {at:'2026-12-31T11:57:34Z', step:decision?'media negotiation':'charging', code, latest:true,
        summary:decision?'The offered session was not accepted.':'Online charging prevented the call.',
        action:decision?'Compare codecs and media security requirements at both ends.':'Review the initial credit request and charging service availability.'};
      if (decision) r.faults.push({at:r.last_failure.at, step:'policy',
        summary:'The latest call recorded a policy refusal or error.',
        action:'Check policy connectivity and the subscriber’s media entitlement.'});
    } else if (id === 'usage') {
      core.usage_outstanding = true;
      core.taken_over = true;
      r.servers = {asked:5, answered:4, missing:['core-old']};
      r.limits.push('No answer from core-old. Records held only there are missing.');
    } else if (id === 'grant') {
      call.state = 'answered';
      for (const p of path) p.state = 'answered';
      call.policy = edge.policy_initial;
      delete edge.policy_update;
      delete core.usage_final;
    } else if (id === 'cutoff') {
      call.charging = core.credit_end = 'cut_off';
      r.faults.push({at:'2026-12-31T11:58:27Z', step:'charging',
        summary:'Charging control ended an answered call.',action:'Check the last grant and renewal result.'});
    } else if (id === 'unanswered') {
      call.policy = edge.policy_update = 'pending';
      core.usage_final = 'unanswered';
    } else if (id === 'rejected') {
      delete edge.policy_initial;
      core.usage_final = 'rejected';
    }
  } else switch (id) {
    case 'gaps':
      break;
    case 'one':
      path[0].media = {state:'one_way', from_caller:2850, from_callee:0, max_gap_from_caller_ms:23.25, lost_from_caller:0};
      path[1].media = {state:'one_way', from_caller:2850, from_callee:0};
      path[3].media = through(2850, 2850, 22.25, 25.125, 0, 0);
      r.faults.push({at:'2026-12-31T11:58:27Z', step:'media',
        summary:'The selected relay leg saw packets in one direction only.',
        action:'Check both senders, negotiated ports and the return route.'});
      break;
    case 'partial':
      r.servers = {asked:5, answered:4, missing:['edge-old']};
      r.limits.push('The call path may be incomplete. The previous edge did not respond.');
      path[3].taken_over = true;
      path[3].media = {state:'unknown'};
      r.faults.push({at:'2026-12-31T11:58:03Z', step:'cluster',
        summary:'This server lost contact with edge-old around this call.',
        action:'Check that server and the path to it. Another server took a part of the call over.'});
      break;
    case 'counts':
      path[0].media = through(2850, 2843);
      path[3].media = through(2839, 2850);
      break;
    case 'empty':
      for (const p of path) delete p.media;
      call.policy = call.charging = 'unknown';
      break;
    case 'quiet':
      for (const p of path) if (p.media) p.media = {state:'no_packets', from_caller:0, from_callee:0};
      break;
    case 'carrier':
      path.splice(1, 3, leg('core-west', 'West', 'scscf', 'exit'));
      for (const p of path) { delete p.media; p.state='failed'; p.code=503; }
      Object.assign(call,{state:'failed', code:503, policy:'unknown', charging:'unknown'});
      r.last_failure = {at:'2026-12-31T11:57:34Z',step:'signalling',code:503,latest:true,
        summary:'A server could not complete the request.',action:'Check service health, capacity and upstream availability.'};
      break;
    default: throw Error('Unknown sample');
  }
  call.media = path[0].media || {state:'unknown'};
  return r;
}

let lookups = 0;
const fetch = async (path, options) => {
  if (path !== '/api/v1/operations/lookup' || options.method !== 'POST' ||
      options.headers['X-Hyperion-Node'] !== 'edge-west' || options.headers['X-Hyperion-CSRF'] !== '1' ||
      options.body !== JSON.stringify({number:sampleNumber().replaceAll(' ','')})) {
    throw Error('Offline example unavailable');
  }
  lookups++;
  const text = JSON.stringify(sample(menu.value));
  return {ok:true, status:200, text:async () => text};
};
Object.defineProperty(window, 'fetch', {value:fetch, writable:false, configurable:false});
state.node = 'edge-west';
state.me = {role:'key', scopes:['read']};
const page = document.getElementById('page');
PAGES.operations(page);
const form = page.querySelector('.ops-query');
const telephone = form.querySelector('input');
telephone.readOnly = true;
telephone.setAttribute('aria-description','Read-only example number. Choose a different sample above to change it.');
function fill() {
  telephone.value = sampleNumber();
  telephone.dispatchEvent(new Event('input'));
}
function choose() {
  document.getElementById('lab-note').textContent = examples[menu.selectedIndex][2];
  fill();
  form.requestSubmit();
}
form.addEventListener('submit', e => {
  e.preventDefault();
  if (telephone.value !== sampleNumber()) fill();
}, true);
menu.addEventListener('change', choose);
choose();
