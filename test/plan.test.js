'use strict';
// Plan approval: selectors, irreversible gating, roll-ups, summary, CLI.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const { startRun, runDir } = require('../lib/runs');
const { approvePlan, loadPlan, summarizePlan, evaluateSelection } = require('../lib/plan');
const { rollUp } = require('../lib/findings');
const { main } = require('../bin/pc-care');
const { tmpHome } = require('./helpers/tmp');

const NOW = new Date('2026-06-15T12:00:00Z');
const MB = 2 ** 20;
const Q = { type: 'quarantine', reversible: true };
const NPM = { type: 'native-clean', reversible: false, command: ['npm', 'cache', 'clean', '--force'] };
const DOCKER = { type: 'native-clean', reversible: false, command: ['docker', 'image', 'prune', '-a', '-f'] };

const F = (id, tier, actions, extra) => ({
  id, skill: 'disk-cleanup', kind: 'cache', category: 'cache', title: `title-${id}`, paths: [`/x/${id}`], sizeBytes: 100 * MB, tier, reasons: [], actions, ...extra,
});

const FINDINGS = [
  F('temp1', 'safe', [Q]),
  F('npmc', 'safe', [NPM], { title: 'npm cache' }),
  F('bin1', 'safe', [{ type: 'empty-bin', reversible: false }], { title: 'Recycle Bin' }),
  F('perm1', 'safe', [{ type: 'delete-permanent', reversible: false }]),
  F('old1', 'check', [Q]),
  F('dock', 'check', [DOCKER], { title: 'Old Docker images' }),
  F('mine1', 'yours', [Q]),
  F('hands', 'handsoff', [], { title: 'hiberfil.sys' }),
  { id: 'sec1', skill: 'security-scan', kind: 'autostart', category: 'autostart', title: 'odd startup', paths: ['/x/sec1'], sizeBytes: 0, severity: 'suspicious', reasons: [], actions: [{ type: 'disable-autostart', reversible: true }] },
  { id: 'sec2', skill: 'security-scan', kind: 'process', category: 'process', title: 'odd proc', paths: ['/x/sec2'], sizeBytes: 0, severity: 'suspicious', reasons: [], actions: [{ type: 'stop-process', reversible: false }] },
];

function setup(t, findings = FINDINGS, now = NOW) {
  const env = { PC_CARE_HOME: tmpHome(t) };
  const run = startRun({ env, sessionId: 's1', skill: 'disk-cleanup', scope: ['/x'], now });
  fs.writeFileSync(path.join(runDir(env, run.id), 'findings.json'), JSON.stringify({ findings, needsAdmin: [], partial: false, scannedAt: NOW.toISOString() }));
  const approve = (selectors) => approvePlan({ env, sessionId: 's1', selectors, now: NOW });
  return { env, run, approve };
}

const ids = (plan) => plan.items.map((i) => i.findingId);

test('approve needs an open run', (t) => {
  const { env } = setup(t);
  assert.throws(() => approvePlan({ env, sessionId: 'other', selectors: ['temp1'], now: NOW }), /No open pc-care run for this session/);
});

test('approve rejects unknown ids, handsoff ids and bad selectors', (t) => {
  const { approve } = setup(t);
  assert.throws(() => approve(['nope']), /unknown finding id: nope/);
  assert.throws(() => approve(['hands']), /hands off/);
  assert.throws(() => approve(['tier:handsoff']), /never acted on/);
  assert.throws(() => approve(['tier:bogus']), /unknown tier/);
  assert.throws(() => approve(['severity:bogus']), /unknown severity/);
  assert.throws(() => approve([]), /at least one/);
  assert.throws(() => approve(['temp1', '']), /non-empty/);
  assert.throws(() => approve(['temp1', 'hands']), /hands off/);
});

test('rejects approval when the run has no findings yet', (t) => {
  const env = { PC_CARE_HOME: tmpHome(t) };
  startRun({ env, sessionId: 's1', skill: 'disk-cleanup', scope: ['/x'], now: NOW });
  assert.throws(() => approvePlan({ env, sessionId: 's1', selectors: ['x'], now: NOW }), /scan first/);
});

test('plan items carry the finding data and are written to plan.json', (t) => {
  const { env, run, approve } = setup(t);
  const plan = approve(['temp1']);
  assert.deepEqual(plan.items, [{ findingId: 'temp1', title: 'title-temp1', action: Q, paths: ['/x/temp1'], sizeBytes: 100 * MB, individuallyPicked: true, selector: 'temp1' }]);
  assert.equal(plan.runId, run.id);
  assert.equal(plan.approvedAt, NOW.toISOString());
  assert.deepEqual(JSON.parse(fs.readFileSync(path.join(runDir(env, run.id), 'plan.json'), 'utf8')), plan);
  assert.deepEqual(loadPlan({ env, sessionId: 's1', now: NOW }), plan);
});

test('tier:safe takes the irreversible cache cleaners but never the Recycle Bin', (t) => {
  const { approve } = setup(t);
  const plan = approve(['tier:safe']);
  assert.deepEqual(ids(plan).sort(), ['npmc', 'perm1', 'temp1']);
  assert.ok(plan.items.every((i) => i.individuallyPicked === false));
});

test('empty-bin needs its own id, even next to tier:safe', (t) => {
  const { approve } = setup(t);
  assert.deepEqual(ids(approve(['tier:safe', 'bin1'])).sort(), ['bin1', 'npmc', 'perm1', 'temp1']);
  assert.deepEqual(ids(approve(['bin1'])), ['bin1']);
});

test('tier:check leaves an irreversible docker prune out; only its id includes it', (t) => {
  const { approve } = setup(t);
  assert.deepEqual(ids(approve(['tier:check'])), ['old1']);
  assert.deepEqual(ids(approve(['dock'])), ['dock']);
  assert.deepEqual(ids(approve(['tier:check', 'dock'])).sort(), ['dock', 'old1']);
});

test('a selector that yields nothing is an error that names what was left out', (t) => {
  const { approve } = setup(t, [F('dock', 'check', [DOCKER])]);
  assert.throws(() => approve(['tier:check']), /Nothing to approve; left out: dock \(irreversible/);
});

// ruling K4: one security finding, one decision
test('a severity selector never takes a security action; the id does', (t) => {
  const { approve } = setup(t);
  assert.throws(() => approve(['severity:suspicious']), /sec1 \(security actions are approved one at a time, name its id\)/);
  assert.deepEqual(ids(approve(['sec1'])), ['sec1']);
  assert.deepEqual(ids(approve(['sec2'])), ['sec2']);
});

test('a roll-up expands to its members; members are not individually picked', (t) => {
  const members = [F('a', 'safe', [Q]), F('b', 'safe', [Q])].map((m) => ({ ...m, sizeBytes: MB }));
  const rollup = { ...F('roll1', 'safe', [Q, Q]), kind: 'rollup', members: ['a', 'b'], paths: ['/x/a', '/x/b'] };
  const { approve } = setup(t, [rollup, ...members]);
  const plan = approve(['roll1']);
  assert.deepEqual(ids(plan), ['a', 'b']);
  assert.ok(plan.items.every((i) => i.individuallyPicked === false));
  assert.deepEqual(ids(approve(['tier:safe'])), ['a', 'b']); // roll-up and members are the same items
  assert.deepEqual(approve(['a', 'roll1']).items.map((i) => i.individuallyPicked), [true, false]);
});

test('a roll-up whose members are missing from the findings is refused', (t) => {
  const rollup = { ...F('roll1', 'safe', [Q]), kind: 'rollup', members: ['gone1'] };
  const { approve } = setup(t, [rollup]);
  assert.throws(() => approve(['roll1']), /roll-up roll1 lists member gone1/);
});

const DEL = { type: 'delete-permanent', reversible: false };

// A line of the run's own actions.jsonl, as act writes it.
function record(env, runId, findingId, reason, extra) {
  const line = { at: NOW.toISOString(), runId, findingId, action: 'quarantine', outcome: reason ? 'skipped' : 'done', ...(reason ? { reason } : {}), paths: [`/x/${findingId}`], ...extra };
  fs.appendFileSync(path.join(runDir(env, runId), 'actions.jsonl'), JSON.stringify(line) + '\n');
}

test('<id>@<type> picks an alternate action; plain id, tier and severity keep the first', (t) => {
  const { env, run, approve } = setup(t, [F('alt1', 'check', [Q, DEL]), F('alt2', 'safe', [Q, DEL]), F('only', 'check', [Q])]);
  record(env, run.id, 'alt1', 'no-quarantine');
  const one = (sels) => approve(sels).items.find((i) => i.findingId === 'alt1');
  assert.deepEqual([one(['alt1']).action, one(['alt1']).selector], [Q, 'alt1']);
  const alt = one(['alt1@delete-permanent']);
  assert.deepEqual([alt.action, alt.selector, alt.individuallyPicked], [DEL, 'alt1@delete-permanent', true]);
  assert.equal(one(['tier:check', 'alt1@delete-permanent']).action.type, 'delete-permanent'); // the named form wins
  assert.equal(one(['tier:check']).action.type, 'quarantine');
  assert.equal(approve(['tier:safe']).items.find((i) => i.findingId === 'alt2').action.type, 'quarantine');
  assert.equal(approve(['alt1@quarantine']).items[0].action.type, 'quarantine');
});

test('<id>@<type> errors: unknown type, unknown id, conflicting picks, roll-ups', (t) => {
  const rollup = { ...F('roll1', 'safe', [Q]), kind: 'rollup', members: ['m1'] };
  const { env, run, approve } = setup(t, [F('alt1', 'check', [Q, DEL]), F('m1', 'safe', [Q]), rollup, F('hands', 'handsoff', [])]);
  record(env, run.id, 'alt1', 'no-quarantine');
  assert.throws(() => approve(['alt1@uninstall']), /no uninstall action/);
  assert.throws(() => approve(['nope@quarantine']), /unknown finding id/);
  assert.throws(() => approve(['alt1', 'alt1@delete-permanent']), /conflicting selectors for alt1/);
  assert.throws(() => approve(['roll1@quarantine']), /cannot take an @action/);
  assert.throws(() => approve(['hands@quarantine']), /hands off/);
});

test('severity selectors skip hints and hands-off findings', (t) => {
  const sec = (id, extra) => ({ id, skill: 'security-scan', kind: 'autostart', category: 'a', title: id, paths: ['/x/' + id], sizeBytes: 0, severity: 'look', reasons: [], actions: [Q], ...extra });
  const { approve } = setup(t, [sec('ok1'), sec('hint1', { kind: 'suspicious-hint' }), sec('hand1', { tier: 'handsoff' })]);
  assert.throws(() => approve(['severity:look']), (e) => /left out: ok1 /.test(e.message) && !/hint1|hand1/.test(e.message));
});

test('summarizePlan groups reversible and irreversible items and totals them', () => {
  const plan = {
    runId: 'r',
    approvedAt: NOW.toISOString(),
    items: [
      { findingId: 'a', title: 'Old installers', action: Q, paths: [], sizeBytes: 3 * 2 ** 30, individuallyPicked: false },
      { findingId: 'b', title: 'npm cache', action: NPM, paths: [], sizeBytes: 340 * MB, individuallyPicked: false },
    ],
  };
  assert.equal(summarizePlan(plan), [
    'Reversible',
    '  quarantine 3.0 GB Old installers',
    'Irreversible',
    '  native-clean 340.0 MB npm cache',
    'Total: 3.3 GB in 2 items',
  ].join('\n'));
  assert.equal(summarizePlan({ items: [] }), 'Plan is empty');
  assert.match(summarizePlan({ items: [plan.items[0]] }), /^Reversible\n {2}quarantine.*\nTotal: 3\.0 GB in 1 item$/);
});

function capture(env) {
  const out = [];
  const err = [];
  return { out, err, io: { stdin: null, stdout: { write: (s) => out.push(String(s)) }, stderr: { write: (s) => err.push(String(s)) }, env } };
}

test('CLI: plan approve prints the summary and what was left out; plan show repeats it', async (t) => {
  const { env } = setup(t, FINDINGS, new Date());
  const c = capture(env);
  const code = await main(['plan', 'approve', '--session', 's1', 'tier:check'], c.io);
  assert.equal(code, 0, c.err.join(''));
  const text = c.out.join('');
  assert.match(text, /^Reversible\n {2}quarantine 100\.0 MB title-old1\nTotal: 100\.0 MB in 1 item\n/);
  assert.match(text, /Left out: Old Docker images \[dock\] \(irreversible/);
  const s = capture(env);
  assert.equal(await main(['plan', 'show', '--session', 's1'], s.io), 0);
  assert.match(s.out.join(''), /title-old1/);
});

test('CLI: plan errors exit 1 with a message', async (t) => {
  const { env } = setup(t, FINDINGS, new Date());
  for (const argv of [
    ['plan', 'approve', '--session', 'nosession', 'temp1'],
    ['plan', 'approve', '--session', 's1', 'nope'],
    ['plan', 'approve', '--session', 's1'],
    ['plan', 'show', '--session', 's1'], // nothing approved yet
    ['plan', 'show'],
    ['plan', 'bogus', '--session', 's1'],
  ]) {
    const c = capture(env);
    assert.equal(await main(argv, c.io), 1, argv.join(' '));
    assert.match(c.err.join(''), /^pc-care plan: /);
  }
  const c = capture(env);
  await main(['plan', 'approve', '--session', 'nosession', 'temp1'], c.io);
  assert.match(c.err.join(''), /No open pc-care run for this session/);
});

test('the dispatcher lists plan and act in its usage', async () => {
  const c = capture({});
  assert.equal(await main([], c.io), 2);
  assert.match(c.err.join(''), /plan approve\|show/);
  assert.match(c.err.join(''), /\n {2}act /);
});

test('roll-ups built from a mixed category can be approved, one action type each; the by-hand one cannot', (t) => {
  const DELP = { type: 'delete-permanent', reversible: false };
  const small = (id, actions) => F(id, 'safe', actions, { category: 'package cache', sizeBytes: MB });
  const members = [small('n1', [NPM]), small('n2', [NPM]), small('d1', [DELP]), small('d2', [DELP]), small('i1', []), small('i2', [])];
  const rolled = rollUp(members);
  assert.equal(rolled.length, 3);
  const of = (id) => rolled.find((r) => r.members.includes(id));
  const { approve } = setup(t, [...rolled, ...members]);
  const native = approve([of('n1').id]);
  assert.deepEqual(ids(native), ['n1', 'n2']);
  assert.ok(native.items.every((i) => i.action.type === 'native-clean' && i.individuallyPicked === false));
  const del = approve([of('d1').id]);
  assert.deepEqual(ids(del), ['d1', 'd2']); // irreversible, but its roll-up was named
  assert.throws(() => approve([of('i1').id]), /has no action to take/);
  assert.deepEqual(ids(approve(['tier:safe'])).sort(), ['d1', 'd2', 'n1', 'n2']);
});

test('V1: a roll-up id over items that cannot be undone, or that need their own id, is refused and names them', (t) => {
  const roll = (id, tier, members) => ({ ...F(id, tier, [Q]), kind: 'rollup', members: members.map((m) => m.id), paths: [] });
  for (const [name, members] of [
    ['docker prune', [F('a', 'check', [DOCKER]), F('b', 'check', [DOCKER])]],
    ['uninstall', [F('a', 'yours', [{ type: 'uninstall', reversible: false }]), F('b', 'yours', [{ type: 'uninstall', reversible: false }])]],
    ['empty-bin', [F('a', 'safe', [{ type: 'empty-bin', reversible: false }]), F('b', 'safe', [{ type: 'empty-bin', reversible: false }])]],
    ['own id', [F('a', 'check', [Q], { needsOwnId: true }), F('b', 'check', [Q], { needsOwnId: true })]],
  ]) {
    const { approve } = setup(t, [roll('roll1', members[0].tier, members), ...members]);
    assert.throws(() => approve(['roll1']), /roll1 .*name the items.*\ba, b\b/, name);
    assert.deepEqual(ids(approve(['a'])), ['a'], name);
  }
});

test('V2: a tier pick leaves out what needs its own id, and names it', async (t) => {
  // started by the real clock, so that the CLI below finds it open
  const { env, approve } = setup(t, [F('mine', 'check', [Q], { needsOwnId: true }), F('old1', 'check', [Q])], new Date());
  assert.deepEqual(ids(approve(['tier:check'])), ['old1']);
  assert.deepEqual(ids(approve(['tier:check', 'mine'])).sort(), ['mine', 'old1']);
  const out = [];
  const code = await main(['plan', 'approve', '--session', 's1', 'tier:check'], { env, stdout: { write: (s) => out.push(s) }, stderr: { write: () => {} } });
  assert.equal(code, 0);
  assert.match(out.join(''), /Left out: title-mine \[mine\] \(.*name its id/);
});

test('V1: replaying a roll-up selector on an item that must be named is refused (what act checks)', () => {
  const m = F('a', 'check', [DOCKER]);
  const roll = { ...F('roll1', 'check', [DOCKER]), kind: 'rollup', members: ['a'] };
  const ev = evaluateSelection(m, 'roll1', new Map([[m.id, m], [roll.id, roll]]));
  assert.equal(ev.ok, false);
  assert.match(ev.error, /own id/);
});

// ---- "delete permanently" when quarantine is impossible (spec 6.3, ruling W1)

const REFUSED = /alt@delete-permanent is only offered after act skipped that item with no-quarantine/;
const oneQuarantine = (t) => setup(t, [F('alt', 'check', [Q]), F('other', 'check', [Q])]);

test('<id>@delete-permanent is refused before act has skipped the item as no-quarantine', (t) => {
  const { approve } = oneQuarantine(t);
  assert.throws(() => approve(['alt@delete-permanent']), REFUSED);
});

test('<id>@delete-permanent is refused after another skip reason, or when a later result replaced the skip', (t) => {
  for (const results of [['in-use'], ['partial: /x/alt: no-quarantine'], ['no-quarantine', 'in-use'], ['no-quarantine', null]]) {
    const { env, run, approve } = oneQuarantine(t);
    for (const reason of results) record(env, run.id, 'alt', reason);
    assert.throws(() => approve(['alt@delete-permanent']), REFUSED, String(results));
  }
});

test('<id>@delete-permanent is refused when another finding or another run had the skip', (t) => {
  const { env, run, approve } = oneQuarantine(t);
  record(env, run.id, 'other', 'no-quarantine');
  record(env, run.id, 'alt', 'no-quarantine', { runId: '20260101-000000-abcd' }); // a line of another run
  const earlier = startRun({ env, sessionId: 's2', skill: 'disk-cleanup', scope: ['/x'], now: NOW });
  record(env, earlier.id, 'alt', 'no-quarantine');
  assert.throws(() => approve(['alt@delete-permanent']), REFUSED);
});

test('<id>@delete-permanent is accepted after the skip, as an irreversible item named by its own id', (t) => {
  const { env, run, approve } = oneQuarantine(t);
  record(env, run.id, 'alt', 'no-quarantine');
  const plan = approve(['alt@delete-permanent']);
  assert.deepEqual(plan.items.map((i) => [i.action, i.selector, i.individuallyPicked]), [[DEL, 'alt@delete-permanent', true]]);
  assert.match(summarizePlan(plan), /^Irreversible\n {2}delete-permanent /);
});

test('<id>@delete-permanent needs a record that holds exactly the finding\'s current paths, in any order', (t) => {
  const two = () => setup(t, [F('alt', 'check', [Q], { paths: ['/x/a', '/x/b'] })]);
  for (const paths of [undefined, [], 'x', ['/x/a'], ['/x/a', '/x/c'], ['/x/a', '/x/b', '/x/c']]) {
    const { env, run, approve } = two();
    record(env, run.id, 'alt', 'no-quarantine', { paths });
    assert.throws(() => approve(['alt@delete-permanent']), REFUSED, JSON.stringify(paths));
  }
  const { env, run, approve } = two();
  record(env, run.id, 'alt', 'no-quarantine', { paths: ['/x/b', '/x/a'] });
  assert.equal(approve(['alt@delete-permanent']).items[0].action.type, 'delete-permanent');
});

test('a tier pick or a roll-up id never turns a skipped item into delete-permanent', (t) => {
  const rollup = { ...F('roll1', 'check', [Q]), kind: 'rollup', members: ['alt'] };
  const { env, run, approve } = setup(t, [F('alt', 'check', [Q]), rollup]);
  record(env, run.id, 'alt', 'no-quarantine');
  for (const sel of ['tier:check', 'roll1', 'alt']) assert.deepEqual(approve([sel]).items.map((i) => i.action), [Q], sel);
  assert.throws(() => approve(['roll1@delete-permanent']), /cannot take an @action/);
});

test('B8: linux: the plan says that a file moved within a memory file system is lost with a restart', () => {
  const TMPFS = 0x01021994;
  const fs = { statSync: () => ({}), statfsSync: (p) => ({ type: p.startsWith('/tmp') ? TMPFS : 0xef53 }) };
  const plan = (p, type = 'quarantine-file') => ({ items: [{ action: { type, reversible: true, path: p }, paths: [p], title: 't', sizeBytes: 1 }] });
  for (const type of ['quarantine-file', 'quarantine']) {
    assert.match(summarizePlan(plan('/tmp/a', type), { platform: 'linux', fs }), /held in memory.*a restart of the PC loses it/, type);
    assert.doesNotMatch(summarizePlan(plan('/home/a/a', type), { platform: 'linux', fs }), /memory/, type);
  }
  assert.doesNotMatch(summarizePlan(plan('/tmp/a'), { platform: 'darwin', fs }), /memory/);
  assert.doesNotMatch(summarizePlan(plan('/tmp/a', 'stop-process'), { platform: 'linux', fs }), /memory/);
  assert.doesNotMatch(summarizePlan(plan('/tmp/a'), { platform: 'linux', fs: { statSync: fs.statSync, statfsSync: () => { throw new Error('x'); } } }), /memory/);
});
