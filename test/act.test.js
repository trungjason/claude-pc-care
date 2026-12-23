'use strict';
// The act engine: file actions against real temp dirs, tools through fakeExec.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { startRun, runDir } = require('../lib/runs');
const { approvePlan } = require('../lib/plan');
const { act } = require('../lib/act');
const { paths } = require('../lib/home');
const { volumeRootOf } = require('../lib/volume');
const { renderActSummary } = require('../lib/report');
const exec = require('../lib/exec');
const { execute: emptyBin, binInScope, binFolders } = require('../lib/actions/empty-bin');
const { main } = require('../bin/pc-care');
const { tmpHome } = require('./helpers/tmp');
const { fakeExec } = require('./helpers/fake-exec');

const NOW = new Date('2026-06-15T12:00:00Z');
const Q = { type: 'quarantine', reversible: true };
const DEL = { type: 'delete-permanent', reversible: false };
const NPM = { type: 'native-clean', reversible: false, command: ['npm', 'cache', 'clean', '--force'] };
const BIN = { type: 'empty-bin', reversible: false, drive: 'C' };
const binFor = (work) => ({ type: 'empty-bin', reversible: false, drive: path.parse(work).root[0].toUpperCase() });
const driveRoot = (work) => [path.parse(work).root]; // a scope that holds the whole drive, so its bin is in scope
// Home folder built from pieces: the repo's privacy test refuses literal home paths.
const WIN_HOME = ['C:', '\\Users\\alice'].join('');
const PS_KEY = 'powershell.exe -NoProfile -NonInteractive -Command -';

// `work` stands in for a volume root (ctx.volumeRoot keeps the quarantine inside it); scope is work/scope.
function setup(t, { scope, extraCtx, now = NOW } = {}) {
  const env = { PC_CARE_HOME: tmpHome(t) };
  const work = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'pcc-a-')));
  t.after(() => fs.rmSync(work, { recursive: true, force: true }));
  const dir = path.join(work, 'scope');
  fs.mkdirSync(dir);
  const home = path.join(work, 'h', 'home');
  fs.mkdirSync(home, { recursive: true });
  const ctx = { env, platform: process.platform, home, now, fs, volumeRoot: work, ...extraCtx };
  const run = startRun({ env, sessionId: 's1', skill: 'disk-cleanup', scope: scope ? scope(work) : [dir], now });
  const finding = (id, paths_, actions, extra) => ({
    id, skill: 'disk-cleanup', kind: 'cache', category: 'cache', title: `title-${id}`, paths: paths_, sizeBytes: 10, tier: 'safe', reasons: [], actions, ...extra,
  });
  const approve = (findings, selectors) => {
    fs.writeFileSync(path.join(runDir(env, run.id), 'findings.json'), JSON.stringify({ findings }));
    return approvePlan({ env, sessionId: 's1', selectors: selectors || findings.map((f) => f.id), now });
  };
  const go = () => act({ env, sessionId: 's1', ctx });
  const lines = (file) => fs.readFileSync(file, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
  const planFile = path.join(runDir(env, run.id), 'plan.json');
  return { env, work, dir, home, ctx, run, finding, approve, go, lines, planFile };
}

// What act writes when it could not quarantine an item.
const actionsFile = (s) => path.join(runDir(s.env, s.run.id), 'actions.jsonl');
const recordNoQuarantine = (s, findingId, tried) => fs.appendFileSync(actionsFile(s), JSON.stringify({ runId: s.run.id, findingId, outcome: 'skipped', reason: 'no-quarantine', paths: tried }) + '\n');

// fs on which no quarantine folder can be made.
const noQuarantineFs = () => {
  const f = Object.create(fs);
  f.mkdirSync = (p, ...rest) => {
    if (/quarantine/i.test(String(p))) throw Object.assign(new Error('denied'), { code: 'EACCES' });
    return fs.mkdirSync(p, ...rest);
  };
  return f;
};

const write = (p, text = 'x') => {
  fs.mkdirSync(path.dirname(p), { recursive: true });
  fs.writeFileSync(p, text);
  return p;
};

test('quarantine: moves the item, holds its bytes, frees nothing, logs it', async (t) => {
  const s = setup(t);
  const a = write(path.join(s.dir, 'a', 'one.bin'), 'x'.repeat(1000));
  const b = write(path.join(s.dir, 'b.txt'), 'y'.repeat(234));
  s.approve([s.finding('fa', [path.dirname(a)], [Q]), s.finding('fb', [b], [Q])]);
  const r = await s.go();
  assert.deepEqual(r, { freedBytes: 0, heldBytes: 1234, done: ['fa', 'fb'], skipped: [] });
  assert.equal(fs.existsSync(a), false);
  assert.equal(fs.existsSync(b), false);
  assert.ok(fs.existsSync(path.join(s.work, '.pc-care-quarantine', s.run.id, 'fa')));
  for (const file of [path.join(runDir(s.env, s.run.id), 'actions.jsonl'), path.join(paths(s.env).root, 'log.jsonl')]) {
    const l = s.lines(file);
    assert.equal(l.length, 2);
    assert.deepEqual({ ...l[0], at: undefined }, { at: undefined, runId: s.run.id, findingId: 'fa', action: 'quarantine', outcome: 'done', freedBytes: 0, heldBytes: 1000 });
    assert.ok(Number.isFinite(Date.parse(l[0].at)));
  }
});

test('an item deleted after approval is skipped as gone; the others still run', async (t) => {
  const s = setup(t);
  const a = write(path.join(s.dir, 'a.txt'));
  const b = write(path.join(s.dir, 'b.txt'));
  const c = write(path.join(s.dir, 'c.txt'));
  s.approve([s.finding('fa', [a], [Q]), s.finding('fb', [b], [Q]), s.finding('fc', [c], [Q])]);
  fs.rmSync(b);
  const r = await s.go();
  assert.deepEqual(r.done, ['fa', 'fc']);
  assert.deepEqual(r.skipped, [{ id: 'fb', reason: 'gone' }]);
  const l = s.lines(path.join(runDir(s.env, s.run.id), 'actions.jsonl'));
  assert.deepEqual(l.filter((x) => x.outcome === 'skipped').map((x) => [x.findingId, x.reason]), [['fb', 'gone']]);
});

test('an item replaced by a link to a folder outside scope is skipped and left alone', async (t) => {
  const s = setup(t);
  const outside = path.join(s.work, 'outside');
  write(path.join(outside, 'precious.txt'));
  const victim = write(path.join(s.dir, 'victim', 'f.txt'));
  const dirPath = path.dirname(victim);
  s.approve([s.finding('fv', [dirPath], [Q])]);
  fs.rmSync(dirPath, { recursive: true });
  fs.symlinkSync(outside, dirPath, 'junction');
  const r = await s.go();
  assert.deepEqual(r.skipped, [{ id: 'fv', reason: 'link-outside-scope' }]);
  assert.deepEqual(r.done, []);
  assert.ok(fs.existsSync(path.join(outside, 'precious.txt')));
  assert.ok(fs.lstatSync(dirPath).isSymbolicLink());
});

test('a link whose target is inside scope is still moved as a link', async (t) => {
  const s = setup(t);
  const real = path.join(s.dir, 'real');
  write(path.join(real, 'f.txt'));
  const link = path.join(s.dir, 'link');
  fs.symlinkSync(real, link, 'junction');
  s.approve([s.finding('fl', [link], [Q])]);
  const r = await s.go();
  assert.deepEqual(r.done, ['fl']);
  assert.ok(fs.existsSync(path.join(real, 'f.txt')));
  assert.equal(fs.existsSync(link), false);
});

test('protected paths are refused at act time, whatever the plan says', async (t) => {
  const s = setup(t);
  const inQuarantine = write(path.join(s.dir, '.pc-care-quarantine', 'x.txt'));
  const ok = write(path.join(s.dir, 'ok.txt'));
  s.approve([s.finding('fq', [inQuarantine], [Q]), s.finding('fok', [ok], [Q])]);
  const r = await s.go();
  assert.deepEqual(r.done, ['fok']);
  assert.equal(r.skipped.length, 1);
  assert.match(r.skipped[0].reason, /^protected: /);
  assert.ok(fs.existsSync(inQuarantine));
});

test('a personal folder is refused unless the item was picked individually', async (t) => {
  const s = setup(t, { scope: (work) => [work] });
  const docs = write(path.join(s.home, 'Documents', 'report.docx'));
  const f = s.finding('fd', [docs], [Q], { tier: 'check' });
  s.approve([f], ['tier:check']);
  const r1 = await s.go();
  assert.match(r1.skipped[0].reason, /^protected: personal folder/);
  assert.ok(fs.existsSync(docs));
  s.approve([f], ['fd']);
  const r2 = await s.go();
  assert.deepEqual(r2.done, ['fd']);
  assert.equal(fs.existsSync(docs), false);
});

test('a plan item that does not match its finding is refused (hand-edited plan)', async (t) => {
  const s = setup(t);
  const a = write(path.join(s.dir, 'a.txt'));
  const other = write(path.join(s.dir, 'other.txt'));
  const ex = fakeExec({});
  s.ctx.exec = ex;
  const plan = s.approve([s.finding('fa', [a], [Q]), s.finding('fn', [], [NPM]), s.finding('fx', [a], [Q])]);
  plan.items[0].paths = [other]; // a path the finding never listed
  plan.items[1].action = { ...NPM, command: ['rm', '-rf', '/'] };
  plan.items[2].findingId = 'zzz'; // not in findings.json
  fs.writeFileSync(s.planFile, JSON.stringify(plan));
  const r = await s.go();
  assert.deepEqual(r.skipped.map((x) => x.reason), ['plan-mismatch', 'plan-mismatch', 'plan-mismatch']);
  assert.ok(fs.existsSync(a) && fs.existsSync(other));
  assert.equal(ex.calls.length, 0);
});

test('an action type with no module is skipped as unsupported-action', async (t) => {
  const s = setup(t);
  const a = write(path.join(s.dir, 'a.txt'));
  s.approve([s.finding('fu', [a], [{ type: 'no-such-action', reversible: false }]), s.finding('fa', [a], [Q])], ['fu', 'fa']);
  const r = await s.go();
  assert.deepEqual(r.skipped, [{ id: 'fu', reason: 'unsupported-action' }]);
  assert.deepEqual(r.done, ['fa']);
});

test('a second act on an executed plan refuses', async (t) => {
  const s = setup(t);
  const a = write(path.join(s.dir, 'a.txt'));
  s.approve([s.finding('fa', [a], [Q])]);
  await s.go();
  assert.ok(JSON.parse(fs.readFileSync(s.planFile, 'utf8')).executedAt);
  await assert.rejects(s.go(), /already executed/);
  s.approve([s.finding('fb', [write(path.join(s.dir, 'b.txt'))], [Q])]); // a fresh approval opens a new plan
  assert.deepEqual((await s.go()).done, ['fb']);
});

test('act needs an open run and an approved plan', async (t) => {
  const s = setup(t);
  await assert.rejects(act({ env: s.env, sessionId: 'nobody', ctx: s.ctx }), /No open pc-care run for this session/);
  await assert.rejects(s.go(), /No approved plan/);
});

test('act on a run past its 12 hour lifetime refuses', async (t) => {
  const s = setup(t);
  s.approve([s.finding('fa', [write(path.join(s.dir, 'a.txt'))], [Q])]);
  await assert.rejects(act({ env: s.env, sessionId: 's1', ctx: { ...s.ctx, now: new Date(NOW.getTime() + 13 * 3600 * 1000) } }), /No open pc-care run/);
});

test('a file held open on win32 skips that item, the others complete', { skip: process.platform !== 'win32' }, async (t) => {
  const s = setup(t);
  const held = write(path.join(s.dir, 'busy', 'f.txt'));
  const free = write(path.join(s.dir, 'free.txt'));
  s.approve([s.finding('fb', [path.dirname(held)], [Q]), s.finding('ff', [free], [Q])]);
  const fd = fs.openSync(held, 'r+');
  try {
    const r = await s.go();
    assert.deepEqual(r.done, ['ff']);
    assert.equal(r.skipped.length, 1);
    assert.ok(['in-use', 'no-permission'].includes(r.skipped[0].reason), r.skipped[0].reason);
    assert.ok(fs.existsSync(held));
  } finally {
    fs.closeSync(fd);
  }
});

test('no writable quarantine on the volume: skipped as no-quarantine, never deleted', async (t) => {
  const s = setup(t);
  const a = write(path.join(s.dir, 'a.txt'));
  const noMkdir = Object.create(fs);
  noMkdir.mkdirSync = (p, ...rest) => {
    if (/quarantine/i.test(String(p))) throw Object.assign(new Error('denied'), { code: 'EACCES' });
    return fs.mkdirSync(p, ...rest);
  };
  s.ctx.fs = noMkdir;
  s.approve([s.finding('fa', [a], [Q])]);
  const r = await s.go();
  assert.deepEqual(r.skipped, [{ id: 'fa', reason: 'no-quarantine' }]);
  assert.ok(fs.existsSync(a));
});

test('an item with several paths: the paths that are gone are noted, the rest are moved', async (t) => {
  const s = setup(t);
  const a = write(path.join(s.dir, 'a.txt'));
  const b = write(path.join(s.dir, 'b.txt'));
  s.approve([s.finding('fm', [a, b], [Q])]);
  fs.rmSync(b);
  const r = await s.go();
  assert.deepEqual(r.done, ['fm']);
  assert.deepEqual(r.skipped, [{ id: 'fm', reason: `partial: ${b}: gone` }]);
  const l = s.lines(path.join(runDir(s.env, s.run.id), 'actions.jsonl'));
  assert.equal(l[0].note, '1 of 2 paths not touched (gone)');
  assert.equal(fs.existsSync(a), false);
});

test('a refused or failed path is reported next to its item, not hidden behind the success', async (t) => {
  const s = setup(t);
  const good = write(path.join(s.dir, 'good.txt'));
  const prot = write(path.join(s.dir, '.pc-care-quarantine', 'prot.txt'));
  const busy = write(path.join(s.dir, 'busy.txt'));
  const fine = write(path.join(s.dir, 'fine.txt'));
  const busyFs = Object.create(fs);
  busyFs.renameSync = (from, to) => {
    if (from === busy) throw Object.assign(new Error('busy'), { code: 'EBUSY' });
    return fs.renameSync(from, to);
  };
  s.ctx.fs = busyFs;
  s.approve([s.finding('fp', [good, prot], [Q]), s.finding('fb', [busy, fine], [Q])]);
  const r = await s.go();
  assert.deepEqual(r.done, ['fp', 'fb']);
  assert.equal(r.skipped.length, 2);
  assert.match(r.skipped[0].reason, new RegExp(`^partial: .*prot\\.txt: protected: `));
  assert.deepEqual(r.skipped[1], { id: 'fb', reason: `partial: ${busy}: in-use` });
  const text = renderActSummary(r);
  assert.match(text, /Skipped \(2\):/);
  assert.match(text, /fp: partial: .*prot\.txt/);
  assert.match(text, /fb: partial: .*busy\.txt: in-use/);
  assert.ok(fs.existsSync(prot) && fs.existsSync(busy));
  assert.equal(fs.existsSync(good) || fs.existsSync(fine), false);
  const l = s.lines(path.join(runDir(s.env, s.run.id), 'actions.jsonl'));
  assert.deepEqual(l.map((x) => x.outcome), ['done', 'skipped', 'done', 'skipped']);
});

test('an item with no successful path is skipped only, never done', async (t) => {
  const s = setup(t);
  const busy = write(path.join(s.dir, 'busy.txt'));
  const busyFs = Object.create(fs);
  busyFs.renameSync = (from, to) => {
    if (from === busy) throw Object.assign(new Error('busy'), { code: 'EBUSY' });
    return fs.renameSync(from, to);
  };
  s.ctx.fs = busyFs;
  s.approve([s.finding('fb', [busy], [Q])]);
  const r = await s.go();
  assert.deepEqual(r, { freedBytes: 0, heldBytes: 0, done: [], skipped: [{ id: 'fb', reason: 'in-use' }] });
});

test('act replays the selector: a hand-edited plan cannot switch action, gating or individuallyPicked', async (t) => {
  const s = setup(t);
  const a = write(path.join(s.dir, 'a.txt'));
  const b = write(path.join(s.dir, 'b.txt'));
  const c = write(path.join(s.dir, 'c.txt'));
  const alt = s.finding('fa', [a], [Q, DEL], { tier: 'check' });
  const irr = s.finding('fi', [b], [DEL], { tier: 'check' });
  const plan = s.approve([alt, irr, s.finding('fc', [c], [Q], { tier: 'check' })], ['fa', 'tier:check']);
  assert.deepEqual(plan.items.map((i) => i.findingId), ['fa', 'fc']); // fi (irreversible, tier) was left out
  plan.items[0].action = DEL; // switched to the later, irreversible action
  plan.items[1].individuallyPicked = true; // flipped
  plan.items.push({ findingId: 'fi', title: 'x', action: DEL, paths: [b], sizeBytes: 1, individuallyPicked: false, selector: 'tier:check' }); // hand-added
  fs.writeFileSync(s.planFile, JSON.stringify(plan));
  const r = await s.go();
  assert.deepEqual(r.done, []);
  assert.deepEqual(r.skipped.map((x) => x.reason), ['plan-mismatch', 'plan-mismatch', 'plan-mismatch']);
  assert.ok(fs.existsSync(a) && fs.existsSync(b) && fs.existsSync(c));
});

test('the alternate action picked with <id>@<type> is the one act runs', async (t) => {
  const s = setup(t);
  const a = write(path.join(s.dir, 'a.txt'), 'x'.repeat(100));
  recordNoQuarantine(s, 'fa', [a]);
  s.approve([s.finding('fa', [a], [Q, DEL])], ['fa@delete-permanent']);
  const noStat = Object.create(fs);
  noStat.statfsSync = undefined;
  s.ctx.fs = noStat;
  const r = await s.go();
  assert.deepEqual(r.done, ['fa']);
  assert.equal(r.freedBytes, 100);
  assert.equal(fs.existsSync(a), false);
  assert.equal(fs.existsSync(path.join(s.work, '.pc-care-quarantine', s.run.id)), false); // deleted, not quarantined
});

test('delete-permanent removes a tree, never follows a link inside it, and reports the bytes freed', async (t) => {
  const s = setup(t);
  const outside = write(path.join(s.work, 'outside', 'keep.txt'), 'keep');
  const tree = path.join(s.dir, 'tree');
  write(path.join(tree, 'a.bin'), 'x'.repeat(500));
  write(path.join(tree, 'sub', 'b.bin'), 'y'.repeat(300));
  fs.symlinkSync(path.dirname(outside), path.join(tree, 'lnk'), 'junction');
  s.approve([s.finding('fd', [tree], [DEL])]);
  const noStat = Object.create(fs);
  noStat.statfsSync = undefined; // no measurement: the actions' own numbers are used
  s.ctx.fs = noStat;
  const r = await s.go();
  assert.deepEqual(r.done, ['fd']);
  assert.equal(fs.existsSync(tree), false);
  assert.ok(fs.existsSync(outside));
  assert.equal(r.freedBytes >= 800, true);
  assert.equal(r.heldBytes, 0);
});

// free space as the given numbers, one for each time it is asked
const freeSpace = (numbers, base = fs) => {
  const stub = Object.create(base);
  stub.asked = [];
  stub.statfsSync = (root) => {
    stub.asked.push(root);
    const v = numbers.shift();
    if (!Number.isFinite(v)) throw new Error('no statfs');
    return { bsize: 1, bavail: v };
  };
  return stub;
};

test('A4: freed now is what was really deleted plus a measured gain of the tools, never an estimate', async (t) => {
  const run = async (numbers) => {
    const s = setup(t);
    const f = write(path.join(s.dir, 'f.bin'), 'z'.repeat(1000));
    s.ctx.exec = fakeExec({ 'npm cache clean --force': { code: 0 } });
    s.approve([s.finding('ff', [f], [DEL]), s.finding('fn', [], [NPM], { sizeBytes: 340 })]);
    s.ctx.fs = freeSpace(numbers);
    return s.go();
  };
  assert.deepEqual(await run([1_000_000, 1_004_000]), { freedBytes: 5000, heldBytes: 0, done: ['ff', 'fn'], skipped: [] });
  for (const none of [[1_000_000, 999_000], [1_000_000, 1_000_000], [NaN, NaN]]) {
    const r = await run(none);
    assert.deepEqual([r.freedBytes, r.unmeasured], [1000, ['fn']]);
    assert.match(renderActSummary(r), /^Freed now: 1000 B .*\nNo change in free space was measured for: fn$/);
  }
});

test('A4: emptying a bin counts only a gain on its own drive', { skip: process.platform !== 'win32' }, async (t) => {
  for (const [numbers, freed] of [[[100, 700], 600], [[700, 100], 0]]) {
    const s = setup(t, { scope: driveRoot });
    s.ctx.exec = fakeExec({ [PS_KEY]: { code: 0 } });
    s.ctx.fs = freeSpace(numbers);
    s.approve([s.finding('fb', [], [binFor(s.work)], { sizeBytes: 5000 })], ['fb']);
    const r = await s.go();
    assert.deepEqual([r.done, r.freedBytes], [['fb'], freed]);
    assert.deepEqual([...new Set(s.ctx.fs.asked)].map((x) => x[0].toUpperCase()), [binFor(s.work).drive]);
  }
});

test('A4: deleting goes on past files that fail, counts what went and says how many stayed', async (t) => {
  const s = setup(t);
  const tree = path.join(s.dir, 'tree');
  for (const n of ['a', 'b', 'c', 'd']) write(path.join(tree, 'sub', `${n}.bin`), 'x'.repeat(100));
  const stuck = Object.create(fs);
  stuck.unlinkSync = (p) => {
    if (/[ab]\.bin$/.test(p)) throw Object.assign(new Error('busy'), { code: 'EBUSY' });
    return fs.unlinkSync(p);
  };
  s.ctx.fs = stuck;
  s.approve([s.finding('fd', [tree], [DEL])]);
  const r = await s.go();
  assert.deepEqual([r.done, r.freedBytes], [['fd'], 200]);
  assert.deepEqual(r.skipped, [{ id: 'fd', reason: `partial: ${path.join(tree, 'sub', 'a.bin')}: in-use (+1 more)` }]);
  assert.deepEqual(fs.readdirSync(path.join(tree, 'sub')), ['a.bin', 'b.bin']);
  // nothing could be removed: skipped, not done
  s.approve([s.finding('fd', [tree], [DEL])]);
  assert.deepEqual(await s.go(), { freedBytes: 0, heldBytes: 0, done: [], skipped: [{ id: 'fd', reason: 'in-use' }] });
});

test('A2: a file or folder changed after the scan is not deleted for good; the rest is', async (t) => {
  const s = setup(t);
  const old = new Date(NOW.getTime() - 48 * 3600 * 1000);
  const add = (...p) => {
    const f = write(path.join(s.dir, ...p), 'x'.repeat(10));
    fs.utimesSync(f, old, old);
    return f;
  };
  const quiet = add('quiet.tmp');
  const file = add('file.tmp');
  const deep = add('folder', 'sub', 'deep.tmp');
  add('folder', 'old.tmp');
  for (const d of ['folder/sub', 'folder']) fs.utimesSync(path.join(s.dir, d), old, old);
  const temps = (paths_) => s.finding('ft', paths_, [DEL], { evidence: { entry: 'user-temp', minAgeHours: 24 } });
  s.approve([temps([quiet, file, path.join(s.dir, 'folder')])]);
  fs.utimesSync(file, NOW, NOW);
  fs.utimesSync(deep, NOW, NOW);
  const r = await s.go();
  assert.deepEqual([r.done, r.freedBytes], [['ft'], 10]);
  assert.deepEqual(r.skipped, [{ id: 'ft', reason: `partial: ${file}: changed (+1 more)` }]);
  assert.ok(fs.existsSync(deep) && fs.existsSync(file) && !fs.existsSync(quiet));
  // only changed ones left
  s.approve([temps([file])]);
  assert.deepEqual((await s.go()).skipped, [{ id: 'ft', reason: 'changed' }]);
  // a folder that cannot be read to the end is not known to be old
  fs.utimesSync(deep, old, old);
  const opendir = async (p) => {
    if (path.basename(p) === 'sub') throw Object.assign(new Error('denied'), { code: 'EACCES' });
    return fs.promises.opendir(p);
  };
  s.ctx.fs = { ...fs, promises: { ...fs.promises, opendir } };
  s.approve([temps([path.join(s.dir, 'folder')])]);
  assert.deepEqual((await s.go()).skipped, [{ id: 'ft', reason: 'changed' }]);
  assert.ok(fs.existsSync(deep));
});

// size and time as the scan records them
const scanned = (p) => {
  const st = fs.lstatSync(p, { bigint: true });
  return { path: p, size: Number(st.size), mtimeMs: Number(st.mtimeMs) };
};

test('R2: a copy that was edited after the scan is left alone, whatever the action; the other copies are taken', async (t) => {
  for (const type of ['quarantine', 'delete-permanent']) {
    for (const edit of [(p) => fs.appendFileSync(p, 'mine'), (p) => fs.utimesSync(p, NOW, NOW)]) {
      const s = setup(t);
      const [a, b, kept] = ['a.bin', 'b.bin', 'kept.bin'].map((n) => write(path.join(s.dir, n), 'same'));
      const k = scanned(kept);
      const make = (paths_) => s.finding('dup', paths_, [Q], { kind: 'duplicate', tier: 'yours', evidence: { copies: [scanned(a), scanned(b)], kept, keptSize: k.size, keptMtimeMs: k.mtimeMs } });
      const pick = type === 'quarantine' ? 'dup' : 'dup@delete-permanent';
      if (type !== 'quarantine') recordNoQuarantine(s, 'dup', [a, b]);
      s.approve([make([a, b])], [pick]);
      edit(a);
      const r = await s.go();
      assert.deepEqual([r.done, r.skipped], [['dup'], [{ id: 'dup', reason: `partial: ${a}: changed` }]], type);
      assert.deepEqual([fs.existsSync(a), fs.existsSync(b)], [true, false], type);
    }
  }
  // not recorded: not known to be a copy
  const s = setup(t);
  const [a, kept] = ['a.bin', 'kept.bin'].map((n) => write(path.join(s.dir, n), 'same'));
  const k = scanned(kept);
  s.approve([s.finding('dup', [a], [Q], { kind: 'duplicate', tier: 'yours', evidence: { kept, keptSize: k.size, keptMtimeMs: k.mtimeMs } })], ['dup']);
  assert.deepEqual((await s.go()).skipped, [{ id: 'dup', reason: 'changed' }]);
});

test('R2: a large file, an old installer and build output changed after the scan are not deleted for good', async (t) => {
  const old = new Date(NOW.getTime() - 500 * 86400000);
  for (const kind of ['large-file', 'installer', 'build-output']) {
    const folder = kind === 'build-output';
    for (const [name, edit] of [['same', () => {}], ['time', (f) => fs.utimesSync(f, NOW, NOW)], ...(folder ? [] : [['size', (f) => { fs.appendFileSync(f, 'more'); fs.utimesSync(f, old, old); }]])]) {
      const s = setup(t);
      const file = write(path.join(s.dir, folder ? 'out/sub/f.bin' : 'f.bin'), 'data');
      const target = folder ? path.join(s.dir, 'out') : file;
      fs.utimesSync(file, old, old);
      fs.utimesSync(target, old, old); // out/sub keeps its new time: the scan does not go by it either
      recordNoQuarantine(s, 'f', [target]);
      s.approve([s.finding('f', [target], [Q], { kind, tier: 'yours', sizeBytes: 4, evidence: { newestChange: old.toISOString() } })], ['f@delete-permanent']);
      edit(file);
      const r = await s.go();
      assert.deepEqual([r.done, r.skipped], name === 'same' ? [['f'], []] : [[], [{ id: 'f', reason: 'changed' }]], `${kind} ${name}`);
      assert.equal(fs.existsSync(file), name !== 'same');
    }
  }
});

test('A3: a duplicate is only taken while the copy that is kept is the one of the scan', async (t) => {
  const changes = {
    gone: (k) => fs.rmSync(k),
    'another size': (k) => fs.appendFileSync(k, 'more'),
    'another time': (k) => fs.utimesSync(k, NOW, NOW),
    'a folder': (k) => { fs.rmSync(k); fs.mkdirSync(k); },
    'not recorded': null,
    same: () => {},
  };
  for (const [name, change] of Object.entries(changes)) {
    const s = setup(t);
    const copy = write(path.join(s.dir, 'copy.bin'), 'same');
    const kept = write(path.join(s.dir, 'kept.bin'), 'same');
    const keptMtimeMs = Number(fs.lstatSync(kept, { bigint: true }).mtimeMs);
    const evidence = { sha256: 'x', copies: [scanned(copy)], kept, ...(change ? { keptSize: 4, keptMtimeMs } : {}) };
    s.approve([s.finding('dup', [copy], [Q], { kind: 'duplicate', tier: 'yours', evidence })], ['dup']);
    if (change) change(kept);
    const r = await s.go();
    if (name === 'same') assert.deepEqual([r.done, r.skipped], [['dup'], []]);
    else assert.deepEqual([r.done, r.skipped], [[], [{ id: 'dup', reason: 'kept-copy-changed' }]], name);
    assert.equal(fs.existsSync(copy), name !== 'same', name);
  }
});

test('a quarantine-only act never claims a measured gain', async (t) => {
  const s = setup(t);
  s.approve([s.finding('fa', [write(path.join(s.dir, 'a.txt'))], [Q])]);
  s.ctx.fs = freeSpace([1_000_000, 1_500_000]);
  assert.equal((await s.go()).freedBytes, 0);
});

test('native-clean runs the finding command through exec; failures skip with a reason', async (t) => {
  const s = setup(t);
  const ex = fakeExec({
    'npm cache clean --force': { code: 0 },
    'pip cache purge': { code: 1, stderr: 'boom' },
    'dotnet nuget locals all --clear': { code: 0, timedOut: true },
    'brew cleanup': { code: -1, error: 'ENOENT', stderr: 'spawn brew ENOENT' },
  });
  s.ctx.exec = ex;
  const nc = (command) => ({ type: 'native-clean', reversible: false, command });
  s.approve([
    s.finding('f1', [], [NPM], { sizeBytes: 340 }),
    s.finding('f2', [], [nc(['pip', 'cache', 'purge'])]),
    s.finding('f3', [], [nc(['dotnet', 'nuget', 'locals', 'all', '--clear'])]),
    s.finding('f4', [], [nc(['brew', 'cleanup'])]),
  ], ['tier:safe']);
  const noStat = Object.create(fs);
  noStat.statfsSync = undefined;
  s.ctx.fs = noStat;
  const r = await s.go();
  assert.deepEqual(r.done, ['f1']);
  assert.deepEqual([r.freedBytes, r.unmeasured], [0, ['f1']]);
  assert.deepEqual(r.skipped, [{ id: 'f2', reason: 'e_native_failed' }, { id: 'f3', reason: 'timeout' }, { id: 'f4', reason: 'e_tool_missing' }]);
  assert.deepEqual(ex.calls.map((c) => c.key), ['npm cache clean --force', 'pip cache purge', 'dotnet nuget locals all --clear', 'brew cleanup']);
});

test('native-clean with a path that no longer exists is skipped as gone', async (t) => {
  const s = setup(t);
  const ex = fakeExec({});
  s.ctx.exec = ex;
  s.approve([s.finding('f1', [path.join(s.dir, 'npm-cache')], [NPM])]);
  const r = await s.go();
  assert.deepEqual(r.skipped, [{ id: 'f1', reason: 'gone' }]);
  assert.equal(ex.calls.length, 0);
});

test('empty-bin: win32 asks PowerShell to clear the bin (explicit id only)', { skip: process.platform !== 'win32' }, async (t) => {
  const s = setup(t, { scope: driveRoot });
  const ex = fakeExec({ [PS_KEY]: { code: 0 } });
  s.ctx.exec = ex;
  const bin = binFor(s.work);
  s.approve([s.finding('fb', [], [bin], { sizeBytes: 5000 })], ['fb']);
  const r = await s.go();
  assert.deepEqual(r.done, ['fb']);
  assert.equal(ex.calls[0].opts.input, `Clear-RecycleBin -DriveLetter ${bin.drive} -Force -ErrorAction SilentlyContinue`);
});

test('empty-bin: a failing PowerShell call is a skip', { skip: process.platform !== 'win32' }, async (t) => {
  const s = setup(t, { scope: driveRoot });
  s.ctx.exec = fakeExec({ [PS_KEY]: { code: 1, stderr: 'no' } });
  s.approve([s.finding('fb', [], [binFor(s.work)])], ['fb']);
  assert.deepEqual((await s.go()).skipped, [{ id: 'fb', reason: 'e_native_failed' }]);
});

test('empty-bin: a run whose scope is only a folder on the drive skips the bin, whatever the plan says', { skip: process.platform !== 'win32' }, async (t) => {
  const s = setup(t); // scope is <work>\scope, not the drive
  const ex = fakeExec({});
  s.ctx.exec = ex;
  s.approve([s.finding('fb', [], [binFor(s.work)])], ['fb']);
  assert.deepEqual((await s.go()).skipped, [{ id: 'fb', reason: 'e_out_of_scope' }]);
  assert.equal(ex.calls.length, 0);
});

test('empty-bin on win32 clears only the named drive: a missing or odd drive runs nothing', async () => {
  const ex = fakeExec({ [PS_KEY]: { code: 0 } });
  const lower = await emptyBin({ sizeBytes: 5, action: { type: 'empty-bin', reversible: false, drive: 'd' } }, { platform: 'win32', exec: ex, scope: ['D:\\'], home: WIN_HOME });
  assert.equal(lower.freedBytes, 0); // what was in the bin is an estimate: act measures
  assert.equal(ex.calls[0].opts.input, 'Clear-RecycleBin -DriveLetter D -Force -ErrorAction SilentlyContinue');
  for (const drive of [undefined, '', 'C:', 'CD', '1', 'C; Remove-Item x', ' C', 7, null]) {
    const ex2 = fakeExec({});
    await assert.rejects(
      emptyBin({ sizeBytes: 5, action: { type: 'empty-bin', reversible: false, drive } }, { platform: 'win32', exec: ex2, scope: ['C:\\'], home: WIN_HOME }),
      (e) => e.code === 'E_BAD_DRIVE',
      `drive ${JSON.stringify(drive)}`,
    );
    assert.equal(ex2.calls.length, 0);
  }
});

test('empty-bin enforces the run scope itself: win32 needs the drive root in scope, and nothing runs otherwise', async () => {
  const act_ = (drive) => ({ sizeBytes: 1, action: { type: 'empty-bin', reversible: false, drive } });
  const tryScope = async (scope) => {
    const ex = fakeExec({ [PS_KEY]: { code: 0 } });
    try {
      await emptyBin(act_('D'), { platform: 'win32', exec: ex, scope, home: WIN_HOME });
      return { ran: ex.calls.length };
    } catch (e) {
      assert.equal(ex.calls.length, 0, 'nothing may run when the bin is out of scope');
      return { code: e.code };
    }
  };
  assert.deepEqual(await tryScope(['D:\\Projects']), { code: 'E_OUT_OF_SCOPE' });
  assert.deepEqual(await tryScope(['C:\\']), { code: 'E_OUT_OF_SCOPE' });
  assert.deepEqual(await tryScope([]), { code: 'E_OUT_OF_SCOPE' });
  assert.deepEqual(await tryScope(undefined), { code: 'E_OUT_OF_SCOPE' });
  assert.deepEqual(await tryScope(['C:\\', 'D:\\Projects']), { code: 'E_OUT_OF_SCOPE' });
  assert.deepEqual(await tryScope(['D:\\']), { ran: 1 });
  assert.deepEqual(await tryScope(['d:']), { ran: 1 });
  assert.deepEqual(await tryScope(['C:\\', 'D:/']), { ran: 1 });
});

test('binInScope: a bin is in scope only when its own folders are inside a scope entry, on every platform', () => {
  const env = {};
  const check = (platform, home, scope, drive) => binInScope({ platform, home, env, scope, drive });
  assert.equal(check('win32', WIN_HOME, ['D:\\'], 'D'), true);
  assert.equal(check('win32', WIN_HOME, ['d:'], 'D'), true);
  assert.equal(check('win32', WIN_HOME, ['D:\\Projects'], 'D'), false);
  assert.equal(check('win32', WIN_HOME, [WIN_HOME], 'C'), false);
  assert.equal(check('win32', WIN_HOME, ['C:\\'], 'D'), false);
  assert.equal(check('win32', WIN_HOME, [], 'D'), false);
  assert.equal(check('win32', WIN_HOME, undefined, 'D'), false);
  for (const [platform, home] of [['darwin', '/Users/alice'], ['linux', '/home/alice']]) {
    assert.equal(check(platform, home, [home]), true, platform);
    assert.equal(check(platform, home, ['/']), true, platform);
    assert.equal(check(platform, home, [`${home}/Documents`]), false, platform);
    assert.equal(check(platform, home, [`${home}/elsewhere`]), false, platform);
    assert.equal(check(platform, home, []), false, platform);
    assert.equal(check(platform, '', ['/']), false, `${platform} without a home`);
  }
  assert.equal(check('linux', '/home/alice', ['/home/alice/.local/share/Trash/files']), false, 'files alone: info is emptied too');
  assert.equal(check('linux', '/home/alice', ['/home/alice/.local/share/Trash']), true);
  assert.equal(check('darwin', '/Users/alice', ['/Users/alice/.Trash']), true);
  assert.deepEqual(binFolders('win32', WIN_HOME, 'd'), ['D:\\$Recycle.Bin']);
});

test('empty-bin on macOS and Linux refuses a Trash outside the run scope and touches nothing', async (t) => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'pcc-bin3-'));
  t.after(() => fs.rmSync(home, { recursive: true, force: true }));
  write(path.join(home, '.Trash', 'a.txt'), 'x'.repeat(10));
  write(path.join(home, '.local', 'share', 'Trash', 'files', 'f.txt'), 'x'.repeat(5));
  const base = { sizeBytes: 0, action: { type: 'empty-bin', reversible: false } };
  for (const platform of ['darwin', 'linux']) {
    for (const scope of [[path.join(home, 'elsewhere')], [], undefined]) {
      await assert.rejects(emptyBin(base, { platform, home, scope }), (e) => e.code === 'E_OUT_OF_SCOPE', `${platform} ${JSON.stringify(scope)}`);
    }
  }
  assert.ok(fs.existsSync(path.join(home, '.Trash', 'a.txt')));
  assert.ok(fs.existsSync(path.join(home, '.local', 'share', 'Trash', 'files', 'f.txt')));
});

// Real folders need a path style that matches the host: darwin and linux paths are only real on a POSIX host.
test('empty-bin on macOS and Linux empties a Trash that is inside scope', { skip: process.platform === 'win32' }, async (t) => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'pcc-bin4-'));
  t.after(() => fs.rmSync(home, { recursive: true, force: true }));
  write(path.join(home, '.Trash', 'a.txt'), 'x'.repeat(10));
  write(path.join(home, '.local', 'share', 'Trash', 'files', 'f.txt'), 'x'.repeat(5));
  write(path.join(home, '.local', 'share', 'Trash', 'info', 'f.txt.trashinfo'), 'y'.repeat(7));
  const base = { sizeBytes: 0, action: { type: 'empty-bin', reversible: false } };
  assert.equal((await emptyBin(base, { platform: 'darwin', home, scope: [home] })).freedBytes, 10);
  assert.equal((await emptyBin(base, { platform: 'linux', home, scope: [path.join(home, '.local', 'share', 'Trash')] })).freedBytes, 12);
});

test('empty-bin on darwin clears ~/.Trash and on linux the Trash files and info folders', { skip: process.platform === 'win32' }, async (t) => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'pcc-bin-'));
  t.after(() => fs.rmSync(home, { recursive: true, force: true }));
  write(path.join(home, '.Trash', 'a.txt'), 'x'.repeat(10));
  write(path.join(home, '.Trash', 'dir', 'b.txt'), 'y'.repeat(20));
  const mac = await emptyBin({ sizeBytes: 0 }, { platform: 'darwin', home, scope: [home] });
  assert.equal(mac.freedBytes, 30);
  assert.deepEqual(fs.readdirSync(path.join(home, '.Trash')), []);

  write(path.join(home, '.local', 'share', 'Trash', 'files', 'f.txt'), 'x'.repeat(5));
  write(path.join(home, '.local', 'share', 'Trash', 'info', 'f.txt.trashinfo'), 'y'.repeat(7));
  const lin = await emptyBin({ sizeBytes: 0 }, { platform: 'linux', home, scope: [home] });
  assert.equal(lin.freedBytes, 12);
  assert.deepEqual(fs.readdirSync(path.join(home, '.local', 'share', 'Trash', 'files')), []);
  assert.ok(fs.existsSync(path.join(home, '.local', 'share', 'Trash', 'info')));

  const none = await emptyBin({ sizeBytes: 0 }, { platform: 'linux', home: path.join(home, 'nope'), scope: [home] }); // no trash at all
  assert.equal(none.freedBytes, 0);
});

test('CLI act prints the summary; a missing plan exits 1; nothing is created at the volume root', async (t) => {
  const s = setup(t, { now: new Date() });
  const out = [];
  const err = [];
  const io = { stdin: null, stdout: { write: (x) => out.push(String(x)) }, stderr: { write: (x) => err.push(String(x)) }, env: s.env };
  // The CLI builds its own ctx (real volume), so this test must never reach a real quarantine move:
  // both items point at paths that were never created, and the volume root of the temp dir is compared before and after.
  const volRoot = path.join(volumeRootOf(os.tmpdir()), '.pc-care-quarantine');
  const snapshot = () => (fs.existsSync(volRoot) ? fs.readdirSync(volRoot).sort() : null);
  const before = snapshot();
  assert.equal(await main(['act', '--session', 's1'], io), 1);
  assert.match(err.join(''), /^pc-care act: No approved plan/);
  assert.equal(await main(['act'], io), 1);
  s.approve([s.finding('fa', [path.join(s.dir, 'never-1.txt')], [Q]), s.finding('fm', [path.join(s.dir, 'never-2.txt')], [Q])]);
  out.length = 0;
  assert.equal(await main(['act', '--session', 's1'], io), 0);
  assert.equal(out.join(''), 'Freed now: 0 B · Held in quarantine: 0 B\nSkipped (2):\n   fa: gone\n   fm: gone\n');
  assert.deepEqual(snapshot(), before);
});

// ---- lib/exec.js and the fake ----

test('run: a non-zero exit is a result, not an error', async () => {
  const r = await exec.run(process.execPath, ['-e', 'process.stdout.write("out");process.stderr.write("err");process.exit(3)']);
  assert.deepEqual(r, { code: 3, stdout: 'out', stderr: 'err', timedOut: false });
});

test('run: input goes to stdin; a missing program is a result with an error code', async () => {
  const r = await exec.run(process.execPath, ['-e', 'process.stdin.pipe(process.stdout)'], { input: 'hello' });
  assert.equal(r.stdout, 'hello');
  const m = await exec.run('pc-care-no-such-program-xyz', []);
  assert.equal(m.code, -1);
  assert.equal(m.error, 'ENOENT');
});

// Every bound here is far above what an idle machine needs: a loaded CI machine must not turn this red.
test('run: a child that outlives its timeout is killed', async () => {
  const r = await exec.run(process.execPath, ['-e', 'process.stdout.write(String(process.pid)); setTimeout(() => {}, 600000)'], { timeoutMs: 5000 });
  assert.equal(r.timedOut, true);
  const pid = Number(r.stdout);
  assert.ok(pid > 0, r.stdout);
  const alive = () => {
    try {
      return process.kill(pid, 0);
    } catch {
      return false;
    }
  };
  for (const end = Date.now() + 60000; alive() && Date.now() < end;) await new Promise((resolve) => setTimeout(resolve, 100));
  assert.equal(alive(), false);
});

test('ps runs a script from stdin', { skip: process.platform !== 'win32' }, async () => {
  const r = await exec.ps('Write-Output (1+2)', { timeoutMs: 30000 });
  assert.equal(r.code, 0);
  assert.equal(r.stdout.trim(), '3');
});

test('fakeExec: matches by command line or function, throws on an unknown call', async () => {
  const ex = fakeExec({ 'git status': { stdout: 'ok' }, 'echo hi': (cmd, args) => ({ stdout: args.join('+') }) });
  assert.deepEqual(await ex.run('git', ['status']), { code: 0, stdout: 'ok', stderr: '', timedOut: false });
  assert.equal((await ex.run('echo', ['hi'])).stdout, 'hi');
  await assert.rejects(ex.run('rm', ['-rf', '/']), /unexpected call: rm -rf \//);
  assert.equal(ex.calls.length, 3);
});

// ---- "delete permanently" when quarantine is impossible (spec 6.3, ruling W1)

test('after a no-quarantine skip, act names the selector, and that selector really deletes', async (t) => {
  const s = setup(t);
  const a = write(path.join(s.dir, 'a', 'one.bin'), 'x'.repeat(100));
  s.ctx.fs = noQuarantineFs();
  const finding = s.finding('fa', [path.dirname(a)], [Q]);
  s.approve([finding]);
  const first = await s.go();
  assert.deepEqual(first.skipped, [{ id: 'fa', reason: 'no-quarantine' }]);
  assert.match(renderActSummary(first), /fa: no-quarantine \(to delete it for good, which cannot be undone: plan approve fa@delete-permanent\)/);
  s.approve([finding], ['fa@delete-permanent']);
  const second = await s.go();
  assert.deepEqual([second.done, second.skipped], [['fa'], []]);
  assert.equal(fs.existsSync(path.dirname(a)), false);
});

test('act refuses a delete-permanent plan whose no-quarantine record is missing or no longer the latest', async (t) => {
  for (const tamper of [
    (s) => fs.rmSync(actionsFile(s)),
    (s) => fs.appendFileSync(actionsFile(s), JSON.stringify({ runId: s.run.id, findingId: 'fa', outcome: 'skipped', reason: 'in-use' }) + '\n'),
  ]) {
    const s = setup(t);
    const a = write(path.join(s.dir, 'a.txt'));
    recordNoQuarantine(s, 'fa', [a]);
    s.approve([s.finding('fa', [a], [Q])], ['fa@delete-permanent']);
    tamper(s);
    const r = await s.go();
    assert.deepEqual(r.skipped, [{ id: 'fa', reason: 'plan-mismatch' }]);
    assert.ok(fs.existsSync(a));
  }
});

test('the no-quarantine delete is still subject to the protected-path and scope rules', async (t) => {
  const s = setup(t);
  const outside = write(path.join(s.work, 'elsewhere', 'a.txt'));
  recordNoQuarantine(s, 'fa', [outside]);
  s.approve([s.finding('fa', [outside], [Q])], ['fa@delete-permanent']);
  const r = await s.go();
  assert.deepEqual(r.skipped, [{ id: 'fa', reason: 'protected: outside the run scope' }]);
  assert.ok(fs.existsSync(outside));
});

// one item, two paths: the first finds nowhere to hold it, the second fails as told by `second`
const mixedFs = (first, second) => {
  const f = Object.create(noQuarantineFs());
  let current = '';
  f.lstatSync = (p, ...rest) => {
    const name = path.basename(String(p));
    if (name === first || name === second.name) current = name;
    return fs.lstatSync(p, ...rest);
  };
  const deny = f.mkdirSync;
  f.mkdirSync = (p, ...rest) => (current === first ? deny(p, ...rest) : fs.mkdirSync(p, ...rest));
  f.renameSync = (from, to) => {
    if (path.basename(String(from)) === second.name) throw Object.assign(new Error('held'), { code: second.code });
    return fs.renameSync(from, to);
  };
  return f;
};

test('an item whose paths failed for different reasons is not no-quarantine: nothing unlocks', async (t) => {
  for (const [code, reason] of [['EBUSY', 'in-use'], ['EPERM', 'no-permission']]) {
    const s = setup(t);
    const a = write(path.join(s.dir, 'a.txt'));
    const b = write(path.join(s.dir, 'b.txt'));
    s.ctx.fs = mixedFs('a.txt', { name: 'b.txt', code });
    const finding = s.finding('fm', [a, b], [Q]);
    s.approve([finding]);
    const r = await s.go();
    assert.deepEqual(r.skipped, [{ id: 'fm', reason }]);
    assert.ok(fs.existsSync(a) && fs.existsSync(b));
    assert.throws(() => s.approve([finding], ['fm@delete-permanent']), /only offered after act skipped/);
  }
});

test('the no-quarantine skip records the paths that were tried, and unlocks only that same set', async (t) => {
  const s = setup(t);
  const a = write(path.join(s.dir, 'a.txt'));
  const b = write(path.join(s.dir, 'b.txt'));
  const c = write(path.join(s.dir, 'c.txt'));
  s.ctx.fs = noQuarantineFs();
  const finding = s.finding('fm', [a, b], [Q]);
  s.approve([finding]);
  assert.deepEqual((await s.go()).skipped, [{ id: 'fm', reason: 'no-quarantine' }]);
  assert.deepEqual(s.lines(actionsFile(s)).at(-1).paths, [a, b]);
  // a rescan in the same run adds a path under the same id: refused at approval
  assert.throws(() => s.approve([s.finding('fm', [a, b, c], [Q])], ['fm@delete-permanent']), /only offered after act skipped/);
  // and at replay, when the path arrives after approval
  s.approve([finding], ['fm@delete-permanent']);
  fs.writeFileSync(path.join(runDir(s.env, s.run.id), 'findings.json'), JSON.stringify({ findings: [s.finding('fm', [a, b, c], [Q])] }));
  assert.deepEqual((await s.go()).skipped, [{ id: 'fm', reason: 'plan-mismatch' }]);
  assert.ok([a, b, c].every((p) => fs.existsSync(p)));
});

test('a path dropped before the try is not in the record, so the set differs and stays locked', async (t) => {
  const s = setup(t);
  const a = write(path.join(s.dir, 'a.txt'));
  const b = write(path.join(s.dir, 'b.txt'));
  s.ctx.fs = noQuarantineFs();
  const finding = s.finding('fm', [a, b], [Q]);
  s.approve([finding]);
  fs.rmSync(b);
  assert.deepEqual((await s.go()).skipped, [{ id: 'fm', reason: 'no-quarantine' }]);
  assert.deepEqual(s.lines(actionsFile(s)).at(-1).paths, [a]);
  assert.throws(() => s.approve([finding], ['fm@delete-permanent']), /only offered after act skipped/);
});
