'use strict';
// Data dir and runs: per-session run records, expiry, session isolation, id validation.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { home, paths } = require('../lib/home');
const { startRun, activeRun, endRun, runDir } = require('../lib/runs');
const { main } = require('../bin/pc-care');
const { parseArgs } = require('../lib/cli/args');
const { tmpHome } = require('./helpers/tmp');

const T0 = new Date('2026-03-04T05:06:07Z');
const readJson = (p) => JSON.parse(fs.readFileSync(p, 'utf8'));

function envFor(t) {
  return { PC_CARE_HOME: tmpHome(t) };
}

function capture(env) {
  const out = [];
  const err = [];
  return {
    out,
    err,
    io: { stdin: null, stdout: { write: (s) => out.push(String(s)) }, stderr: { write: (s) => err.push(String(s)) }, env },
  };
}

test('home: PC_CARE_HOME wins, default is ~/.pc-care; paths derive from it', () => {
  assert.equal(home({ PC_CARE_HOME: '/x/y' }), '/x/y');
  assert.equal(home({}), path.join(os.homedir(), '.pc-care'));
  const p = paths({ PC_CARE_HOME: '/x/y' });
  assert.deepEqual(Object.keys(p).sort(), ['active', 'evidence', 'guardLog', 'log', 'quarantineIndex', 'root', 'runs']);
  assert.equal(p.root, '/x/y');
  assert.equal(p.runs, path.join('/x/y', 'runs'));
  assert.equal(p.active, path.join('/x/y', 'active'));
});

test('startRun then activeRun returns the run; files written', (t) => {
  const env = envFor(t);
  const run = startRun({ env, sessionId: 's1', skill: 'disk-cleanup', scope: ['/a'], now: T0 });
  assert.match(run.id, /^20260304-050607-[0-9a-f]{4}$/);
  assert.deepEqual(
    { skill: run.skill, sessionId: run.sessionId, scope: run.scope, startedAt: run.startedAt, endedAt: run.endedAt },
    { skill: 'disk-cleanup', sessionId: 's1', scope: ['/a'], startedAt: T0.toISOString(), endedAt: null },
  );
  assert.deepEqual(activeRun({ env, sessionId: 's1', now: T0 }), run);
  assert.deepEqual(readJson(path.join(runDir(env, run.id), 'run.json')), run);
  assert.deepEqual(readJson(path.join(paths(env).active, 's1.json')), { runId: run.id });
});

test('endRun ends the run; activeRun is then null; endedAt persisted', (t) => {
  const env = envFor(t);
  const run = startRun({ env, sessionId: 's1', skill: 'security-scan', scope: [], now: T0 });
  const later = new Date(T0.getTime() + 1000);
  const ended = endRun({ env, sessionId: 's1', now: later });
  assert.equal(ended.id, run.id);
  assert.equal(ended.endedAt, later.toISOString());
  assert.equal(activeRun({ env, sessionId: 's1', now: later }), null);
  assert.equal(readJson(path.join(runDir(env, run.id), 'run.json')).endedAt, later.toISOString());
  assert.equal(endRun({ env, sessionId: 's1', now: later }), null);
});

test('activeRun: null after 12 h, still open at exactly 12 h', (t) => {
  const env = envFor(t);
  const run = startRun({ env, sessionId: 's1', skill: 'disk-cleanup', scope: [], now: T0 });
  const h12 = 12 * 3600 * 1000;
  assert.equal(activeRun({ env, sessionId: 's1', now: new Date(T0.getTime() + h12) }).id, run.id);
  assert.equal(activeRun({ env, sessionId: 's1', now: new Date(T0.getTime() + h12 + 1000) }), null);
});

test('activeRun: null for unknown session, and one session cannot see another\'s run', (t) => {
  const env = envFor(t);
  startRun({ env, sessionId: 'A', skill: 'disk-cleanup', scope: [], now: T0 });
  assert.equal(activeRun({ env, sessionId: 'B', now: T0 }), null);
  assert.notEqual(activeRun({ env, sessionId: 'A', now: T0 }), null);
});

test('activeRun: corrupt pointer or run file yields null, not a throw', (t) => {
  const env = envFor(t);
  fs.mkdirSync(paths(env).active, { recursive: true });
  fs.writeFileSync(path.join(paths(env).active, 'bad.json'), '{not json');
  assert.equal(activeRun({ env, sessionId: 'bad', now: T0 }), null);
  fs.writeFileSync(path.join(paths(env).active, 'trav.json'), JSON.stringify({ runId: '../../etc' }));
  assert.equal(activeRun({ env, sessionId: 'trav', now: T0 }), null);
});

test('second start for the same session ends the first run', (t) => {
  const env = envFor(t);
  const first = startRun({ env, sessionId: 's1', skill: 'disk-cleanup', scope: [], now: T0 });
  const t1 = new Date(T0.getTime() + 5000);
  const second = startRun({ env, sessionId: 's1', skill: 'security-scan', scope: [], now: t1 });
  assert.notEqual(second.id, first.id);
  assert.equal(readJson(path.join(runDir(env, first.id), 'run.json')).endedAt, t1.toISOString());
  assert.equal(activeRun({ env, sessionId: 's1', now: t1 }).id, second.id);
});

test('invalid session ids are rejected and nothing is written outside the data dir', (t) => {
  const env = envFor(t);
  for (const bad of ['../x', 'a/b', 'a\\b', '', 'x'.repeat(129), 'a b', undefined, 5]) {
    assert.throws(() => startRun({ env, sessionId: bad, skill: 'disk-cleanup', scope: [], now: T0 }), /session/i);
    assert.throws(() => activeRun({ env, sessionId: bad, now: T0 }), /session/i);
    assert.throws(() => endRun({ env, sessionId: bad, now: T0 }), /session/i);
  }
  assert.equal(fs.existsSync(path.join(env.PC_CARE_HOME, '..', 'x.json')), false);
  assert.equal(fs.existsSync(paths(env).active), false);
  startRun({ env, sessionId: 'x'.repeat(128), skill: 'disk-cleanup', scope: [], now: T0 });
});

test('runDir rejects malformed run ids', (t) => {
  const env = envFor(t);
  assert.throws(() => runDir(env, '../x'), /run id/i);
});

test('parseArgs: positionals, flags, repeated flags collect, boolean flags', () => {
  assert.deepEqual(parseArgs(['start', '--session', 's', '--scope', 'a', '--scope', 'b', '--json']), {
    _: ['start'],
    flags: { session: 's', scope: ['a', 'b'], json: true },
  });
  assert.deepEqual(parseArgs(['--k=v', 'x']), { _: ['x'], flags: { k: 'v' } });
});

test('CLI run start/status/end round trip', async (t) => {
  const env = envFor(t);
  const c = capture(env);
  assert.equal(await main(['run', 'start', '--session', 's1', '--skill', 'disk-cleanup', '--scope', '/a', '--scope', '/b'], c.io), 0);
  const m = c.out.join('').match(/^run (\d{8}-\d{6}-[0-9a-f]{4}) started\n$/);
  assert.ok(m, c.out.join(''));
  const id = m[1];
  assert.deepEqual(activeRun({ env, sessionId: 's1', now: new Date() }).scope, ['/a', '/b']);

  const s = capture(env);
  assert.equal(await main(['run', 'status', '--session', 's1'], s.io), 0);
  assert.match(s.out.join(''), new RegExp(`${id}.*disk-cleanup`));

  const e = capture(env);
  assert.equal(await main(['run', 'end', '--session', 's1'], e.io), 0);
  assert.match(e.out.join(''), new RegExp(`run ${id} ended`));

  const s2 = capture(env);
  assert.equal(await main(['run', 'status', '--session', 's1'], s2.io), 0);
  assert.match(s2.out.join(''), /no active run/i);
});

test('CLI run start: missing/invalid args return 1 with an error on stderr', async (t) => {
  const env = envFor(t);
  const cases = [
    ['run', 'start', '--skill', 'disk-cleanup'],
    ['run', 'start', '--session', 's1'],
    ['run', 'start', '--session', 's1', '--skill', 'bogus'],
    ['run', 'start', '--session', '../x', '--skill', 'disk-cleanup'],
    ['run', 'end'],
    ['run', 'status', '--session', 'a/b'],
    ['run', 'nope', '--session', 's1'],
  ];
  for (const argv of cases) {
    const c = capture(env);
    assert.equal(await main(argv, c.io), 1, argv.join(' '));
    assert.deepEqual(c.out, []);
    assert.ok(c.err.join('').length > 0, argv.join(' '));
  }
  assert.equal(fs.existsSync(paths(env).runs), false);
});

test('usage mentions run start|end|status', async () => {
  const c = capture({});
  await main([], c.io);
  assert.match(c.err.join(''), /run start\|end\|status/);
});

test('tmpHome(t) registers cleanup and restores PC_CARE_HOME', async (t) => {
  const prev = process.env.PC_CARE_HOME;
  let dir;
  await t.test('inner', (inner) => {
    dir = tmpHome(inner);
    assert.equal(fs.existsSync(dir), true);
  });
  assert.equal(fs.existsSync(dir), false);
  assert.equal(process.env.PC_CARE_HOME, prev);
});

// ---- task 5 carry-over: run start argument validation ----

test('CLI run start: needs at least one non-empty string --scope', async (t) => {
  const env = envFor(t);
  const base = ['run', 'start', '--session', 's1', '--skill', 'disk-cleanup'];
  const cases = [
    base,
    [...base, '--scope'],
    [...base, '--scope='],
    [...base, '--scope', '   '],
    [...base, '--scope', '/a', '--scope'],
    [...base, '--scope', '/a', '--scope='],
  ];
  for (const argv of cases) {
    const c = capture(env);
    assert.equal(await main(argv, c.io), 1, argv.join(' '));
    assert.deepEqual(c.out, [], argv.join(' '));
    assert.match(c.err.join(''), /--scope/, argv.join(' '));
  }
  assert.equal(fs.existsSync(paths(env).runs), false, 'no run is created when scope is rejected');
});

test('CLI run start: repeating --session or --skill says "given more than once"', async (t) => {
  const env = envFor(t);
  const cases = [
    [['run', 'start', '--session', 'a', '--session', 'b', '--skill', 'disk-cleanup', '--scope', '/a'], '--session'],
    [['run', 'start', '--session', 'a', '--skill', 'disk-cleanup', '--skill', 'security-scan', '--scope', '/a'], '--skill'],
    [['run', 'status', '--session', 'a', '--session', 'b'], '--session'],
  ];
  for (const [argv, flag] of cases) {
    const c = capture(env);
    assert.equal(await main(argv, c.io), 1, argv.join(' '));
    assert.match(c.err.join(''), new RegExp(`${flag} given more than once`), argv.join(' '));
    assert.doesNotMatch(c.err.join(''), /required/);
  }
});

test('B7: what a run writes is for the user alone', (t) => {
  const env = envFor(t);
  const seen = [];
  const real = { mkdirSync: fs.mkdirSync, writeFileSync: fs.writeFileSync, appendFileSync: fs.appendFileSync };
  t.after(() => Object.assign(fs, real));
  fs.mkdirSync = (p, o) => { seen.push(['dir', o && o.mode]); return real.mkdirSync(p, o); };
  for (const name of ['writeFileSync', 'appendFileSync']) fs[name] = (p, d, o) => { seen.push(['file', o && o.mode]); return real[name](p, d, o); };
  const run = startRun({ env, sessionId: 's1', skill: 'disk-cleanup', scope: ['/'], now: T0 });
  endRun({ env, sessionId: 's1', now: T0 });
  Object.assign(fs, real);
  assert.ok(seen.filter(([what]) => what === 'dir').length >= 2 && seen.some(([what]) => what === 'file'));
  for (const [what, mode] of seen) assert.equal(mode, what === 'dir' ? 0o700 : 0o600);
  if (process.platform === 'win32') return;
  assert.equal(fs.statSync(runDir(env, run.id)).mode & 0o777, 0o700);
  assert.equal(fs.statSync(path.join(runDir(env, run.id), 'run.json')).mode & 0o777, 0o600);
});
