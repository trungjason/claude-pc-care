'use strict';
// Task 18: the security actions and their restore. Nothing on this machine is stopped, changed or started: every
// command goes to an invented machine (`machine` below), signals and waits are injected, and a context without them
// throws. All names, paths and ids are invented.
const test = require('node:test');
const assert = require('node:assert/strict');
const nodeFs = require('fs');
const os = require('os');
const path = require('path');
const { act } = require('../lib/act');
const { startRun, runDir } = require('../lib/runs');
const { approvePlan, summarizePlan } = require('../lib/plan');
const { renderActSummary } = require('../lib/report');
const { disableAction } = require('../lib/scan/security/actions');
const { listPersistence, PERSISTENCE_SCRIPT } = require('../lib/scan/security/persistence');
const { PROCESS_SCRIPT } = require('../lib/scan/security/processes');
const { approvedScript } = require('../lib/autostart');
const { restoreRun, readRecords } = require('../lib/reenable');
const { psQuote, shQuote } = require('../lib/actions/_security');
const exec = require('../lib/exec');
const { main } = require('../bin/pc-care');
const { decide } = require('../lib/guard/decide');
const { fakeExec } = require('./helpers/fake-exec');
const { diskFs } = require('./helpers/disk-fs');
const { tmpHome } = require('./helpers/tmp');

const NOW = new Date('2026-06-15T12:00:00Z');
const HOMES = { win32: ['C:', '\\Users\\alice'].join(''), darwin: ['', 'Users', 'alice'].join('/'), linux: '/home/alice' };
const H = (rest) => `${HOMES.win32}\\${rest}`;
const SYS = 'C:\\Windows\\System32\\';
const ENVS = {
  win32: { SystemRoot: 'C:\\Windows', APPDATA: H('AppData\\Roaming'), LOCALAPPDATA: H('AppData\\Local'), ProgramData: 'C:\\ProgramData', ProgramFiles: 'C:\\Program Files' },
  darwin: {}, linux: {},
};
const STARTED = '2026-06-15T08:00:00.000Z';
const LATER = '2026-06-15T09:00:00.000Z';
const ON = Buffer.from([2, 0, 0, 0, 9, 9, 9, 9, 9, 9, 9, 9]).toString('base64');
const OFF = Buffer.from([3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).toString('base64');
const RUN_KEY = (hive) => `${hive}\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run`;
const EVIL = H('AppData\\Roaming\\x9svc.exe');
const STARTUP = H('AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup');

// The default context: whatever is not replaced throws.
const never = (what) => () => { throw new Error(`a test may not use the real ${what}`); };
const safeCtx = () => ({ exec: fakeExec({}), kill: never('kill'), wait: never('clock') });

// An open security run on `platform`, and ways to approve and act on findings.
function setup(t, platform, over = {}) {
  const data = path.join(tmpHome(t), 'data');
  const env = { ...ENVS[platform], PC_CARE_HOME: data };
  const root = platform === 'win32' ? 'C:\\' : '/';
  const run = startRun({ env, sessionId: 's1', skill: 'security-scan', scope: [root], now: NOW });
  const ctx = { ...safeCtx(), env, platform, home: HOMES[platform], now: NOW, fs: diskFs(), isAdmin: false, uid: 501, volumeRoot: root, ...over };
  const finding = (id, paths, actions, more) => ({ id, skill: 'security-scan', kind: 'autostart', category: 'autostart', title: `t-${id}`, paths, sizeBytes: 0, severity: 'likely', reasons: [], actions, needsOwnId: true, evidence: {}, ...more });
  const approve = (...findings) => {
    nodeFs.writeFileSync(path.join(runDir(env, run.id), 'findings.json'), JSON.stringify({ findings }));
    return approvePlan({ env, sessionId: 's1', selectors: findings.map((f) => f.id), now: NOW });
  };
  const go = async (...findings) => {
    approve(...findings);
    return act({ env, sessionId: 's1', ctx });
  };
  const logged = () => nodeFs.readFileSync(path.join(runDir(env, run.id), 'actions.jsonl'), 'utf8').trim().split('\n').map((l) => JSON.parse(l));
  const restore = (...ids) => restoreRun({ runId: run.id, ids, ctx });
  return { env, run, ctx, finding, approve, go, logged, restore, records: () => readRecords(env, run.id) };
}

const reason = (r) => r.skipped.map((s) => s.reason).join(' | ');

test('X1: the default test context throws for every way to change the machine', async (t) => {
  const { ctx } = setup(t, 'win32');
  assert.notEqual(ctx.exec, exec);
  await assert.rejects(ctx.exec.run('taskkill', ['/PID', '99']), /unexpected call/);
  await assert.rejects(ctx.exec.ps('x'), /unexpected call/);
  await assert.rejects(ctx.exec.start('C:\\a.exe', '/S'), /unexpected call/);
  assert.throws(() => ctx.kill(99, 'SIGTERM'), /may not use/);
  assert.throws(() => ctx.wait(1), /may not use/);
});

// ---------------------------------------------------------------- stop-process

// Processes that answer like the OS. `onSignal(pid, force)` may change `procs`.
function processes(platform, procs, { onSignal = (m, pid) => { m.procs = m.procs.filter((p) => p.pid !== pid); }, signer } = {}) {
  const m = { procs, signals: [], waits: [], lists: 0, events: [] };
  const signal = (pid, force) => {
    m.signals.push([pid, force]);
    m.events.push(force ? 'force' : 'ask');
    onSignal(m, pid, force);
  };
  m.exec = fakeExec((cmd, args, opts) => {
    if (opts.input === PROCESS_SCRIPT) {
      m.lists++;
      m.events.push('list');
      // m.hidden: ids the list leaves out, with a row that cannot be read in their place
      const hidden = m.hidden || [];
      const rows = m.procs.filter((p) => !hidden.includes(p.pid)).map((p) => ({ ProcessId: p.pid, ParentProcessId: p.ppid || 0, Name: p.name || path.win32.basename(p.path || 'x.exe'), ExecutablePath: p.path, CommandLine: p.line || `"${p.path}"`, CreationDate: p.at || STARTED }));
      return { stdout: JSON.stringify([...rows, ...hidden.map(() => ({ junk: true }))]) };
    }
    if (cmd === `${SYS}taskkill.exe`) {
      assert.ok(!args.includes('/T'), 'children are not stopped');
      signal(Number(args[1]), args.includes('/F'));
      return { code: args.includes('/F') ? 0 : 1 };
    }
    if (cmd === 'powershell.exe' && args.length === 4) return { stdout: JSON.stringify([signer ? { i: 0, s: 'Valid', cert: true, subject: `CN=${signer}`, issuer: 'CN=x' } : { i: 0, s: 'NotSigned', cert: false }]) };
    throw new Error(`unexpected: ${cmd} ${args.join(' ').slice(0, 80)}`);
  });
  // signal 0 only asks whether there is such a process
  const probe = (pid) => { if (!m.procs.some((p) => p.pid === pid)) throw Object.assign(new Error('none'), { code: 'ESRCH' }); };
  m.ctx = { exec: m.exec, wait: async (ms) => { m.waits.push(ms); m.events.push('wait'); if (m.onWait) m.onWait(); }, kill: (pid, s) => (s === 0 ? probe(pid) : signal(pid, s === 'SIGKILL')), selfPid: 500 };
  return m;
}
const SELF = [{ pid: 500, ppid: 400, path: 'C:\\node\\node.exe', at: '2026-06-15T07:03:00.000Z' }, { pid: 400, ppid: 300, path: 'C:\\apps\\agent.exe', at: '2026-06-15T07:02:00.000Z' }, { pid: 300, ppid: 0, path: 'C:\\apps\\term.exe', at: '2026-06-15T07:01:00.000Z' }];
const stopOf = (file, procs, more) => ({ type: 'stop-process', reversible: false, path: file, pid: procs[0].pid, startedAt: procs[0].at || STARTED, processes: procs.map((p) => ({ pid: p.pid, startedAt: p.at || STARTED, ...(more ? { path: p.path } : {}) })), ...more });
const stopWorld = (t, procs, o = {}) => {
  const m = processes('win32', [...SELF, ...procs], o);
  const s = setup(t, 'win32', { ...m.ctx, ...o.ctx });
  return { m, s, stop: (file, listed, more) => s.go(s.finding('f1', [file], [stopOf(file, listed, more)], { kind: 'suspicious-process' })) };
};

test('stop-process: every listed process is asked, then forced if it stays, and is read again before each signal', async (t) => {
  const a = { pid: 1001, path: EVIL };
  const b = { pid: 1002, path: EVIL };
  const other = { pid: 1003, path: EVIL };
  const { m, stop } = stopWorld(t, [a, b, other], { onSignal: (x, pid, force) => { if (force || pid === 1001) x.procs = x.procs.filter((p) => p.pid !== pid); } });
  const r = await stop(EVIL, [a, b]);
  assert.deepEqual([r.done, r.skipped, r.freedBytes], [['f1'], [], 0]);
  assert.deepEqual(m.signals, [[1001, false], [1002, false], [1002, true]]);
  assert.deepEqual(m.events, ['list', 'ask', 'list', 'ask', 'wait', 'list', 'list', 'force', 'wait', 'list']);
  assert.equal(m.waits[0], 5000);
  assert.match(renderActSummary(r), /stopped 2 of 2 processes \(1 by force\)/);
  assert.ok(m.procs.some((p) => p.pid === 1003), 'a process that was not listed is left alone');
});

test('stop-process works for a program in Program Files, which no file action may touch', async (t) => {
  const file = 'C:\\Program Files\\Invented\\a.exe';
  const p = { pid: 1001, path: file };
  const { m, s, stop } = stopWorld(t, [p]);
  assert.deepEqual((await stop(file, [p])).done, ['f1']);
  assert.equal(m.signals.length, 1);
  s.ctx.fs = diskFs({ [file]: 'x' });
  const moved = await s.go(s.finding('f2', [file], [{ type: 'quarantine-file', reversible: true, path: file }]));
  assert.match(reason(moved), /^protected: Program Files/);
  assert.ok(s.ctx.fs.existsSync(file));
});

test('stop-process: a reused id is refused before the first signal', async (t) => {
  const p = { pid: 1001, path: EVIL };
  for (const now of [{ ...p, path: 'C:\\apps\\other.exe' }, { ...p, at: LATER }]) {
    const { m, stop } = stopWorld(t, [now]);
    assert.match(reason(await stop(EVIL, [p])), /^pid-reused: /);
    assert.deepEqual(m.signals, []);
  }
  const { m, stop } = stopWorld(t, []);
  assert.equal(reason(await stop(EVIL, [p])), 'gone');
  assert.deepEqual(m.signals, []);
});

test('stop-process: an id reused during the wait is never forced', async (t) => {
  const p = { pid: 1001, path: EVIL };
  const { m, stop } = stopWorld(t, [p], { onSignal: () => {} });
  m.onWait = () => { m.procs = [...SELF, { pid: 1001, path: 'C:\\apps\\other.exe', at: LATER }]; };
  assert.deepEqual((await stop(EVIL, [p])).done, ['f1']); // the approved one has ended
  assert.deepEqual(m.signals, [[1001, false]]);
  // the same program started again under the same id is still another process
  const again = stopWorld(t, [p], { onSignal: () => {} });
  again.m.onWait = () => { again.m.procs = [...SELF, { ...p, at: LATER }]; };
  assert.deepEqual((await again.stop(EVIL, [p])).done, ['f1']);
  assert.equal(again.m.signals.length, 1);
  // same id and time but another program, or one that cannot be read: not forced and not called stopped
  for (const file of ['C:\\apps\\other.exe', null]) {
    const odd = stopWorld(t, [p], { onSignal: () => {} });
    odd.m.onWait = () => { odd.m.procs = [...SELF, { ...p, name: 'x9svc.exe', path: file }]; };
    const r = await odd.stop(EVIL, [p]);
    assert.deepEqual(r.done, []);
    assert.equal(odd.m.signals.length, 1);
  }
});

test('stop-process: the system, its first processes, pc-care and what runs it are refused', async (t) => {
  for (const pid of [0, 1, 4, -1, 1.5]) {
    const p = { pid, path: EVIL };
    const { m, stop } = stopWorld(t, [p]);
    assert.match(reason(await stop(EVIL, [p])), /^system-process/, String(pid));
    assert.deepEqual(m.signals, []);
  }
  for (const own of SELF) {
    const { m, stop } = stopWorld(t, []);
    assert.match(reason(await stop(own.path, [own])), /^own-process/, String(own.pid));
    assert.deepEqual(m.signals, []);
  }
  const p = { pid: 1001, path: `${SYS}lsass.exe` };
  const sys = stopWorld(t, [p]);
  assert.match(reason(await sys.stop(p.path, [p])), /^system-process/);
  const vendor = { pid: 1001, path: 'C:\\Program Files\\Invented\\ms.exe' };
  const signed = stopWorld(t, [vendor], { signer: 'Microsoft Corporation' });
  assert.match(reason(await signed.stop(vendor.path, [vendor])), /^system-process/);
  assert.deepEqual([...sys.m.signals, ...signed.m.signals], []);
  // without pc-care's own row the list is not one to go by
  const blind = stopWorld(t, [{ pid: 1001, path: EVIL }]);
  blind.m.procs = blind.m.procs.filter((x) => x.pid !== 500);
  assert.match(reason(await blind.stop(EVIL, [{ pid: 1001, path: EVIL }])), /^not-checked/);
});

test('stop-process: a process without a path is refused, approved or present', async (t) => {
  const p = { pid: 1001, path: EVIL };
  const now = stopWorld(t, [{ ...p, name: 'x9svc.exe', path: null }]);
  assert.match(reason(await now.stop(EVIL, [p])), /^not-checked/);
  const vbs = H('AppData\\Roaming\\w.vbs');
  const host = { pid: 1001, path: `${SYS}wscript.exe`, line: `wscript "${vbs}"` };
  const then = stopWorld(t, [host]);
  const action = stopOf(vbs, [host], { scriptHost: true });
  delete action.processes[0].path;
  assert.match(reason(await then.s.go(then.s.finding('f1', [vbs], [action]))), /^not-checked/);
  assert.deepEqual([...now.m.signals, ...then.m.signals], []);
});

test('X12: a system script host is stopped only while it runs the script of the finding', async (t) => {
  const vbs = H('AppData\\Roaming\\w.vbs');
  const host = { pid: 1001, path: `${SYS}wscript.exe`, line: `"${SYS}wscript.exe" "${vbs}"` };
  const ok = stopWorld(t, [host], { onSignal: (m, pid, force) => { if (force) m.procs = SELF; } });
  assert.deepEqual((await ok.stop(vbs, [host], { scriptHost: true })).done, ['f1']);
  assert.equal(ok.m.signals.length, 2);
  const refused = async (now, more = { scriptHost: true }, approved = host) => {
    const w = stopWorld(t, [now]);
    const r = await w.stop(vbs, [approved], more);
    assert.deepEqual([r.done, w.m.signals], [[], []], JSON.stringify(now));
    return reason(r);
  };
  assert.match(await refused({ ...host, line: `wscript "${H('AppData\\Roaming\\other.vbs')}"` }), /^pid-reused/);
  assert.match(await refused({ ...host, line: `wscript C:\\x.vbs "${vbs}"` }), /^pid-reused/);
  assert.match(await refused({ ...host, at: LATER }), /^pid-reused/);
  assert.match(await refused({ ...host, path: `${SYS}cscript.exe` }), /^pid-reused/);
  // the flag is what allows it, and only for a script host
  assert.match(await refused(host, {}), /^pid-reused/);
  const loader = { ...host, path: `${SYS}rundll32.exe`, line: `rundll32 "${vbs}",Run` };
  assert.match(await refused(loader, { scriptHost: true }, loader), /^pid-reused/);
  // the script changed during the wait: not forced
  const w = stopWorld(t, [host], { onSignal: () => {} });
  w.m.onWait = () => { w.m.procs = [...SELF, { ...host, line: 'wscript C:\\x.vbs' }]; };
  await w.stop(vbs, [host], { scriptHost: true });
  assert.equal(w.m.signals.length, 1);
});

test('stop-process: one that stays is said, with the command for an administrator', async (t) => {
  const p = { pid: 1001, path: EVIL };
  const { stop } = stopWorld(t, [p], { onSignal: () => {} });
  assert.match(reason(await stop(EVIL, [p])), /^needs-admin: .*:\n& '.*System32\\taskkill\.exe' \/PID 1001 \/F$/);
  const admin = stopWorld(t, [p], { onSignal: () => {}, ctx: { isAdmin: true } });
  assert.match(reason(await admin.stop(EVIL, [p])), /^still-running/);
});

test('stop-process on macOS and Linux: signals, a second of slack on Linux only, EPERM gives the sudo command', async (t) => {
  const at = new Date(2026, 5, 15, 8, 0, 0);
  const row = (pid, ppid, sec, args) => `${pid} ${ppid} alice Mon Jun 15 08:00:0${sec} 2026 ${args}`;
  const run = async (platform, sec, kill) => {
    const signals = [];
    let live = true;
    const file = platform === 'linux' ? '/home/alice/.x/a' : '/opt/x/a';
    const ps = fakeExec((cmd, args) => {
      if (cmd === 'ps' && args.includes('pid=,comm=')) return { stdout: `500 node\n${live ? '1001 a\n' : ''}` };
      if (cmd === 'ps') return { stdout: `${row(500, 1, 0, 'node')}\n${live ? row(1001, 1, sec, file) : ''}\n` };
      if (cmd === 'lsof') return { stdout: `p500\nn/usr/local/bin/node\np1001\nn${file}\n` };
      if (cmd === 'codesign') return { code: 1, stderr: 'code object is not signed at all' };
      if (cmd === 'dpkg') return { code: 1 };
      throw new Error(`unexpected: ${cmd}`);
    });
    const disk = diskFs({ [file]: 'x' });
    disk.promises.readlink = async (p) => (p === '/proc/1001/exe' ? file : '/usr/bin/node');
    const s = setup(t, platform, {
      exec: ps, fs: disk, selfPid: 500, wait: async () => {},
      kill: (pid, sig) => { if (sig === 0) return; signals.push([pid, sig]); if (kill) kill(); if (sig === 'SIGKILL') live = false; },
    });
    const r = await s.go(s.finding('f1', [file], [stopOf(file, [{ pid: 1001, path: file, at: at.toISOString() }])]));
    return { r, signals };
  };
  for (const platform of ['darwin', 'linux']) {
    const { r, signals } = await run(platform, 0);
    assert.deepEqual([r.done, signals], [['f1'], [[1001, 'SIGTERM'], [1001, 'SIGKILL']]], `${platform} ${reason(r)}`);
  }
  assert.deepEqual((await run('linux', 1)).r.done, ['f1']);
  assert.match(reason((await run('linux', 2)).r), /^pid-reused/);
  assert.match(reason((await run('darwin', 1)).r), /^pid-reused/);
  const denied = await run('linux', 0, () => { throw Object.assign(new Error('no'), { code: 'EPERM' }); });
  assert.match(reason(denied.r), /^needs-admin: .*:\nsudo kill 1001$/);
});

// ---------------------------------------------------------------- disable-autostart, win32

// An invented Windows: its lists, and the tools that change them. `fail` maps a tool to an exit code.
function windows({ runKeys = [], approved = [], startup = [], tasks = [], services = [], errors = [], netDrives = [], signer, fail = {} } = {}) {
  const m = { runKeys, approved, startup, tasks, services, changes: [], before: null, fail, signer, errors };
  // m.ignored: the tools answer 0 and change nothing. m.blind: after a change the lists cannot be read.
  const filler = { name: 'Other', folder: '\\', state: 'Ready', execute: 'C:\\apps\\o.exe', args: '' };
  const change = (what) => {
    if (m.before) m.before();
    m.changes.push(what);
  };
  m.exec = fakeExec((cmd, args, opts) => {
    if (opts.input === PERSISTENCE_SCRIPT) {
      if (m.blind && m.changes.length) return { code: 1 };
      return { stdout: JSON.stringify({ runKeys: m.runKeys, approved: m.approved, startup: m.startup, tasks: [filler, ...m.tasks], classes: [], services: [{ name: 'OtherSvc', path: 'C:\\apps\\s.exe', start: 'Auto', delayed: false }, ...m.services], netDrives, errors: m.errors }) };
    }
    if (opts.input && opts.input.includes('StartupApproved') === false && opts.input.includes('Read-Approved')) {
      const d = JSON.parse(Buffer.from(/FromBase64String\('([A-Za-z0-9+/=]+)'\)/.exec(opts.input)[1], 'base64').toString('utf8'));
      const key = `${d.hive}\\${d.key.split('\\').pop()}`;
      const at = m.approved.findIndex((a) => a.key === key && a.name === d.name);
      if (m.fail.reg) return { stdout: JSON.stringify({ result: m.fail.reg }) };
      if ((at < 0 ? '' : m.approved[at].data) !== d.expect) return { stdout: '{"result":"changed"}' };
      change(['reg', key, d.name, d.data]);
      m.approved = [...m.approved.filter((_, i) => i !== at), ...(d.data ? [{ key, name: d.name, data: d.data }] : [])];
      return { stdout: '{"result":"ok"}' };
    }
    if (cmd === `${SYS}schtasks.exe` || cmd === `${SYS}sc.exe`) {
      const tool = path.win32.basename(cmd, '.exe');
      if (m.fail[tool]) return typeof m.fail[tool] === 'object' ? m.fail[tool] : { code: m.fail[tool] };
      change([tool, ...args]);
      if (m.ignored) return {};
      if (tool === 'schtasks') m.tasks = m.tasks.map((x) => (x.folder + x.name === args[2] ? { ...x, state: args[3] === '/DISABLE' ? 'Disabled' : 'Ready' } : x));
      else m.services = m.services.map((x) => (x.name === args[1] ? { ...x, start: { disabled: 'Disabled', auto: 'Auto', demand: 'Manual', 'delayed-auto': 'Auto' }[args[3]], delayed: args[3] === 'delayed-auto' } : x));
      return {};
    }
    if (cmd === 'powershell.exe' && args.length === 4) {
      const files = JSON.parse(Buffer.from(opts.input, 'base64').toString('utf8'));
      return { stdout: JSON.stringify(m.signer === 'broken' ? { errors: 1 } : files.map((f, i) => (m.signer ? { i, s: 'Valid', cert: true, subject: `CN=${m.signer}`, issuer: 'CN=x' } : { i, s: 'NotSigned' }))) };
    }
    throw new Error(`unexpected: ${cmd} ${args.join(' ').slice(0, 80)}`);
  });
  return m;
}

// Scans the invented machine and gives the action the scan would offer for the entry called `name`.
async function offered(ctx, name) {
  const entries = (await listPersistence({ ...ctx, isAdmin: false })).filter((e) => e.name === name);
  const [action] = disableAction(entries);
  return action;
}
async function autostart(t, m, name, over = {}) {
  const s = setup(t, 'win32', { exec: m.exec, fs: diskFs({ [EVIL]: 'x' }), ...over });
  const action = await offered(s.ctx, name);
  return { ...s, action, off: () => s.go(s.finding('f1', [EVIL], [action])) };
}
const runKey = (name = 'x9', value = EVIL, hive = 'HKCU') => ({ key: RUN_KEY(hive), name, value });

test('run key: switched off as Task Manager does, and restore puts back exactly what was there', async (t) => {
  for (const [was, back] of [[[], ''], [[{ key: 'HKCU\\Run', name: 'x9', data: ON }], ON]]) {
    const m = windows({ runKeys: [runKey()], approved: was });
    const s = await autostart(t, m, 'x9');
    let onDisk;
    m.before = () => { onDisk = onDisk || s.records(); };
    const r = await s.off();
    assert.deepEqual([r.done, r.skipped], [['f1'], []]);
    assert.deepEqual(m.changes, [['reg', 'HKCU\\Run', 'x9', OFF]]);
    assert.deepEqual([onDisk[0].state, onDisk[0].before.approved, s.records()[0].state], ['started', back || null, 'done'], 'written down before the change');
    assert.equal(s.logged()[0].reenable[0].approvedKey, 'HKCU\\Run');
    assert.match(renderActSummary(r), /switched off x9 \(run-key\)/);
    // named, and in a later session: the run is over
    assert.deepEqual((await s.restore()).held, ['f1']);
    assert.equal(m.changes.length, 1);
    const done = await s.restore('f1');
    assert.deepEqual([done.enabled, done.failed], [['x9 (run-key)'], []]);
    assert.deepEqual(m.changes[1], ['reg', 'HKCU\\Run', 'x9', back]);
    assert.deepEqual(m.approved, was);
    assert.equal(s.records()[0].state, 'restored');
    assert.deepEqual((await s.restore('f1')).failed, [{ id: 'f1', reason: 'not in quarantine' }]);
  }
});

test('the registry script itself, in PowerShell, with an object in memory for the registry', { skip: process.platform !== 'win32' }, async () => {
  const name = "a'\"&%$(x)` \u2019\u00e9";
  const run = async (was, change) => {
    const real = approvedScript({ approvedKey: 'HKCU\\Run', name, ...change });
    const script = real.replace(/\[Microsoft\.Win32\.Registry\]::(LocalMachine|CurrentUser)/g, '$memory')
      .replace("$result = 'failed'", [
        "$result = 'failed'",
        // on one line, as PowerShell reads each line of its input on its own
        ['class MemKey { [hashtable]$v = @{}; [object] GetValue([string]$n) { return $this.v[$n] } [void] SetValue([string]$n, [object]$d, [object]$k) { $this.v[$n] = $d } [void] DeleteValue([string]$n, [bool]$t) { $this.v.Remove($n) } }',
          'class MemHive { [MemKey]$k; [object] OpenSubKey([string]$p) { return $this.k } [object] CreateSubKey([string]$p) { if (-not $this.k) { $this.k = [MemKey]::new() }; return $this.k } }',
          '$memory = [MemHive]::new()'].join('; '),
        ...(was ? [`$start = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${Buffer.from(name).toString('base64')}'))`, `$memory.CreateSubKey('x').SetValue($start, [Convert]::FromBase64String('${was}'), $null)`] : []),
      ].join('\n'))
      .replace('@{ result = $result }', '@{ result = $result; now = (Read-Approved $memory.k) }');
    assert.ok(!/Win32\.Registry\]/.test(script), 'the real registry is not reached');
    const r = await exec.ps(script, { timeoutMs: 60000 });
    return JSON.parse(r.stdout.slice(r.stdout.indexOf('{')));
  };
  assert.deepEqual(await run('', { expect: '', data: OFF }), { result: 'ok', now: OFF });
  assert.deepEqual(await run(ON, { expect: ON, data: OFF }), { result: 'ok', now: OFF });
  assert.deepEqual(await run(OFF, { expect: OFF, data: '' }), { result: 'ok', now: '' });
  assert.deepEqual(await run(ON, { expect: OFF, data: '' }), { result: 'changed', now: ON });
});

test('names with quotes and shell characters reach the registry script as data only', async (t) => {
  const name = "a'\"&%$(calc)` -x /y \u2019; exit";
  const m = windows({ runKeys: [runKey(name)] });
  const s = await autostart(t, m, name);
  assert.deepEqual((await s.off()).done, ['f1']);
  assert.equal(m.changes[0][2], name);
  const script = approvedScript({ approvedKey: 'HKCU\\Run', name, expect: '', data: OFF });
  assert.ok(!script.includes('calc'));
  assert.throws(() => approvedScript({ approvedKey: 'HKCU\\Other', name, expect: '', data: OFF }));
});

test('X5, X10: an entry that changed, went, is off, or whose state is unknown is left alone', async (t) => {
  const attempt = async (alter, first = {}) => {
    const m = windows({ runKeys: [runKey()], ...first });
    const s = await autostart(t, m, 'x9');
    alter(m);
    const r = await s.off();
    assert.deepEqual([r.done, m.changes, s.records()], [[], [], []]);
    return reason(r);
  };
  assert.match(await attempt((m) => { m.runKeys = [runKey('x9', `${EVIL} -other`)]; }), /^changed/);
  assert.match(await attempt((m) => { m.runKeys = [runKey('x9', 'C:\\apps\\good.exe')]; }), /^changed/);
  assert.match(await attempt((m) => { m.runKeys = [runKey('x9', 'app.exe --token two')]; }, { runKeys: [runKey('x9', 'app.exe --token one')] }), /^changed/, 'masked parts count too');
  assert.match(await attempt((m) => { m.runKeys = []; }), /^gone/);
  assert.match(await attempt((m) => { m.approved = [{ key: 'HKCU\\Run', name: 'x9', data: OFF }]; }), /^already-off/);
  assert.match(await attempt((m) => { m.errors = ['StartupApproved (enabled state)']; }), /^state-unknown/);
  // an entry kept without its fingerprint cannot be compared
  const m = windows({ runKeys: [runKey()] });
  const s = await autostart(t, m, 'x9');
  delete s.action.entries[0].fingerprint;
  assert.match(reason(await s.off()), /^changed/);
});

test('a second action added to a task is a change', async (t) => {
  const one = { name: 'T', folder: '\\', state: 'Ready', execute: EVIL, args: '' };
  const m = windows({ tasks: [one] });
  const s = await autostart(t, m, 'T');
  m.tasks = [one, { ...one, execute: 'C:\\apps\\more.exe' }];
  assert.match(reason(await s.off()), /^changed/);
});

test('X5: the system\'s own entries are refused, by the file they load and not only by their program', async (t) => {
  const task = (execute, args = '') => ({ tasks: [{ name: 'T', folder: '\\', state: 'Ready', execute, args }] });
  const off = async (world, over) => {
    const m = windows(world);
    const s = await autostart(t, m, world.runKeys ? 'x9' : world.services ? 'Svc' : 'T', over);
    const r = await s.off();
    return [r.done.length === 1 && m.changes.length === 1, reason(r)];
  };
  const refused = async (...a) => {
    const [done, why] = await off(...a);
    assert.equal(done, false);
    assert.match(why, /^system-entry/);
  };
  const dll = H('AppData\\Local\\e.dll');
  await refused(task(`${SYS}defrag.exe`, '-c'));
  await refused(task(`${SYS}defrag.exe`, `-c ${EVIL}`));
  await refused(task(`${SYS}rundll32.exe`, `${SYS}fine.dll,Run`));
  await refused({ ...task(EVIL), signer: 'Microsoft Corporation' });
  await refused({ services: [{ name: 'Svc', path: `${SYS}svchost.exe -k netsvcs`, serviceDll: `${SYS}a.dll`, start: 'Auto', delayed: false }] }, { isAdmin: true });
  assert.equal((await off(task(`${SYS}rundll32.exe`, `${dll},Run`)))[0], true);
  assert.equal((await off(task(`${SYS}cmd.exe`, `/c start ${EVIL}`)))[0], true);
  assert.equal((await off({ services: [{ name: 'Svc', path: `${SYS}svchost.exe -k netsvcs`, serviceDll: dll, start: 'Auto', delayed: false }] }, { isAdmin: true }))[0], true);
  // a check that did not run is no answer
  const [done, why] = await off({ ...task(EVIL), signer: 'broken' });
  assert.equal(done, false);
  assert.match(why, /^not-checked/);
  // a program that is gone has nobody's signature, and its entry can go
  assert.equal((await off({ ...task(H('gone.exe')), signer: 'broken' }))[0], true);
});

test('disable-autostart works for a program in Program Files', async (t) => {
  const file = 'C:\\Program Files\\Invented\\a.exe';
  const m = windows({ runKeys: [runKey('x9', `"${file}"`)] });
  const s = setup(t, 'win32', { exec: m.exec, fs: diskFs({ [file]: 'x' }) });
  const r = await s.go(s.finding('f1', [file], [await offered(s.ctx, 'x9')]));
  assert.deepEqual([r.done, m.changes.length], [['f1'], 1]);
});

test('scheduled task: /DISABLE by its full name, restore /ENABLE, and only then', async (t) => {
  const m = windows({ tasks: [{ name: "Up & date's %x%", folder: '\\Invented\\', state: 'Ready', execute: EVIL, args: '' }] });
  const s = await autostart(t, m, "Up & date's %x%");
  assert.deepEqual((await s.off()).done, ['f1']);
  assert.deepEqual(m.changes, [['schtasks', '/Change', '/TN', "\\Invented\\Up & date's %x%", '/DISABLE']]);
  const r = await s.restore('f1');
  assert.equal(r.enabled.length, 1);
  assert.equal(m.changes[1][4], '/ENABLE');
  // switched on by hand meanwhile: nothing to do
  const again = await autostart(t, m, "Up & date's %x%");
  await again.off();
  m.tasks[0].state = 'Ready';
  const n = m.changes.length;
  assert.match((await again.restore('f1')).notes[0], /on already/);
  assert.equal(m.changes.length, n);
});

test('a restore never switches on an entry that runs something else now', async (t) => {
  const m = windows({ tasks: [{ name: 'T', folder: '\\', state: 'Ready', execute: EVIL, args: '' }] });
  const s = await autostart(t, m, 'T');
  await s.off();
  m.tasks[0].execute = 'C:\\apps\\other.exe';
  const r = await s.restore('f1');
  assert.match(r.failed[0].reason, /runs something else/);
  assert.equal(m.changes.length, 1);
  assert.equal(s.records()[0].state, 'done', 'it can be tried again');
  m.tasks = [];
  assert.match((await s.restore('f1')).failed[0].reason, /not there/);
});

test('a setting that something else changed since is not overwritten by restore', async (t) => {
  const m = windows({ runKeys: [runKey()] });
  const s = await autostart(t, m, 'x9');
  await s.off();
  const theirs = Buffer.from([3, 0, 0, 0, 7, 7, 7, 7, 7, 7, 7, 7]).toString('base64');
  m.approved = [{ key: 'HKCU\\Run', name: 'x9', data: theirs }];
  assert.match((await s.restore('f1')).failed[0].reason, /changed by something else/);
  assert.equal(m.approved[0].data, theirs);
});

test('service: the start type comes back, delayed start included; boot services are refused', async (t) => {
  for (const [start, delayed, back] of [['Auto', true, 'delayed-auto'], ['Auto', false, 'auto'], ['Manual', false, 'demand']]) {
    const m = windows({ services: [{ name: 'Svc', path: EVIL, start, delayed }] });
    const s = await autostart(t, m, 'Svc', { isAdmin: true });
    assert.deepEqual((await s.off()).done, ['f1']);
    assert.deepEqual(m.changes[0], ['sc', 'config', 'Svc', 'start=', 'disabled']);
    assert.deepEqual((await s.restore('f1')).failed, []);
    assert.deepEqual(m.changes[1], ['sc', 'config', 'Svc', 'start=', back]);
    assert.deepEqual([m.services[0].start, m.services[0].delayed], [start, delayed]);
  }
  const boot = windows({ services: [{ name: 'Svc', path: EVIL, start: 'Boot', delayed: false }] });
  assert.match(reason(await (await autostart(t, boot, 'Svc', { isAdmin: true })).off()), /^system-entry/);
  const odd = windows({ services: [{ name: '\\\\host', path: EVIL, start: 'Auto', delayed: false }] });
  assert.match(reason(await (await autostart(t, odd, '\\\\host', { isAdmin: true })).off()), /^unsafe-name/);
  assert.deepEqual([...boot.changes, ...odd.changes], []);
});

test('X8: without administrator rights the exact command is given and nothing changes', async (t) => {
  const svc = windows({ services: [{ name: "My 'Svc'", path: EVIL, start: 'Auto', delayed: false }] });
  assert.match(reason(await (await autostart(t, svc, "My 'Svc'")).off()), /^needs-admin: .*:\nsc\.exe config 'My ''Svc''' start= disabled$/);
  const all = windows({ runKeys: [runKey("it's", EVIL, 'HKLM')] });
  const why = reason(await (await autostart(t, all, "it's")).off());
  assert.match(why, /^needs-admin: .*:\n.*LocalMachine\.CreateSubKey\('Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run'\)\.SetValue\('it''s', \[byte\[\]\]\(3,0,0,0,0,0,0,0,0,0,0,0\), 'Binary'\)/);
  const common = windows({ startup: [{ folder: 'C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Startup', scope: 'common', file: 'a.lnk', target: EVIL, args: '' }] });
  assert.match(reason(await (await autostart(t, common, 'a.lnk')).off()), /^needs-admin: .*:\n.*StartupApproved\\StartupFolder/);
  const task = windows({ tasks: [{ name: 'T', folder: '\\', state: 'Ready', execute: EVIL, args: '' }], fail: { schtasks: 1 } });
  const s = await autostart(t, task, 'T');
  assert.match(reason(await s.off()), /^needs-admin: .*:\nschtasks\.exe \/Change \/TN '\\T' \/DISABLE$/);
  assert.deepEqual([...svc.changes, ...all.changes, ...common.changes, ...task.changes], []);
});

test('X4: a failed change is on record as failed, one that may have happened can still be restored', async (t) => {
  const m = windows({ services: [{ name: 'Svc', path: EVIL, start: 'Auto', delayed: false }], fail: { sc: 5 } });
  const s = await autostart(t, m, 'Svc', { isAdmin: true });
  assert.match(reason(await s.off()), /^native-failed/);
  assert.deepEqual([s.records()[0].state, /exit code 5/.test(s.records()[0].error)], ['failed', true]);
  assert.match((await s.restore('f1')).failed[0].reason, /not in quarantine/);
  const slow = windows({ services: [{ name: 'Svc', path: EVIL, start: 'Auto', delayed: false }], fail: { sc: { code: -1, timedOut: true } } });
  const u = await autostart(t, slow, 'Svc', { isAdmin: true });
  assert.match(reason(await u.off()), /^timeout/);
  assert.equal(u.records()[0].state, 'started');
  slow.fail = {};
  slow.services[0].start = 'Disabled'; // it did happen
  assert.equal((await u.restore('f1')).enabled.length, 1);
  assert.equal(slow.services[0].start, 'Auto');
  // no record, no change
  const blocked = windows({ runKeys: [runKey()] });
  const b = await autostart(t, blocked, 'x9');
  b.approve(b.finding('f1', [EVIL], [b.action]));
  nodeFs.writeFileSync(path.join(runDir(b.env, b.run.id), 'switched-off.json'), 'junk');
  assert.match(reason(await act({ env: b.env, sessionId: 's1', ctx: b.ctx })), /^no-record/);
  assert.deepEqual(blocked.changes, []);
});

test('startup folder: the shortcut goes to quarantine and comes back only by its id', async (t) => {
  const lnk = `${STARTUP}\\go.lnk`;
  const m = windows({ startup: [{ folder: STARTUP, scope: 'user', file: 'go.lnk', target: EVIL, args: '' }] });
  const s = await autostart(t, m, 'go.lnk', { fs: diskFs({ [EVIL]: 'x', [lnk]: 'link' }) });
  assert.deepEqual((await s.off()).done, ['f1']);
  assert.equal(s.ctx.fs.existsSync(lnk), false);
  assert.deepEqual((await s.restore()).held, ['f1']);
  assert.equal(s.ctx.fs.existsSync(lnk), false);
  const r = await s.restore('f1');
  assert.deepEqual([r.restored, r.enabled, r.failed], [[lnk], ['go.lnk (startup-folder)'], []]);
  assert.equal(s.ctx.fs.readFileSync(lnk), 'link');
});

test('an entry that fails is reported beside the one that worked', async (t) => {
  const m = windows({ runKeys: [runKey('a'), runKey('b', EVIL, 'HKLM')] });
  const s = setup(t, 'win32', { exec: m.exec, fs: diskFs({ [EVIL]: 'x' }) });
  const entries = [...(await offered(s.ctx, 'a')).entries, ...(await offered(s.ctx, 'b')).entries];
  const r = await s.go(s.finding('f1', [EVIL], [{ type: 'disable-autostart', reversible: true, entries }]));
  assert.deepEqual([r.done, m.changes.length], [['f1'], 1]);
  assert.match(reason(r), /^partial: b \(run-key\): needs-admin/);
});

// ---------------------------------------------------------------- disable-autostart, macOS and Linux

const PLIST = '<plist version="1.0"><dict><key>Label</key><string>invalid.example.agent</string><key>ProgramArguments</key><array><string>/opt/x/a</string></array></dict></plist>';

// `loaded` is what `launchctl print` goes by; `sticky`: bootout answers 0 and the agent stays loaded.
// `answer`: what `print` says of an agent that is not loaded.
const NOT_LOADED = { code: 113, stderr: 'Could not find service "invalid.example.agent" in domain for user gui: 501' };
function mac({ loaded = true, sticky = false, dir, answer = NOT_LOADED } = {}) {
  const agents = dir || `${HOMES.darwin}/Library/LaunchAgents`;
  const file = `${agents}/a.plist`;
  const m = { file, calls: [], loaded };
  m.exec = fakeExec((cmd, args) => {
    if (cmd === 'plutil') return { stdout: m.plist || PLIST };
    if (cmd === 'launchctl' && args[0] === 'print-disabled') return { stdout: 'disabled services = {\n}\n' };
    if (cmd === 'crontab') return { code: 1, stderr: 'no crontab for x' };
    if (cmd === 'codesign') return { code: 1, stderr: 'code object is not signed at all' };
    if (cmd === 'launchctl' && args[0] === 'print') return m.unread ? { code: 1 } : m.loaded ? { stdout: 'state = running' } : answer;
    if (cmd === 'launchctl') {
      m.calls.push([...args, m.fs.existsSync(file)]);
      const was = m.loaded;
      m.loaded = args[0] === 'bootstrap' || sticky;
      return { code: args[0] === 'bootout' && !was ? 3 : 0 };
    }
    throw new Error(`unexpected: ${cmd}`);
  });
  m.fs = diskFs({ [file]: PLIST, '/opt/x/a': 'x' });
  return m;
}
async function macRun(t, m) {
  const s = setup(t, 'darwin', { exec: m.exec, fs: m.fs });
  const action = await offered(s.ctx, 'invalid.example.agent');
  return { s, r: await s.go(s.finding('f1', ['/opt/x/a'], [action])) };
}

test('launch agent: unloaded, then its file aside; restore moves it back and loads it only if it was loaded', async (t) => {
  for (const loaded of [true, false]) {
    const m = mac({ loaded });
    const { s, r } = await macRun(t, m);
    assert.deepEqual([r.done, r.skipped], [['f1'], []]);
    assert.equal(m.loaded, false);
    assert.equal(m.fs.existsSync(m.file), false);
    const back = await s.restore('f1');
    assert.deepEqual([back.restored, back.failed], [[m.file], []]);
    assert.deepEqual(m.calls.filter((c) => c[0] === 'bootstrap'), loaded ? [['bootstrap', 'gui/501', m.file, true]] : []);
  }
});

test('launch agent: when its file cannot be moved it is loaded again', async (t) => {
  const m = mac();
  m.fs.renameSync = () => { throw Object.assign(new Error('no'), { code: 'EACCES' }); };
  const { s, r } = await macRun(t, m);
  assert.deepEqual(r.done, []);
  assert.deepEqual(m.calls.map((c) => c[0]), ['bootout', 'bootstrap']);
  assert.equal(s.records()[0] ? s.records()[0].state : 'none', 'failed');
});

test('launch agents and daemons of the system need the user\'s own sudo', async (t) => {
  for (const [dir, want] of [['/Library/LaunchAgents', /sudo launchctl bootout gui\/501\/invalid\.example\.agent/], ['/Library/LaunchDaemons', /sudo launchctl disable system\/invalid\.example\.agent/]]) {
    const m = mac({ dir });
    const { r } = await macRun(t, m);
    assert.match(reason(r), /^needs-admin/);
    assert.match(reason(r), want);
    assert.deepEqual([m.calls, m.fs.existsSync(m.file)], [[], true]);
  }
});

// `linked`: the unit file is outside systemd's own folders, so disable makes the unit unknown until it is linked again.
// `global`: switched on for all users too, which a disable for one user does not change.
function units({ scope = 'user', state = 'active', linked = false, global = false } = {}) {
  const m = { calls: [], on: true, known: true, program: '/home/alice/.x/a', isEnabled: null, unreadable: false };
  const file = '/home/alice/units/evil.service';
  m.exec = fakeExec((cmd, args) => {
    if (cmd === 'dpkg') return { code: 1 };
    if (cmd !== 'systemctl') return { code: 1, error: 'ENOENT' };
    const mine = args.includes('--user') === (scope === 'user');
    if (args.includes('list-unit-files')) return { stdout: mine ? 'evil.service enabled\n' : 'other.service enabled\n' };
    if (args.includes('show')) {
      if (m.unreadable) return { code: 1 };
      if (!mine) return { stdout: '' };
      if (!m.known) return { stdout: 'Id=evil.service\nLoadState=not-found\nActiveState=inactive\n' };
      return { stdout: `Id=evil.service\nLoadState=loaded\nFragmentPath=${file}\n${state ? `ActiveState=${state}\n` : ''}${(m.execs || [m.program]).map((c) => `ExecStart={ path=${c.split(' ')[0]} ; argv[]=${c} ; ignore_errors=no }\n`).join('')}` };
    }
    if (args.includes('is-enabled')) {
      if (m.isEnabled) return m.isEnabled;
      return m.on || global ? { stdout: 'enabled\n' } : { code: 1, stdout: 'disabled\n' };
    }
    m.calls.push(args);
    if (args.includes('disable')) Object.assign(m, { on: false, known: !linked });
    if (args.includes('link')) m.known = true;
    if (args.includes('enable')) {
      if (!m.known && !args.includes(file)) return { code: 1 };
      Object.assign(m, { on: true, known: true });
    }
    return {};
  });
  m.fs = diskFs({ [file]: 'u', '/home/alice/.x/a': 'x' });
  m.file = file;
  return m;
}
const unitRun = async (t, m, over) => {
  const s = setup(t, 'linux', { exec: m.exec, fs: m.fs, ...over });
  const r = await s.go(s.finding('f1', ['/home/alice/.x/a'], [await offered(s.ctx, 'evil.service')]));
  return { s, r };
};

test('systemd user unit: disabled and stopped; restore starts it only if it was running', async (t) => {
  for (const [state, starts] of [['active', true], ['inactive', false]]) {
    const m = units({ state });
    const { s, r } = await unitRun(t, m);
    assert.deepEqual([r.done, r.skipped], [['f1'], []]);
    assert.deepEqual(m.calls, [['--user', 'disable', '--now', '--', 'evil.service']]);
    assert.deepEqual((await s.restore('f1')).failed, []);
    assert.deepEqual(m.calls.slice(1), [['--user', 'enable', '--', 'evil.service'], ...(starts ? [['--user', 'start', '--', 'evil.service']] : [])]);
  }
  const unknown = units({ state: '' });
  assert.match(reason((await unitRun(t, unknown)).r), /^state-unknown/);
  assert.deepEqual(unknown.calls, []);
  // a unit linked in from another folder is made known again by its file
  const linked = units({ state: 'inactive', linked: true });
  const { s } = await unitRun(t, linked);
  assert.deepEqual((await s.restore('f1')).failed, []);
  assert.deepEqual([linked.on, linked.calls.some((c) => c.includes(linked.file))], [true, true]);
});

test('systemd system unit: the sudo command for the user, even for root', async (t) => {
  for (const isAdmin of [false, true]) {
    const m = units({ scope: 'system' });
    const { r } = await unitRun(t, m, { isAdmin });
    assert.match(reason(r), /^needs-admin: .*:\nsudo systemctl disable --now evil\.service$/);
    assert.deepEqual(m.calls, []);
  }
});

// ---------------------------------------------------------------- quarantine-file

const sealAction = (file) => ({ type: 'quarantine-file', reversible: true, path: file });

test('quarantine-file: nothing runnable stays, the name and permissions come back, and only by id', async (t) => {
  for (const platform of ['win32', 'linux']) {
    const file = platform === 'win32' ? EVIL : '/home/alice/.x/a';
    const s = setup(t, platform, { fs: diskFs({ [file]: 'payload' }, { mode: 0o4755 }) });
    const r = await s.go(s.finding('f1', [file], [sealAction(file)]));
    assert.deepEqual([r.done, r.heldBytes, r.freedBytes], [['f1'], 7, 0], reason(r));
    assert.equal(s.ctx.fs.existsSync(file), false);
    const [stored, node] = [...s.ctx.fs.nodes].find(([k]) => k.endsWith('.quarantined'));
    assert.match(stored, /(x9svc\.exe|\/a)\.quarantined$/);
    assert.equal(node.mode, platform === 'win32' ? 0o4755 : 0);
    assert.match(renderActSummary(r), /keeps running/);
    const all = await s.restore();
    assert.deepEqual([all.held, all.restored], [['f1'], []]);
    assert.equal(s.ctx.fs.existsSync(file), false);
    const back = await s.restore('f1');
    assert.deepEqual([back.restored, back.failed], [[file], []]);
    assert.equal(s.ctx.fs.lstatSync(file).mode, 0o4755);
    assert.equal(s.ctx.fs.readFileSync(file), 'payload');
  }
});

test('quarantine-file without a place to move to: the file stays, and deleting it is not offered', async (t) => {
  const s = setup(t, 'win32', { fs: { ...diskFs({ [EVIL]: 'x' }), mkdirSync: () => { throw Object.assign(new Error('denied'), { code: 'EACCES' }); } } });
  const f = s.finding('f1', [EVIL], [sealAction(EVIL)]);
  const r = await s.go(f);
  assert.equal(reason(r), 'no-quarantine');
  assert.doesNotMatch(renderActSummary(r), /delete/);
  assert.throws(() => approvePlan({ env: s.env, sessionId: 's1', selectors: ['f1@delete-permanent'], now: NOW }));
});

test('quarantine-file refuses protected places, folders and links', async (t) => {
  const link = '/home/alice/.x/l';
  const s = setup(t, 'linux', { fs: diskFs({ '/usr/bin/a': 'x', '/home/alice/.x/d/f': 'x', [link]: { link: '/usr/bin/a' } }) });
  const why = async (p) => reason(await s.go(s.finding('f1', [p], [sealAction(p)])));
  assert.match(await why('/usr/bin/a'), /^protected/);
  assert.match(await why('/home/alice/.x/d'), /^not-a-file/);
  assert.match(await why(link), /^not-a-file/);
  assert.ok(['/usr/bin/a', '/home/alice/.x/d/f', link].every((p) => s.ctx.fs.existsSync(p)));
});

test('quarantine-file on a real disk leaves no file at its path', async (t) => {
  const work = nodeFs.realpathSync.native(nodeFs.mkdtempSync(path.join(os.tmpdir(), 'pcc-seal-')));
  t.after(() => nodeFs.rmSync(work, { recursive: true, force: true }));
  const file = path.join(work, 'a.exe');
  nodeFs.writeFileSync(file, 'x', { mode: 0o750 });
  const { mode } = nodeFs.statSync(file);
  const { quarantineItem, restore } = require('../lib/quarantine');
  const ctx = { env: { PC_CARE_HOME: tmpHome(t) }, platform: process.platform, home: path.join(work, 'h', 'home'), now: NOW, fs: nodeFs, volumeRoot: work };
  const RUN = '20260101-000000-aaaa';
  const { stored } = quarantineItem({ src: file, runId: RUN, findingId: 'f1', ctx, security: true, seal: true });
  assert.equal(nodeFs.existsSync(file), false);
  assert.match(stored, /a\.exe\.quarantined$/);
  assert.deepEqual(restore({ runId: RUN, ctx }).held, ['f1']);
  assert.deepEqual(restore({ runId: RUN, ids: ['f1'], ctx }).restored, [file]);
  assert.equal(nodeFs.statSync(file).mode, mode);
});

// ---------------------------------------------------------------- uninstall

const GUID = '{11111111-2222-3333-4444-555555555555}';
const un = (more) => ({ type: 'uninstall', reversible: false, name: 'Invented', ...more });
async function uninstall(t, action, { platform = 'win32', file = 'C:\\Program Files\\Invented\\a.exe', result = {}, evidence = {}, fs } = {}) {
  const e = fakeExec(() => result);
  const s = setup(t, platform, { exec: e, fs: fs || diskFs({ [file]: 'x' }) });
  const r = await s.go(s.finding('f1', [file], [action], { evidence }));
  return { s, r, calls: e.calls.map((c) => [c.cmd, ...c.args]) };
}

test('uninstall: MSI by a checked GUID, with its own window; anything else in its place is refused', async (t) => {
  const { r, calls } = await uninstall(t, un({ kind: 'msi', id: GUID, command: ['msiexec.exe', '/x', GUID] }));
  assert.deepEqual(calls, [['start', `${SYS}msiexec.exe`, `/x ${GUID}`]]);
  assert.deepEqual([r.done, r.freedBytes, r.heldBytes], [['f1'], 0, 0]);
  assert.match(r.notes[0].note, /^started /);
  assert.doesNotMatch(r.notes[0].note, /removed|uninstalled/);
  for (const id of [`${GUID} /qn`, `x${GUID}`, '{1}', `${GUID}\n`, GUID.replace('1', 'g'), undefined]) {
    const bad = await uninstall(t, un({ kind: 'msi', id }));
    assert.deepEqual(bad.calls, [], String(id));
    assert.match(reason(bad.r), /^bad-command/);
  }
});

test('uninstall: the registered arguments arrive as they were written, or nothing is started', async (t) => {
  const exe = 'C:\\Program Files\\Invented\\unins000.exe';
  const line = '/SILENT  /DIR="C:\\Program Files\\A B"  _?=C:\\A B';
  const command = [exe, '/SILENT', '/DIR=C:\\Program Files\\A B', '_?=C:\\A', 'B'];
  const good = await uninstall(t, un({ kind: 'exe', command, argLine: line }));
  assert.deepEqual(good.calls, [['start', exe, line]]);
  assert.match(good.r.notes[0].note, /^started its uninstaller/);
  assert.deepEqual((await uninstall(t, un({ kind: 'exe', command: [exe] }))).calls, [['start', exe, '']]);
  for (const bad of [{ command }, { command, argLine: '/SILENT' }, { command: [exe, 'a'], argLine: 'a" b' }, { command: ['C:\\Windows\\System32\\cmd.exe', '/c', 'x'], argLine: '/c x' },
    { command: ['D:\\else\\u.exe'] }, { command: ['\\\\host\\share\\u.exe'] }, { command: 'x' }]) {
    const r = await uninstall(t, un({ kind: 'exe', ...bad }));
    assert.deepEqual(r.calls, [], JSON.stringify(bad));
    assert.match(reason(r.r), /^bad-command/);
  }
  // its own folder elsewhere is known from the finding
  const own = await uninstall(t, un({ kind: 'exe', command: ['D:\\Apps\\I\\u.exe'] }), { evidence: { installLocation: 'D:\\Apps\\I' } });
  assert.equal(own.calls.length, 1);
});

test('uninstall: one that asks for administrator rights is left to the user, with the command', async (t) => {
  const exe = "C:\\Program Files\\It's\\u.exe";
  const { r } = await uninstall(t, un({ kind: 'exe', command: [exe, '/D=a b'], argLine: '"/D=a b"' }), { result: { started: false, error: 'EACCES' } });
  assert.match(reason(r), /^needs-admin: .*:\nStart-Process -FilePath 'C:\\Program Files\\It''s\\u\.exe' -ArgumentList '"\/D=a b"'/);
  assert.deepEqual(r.done, []);
});

test('M6: a winget uninstall is refused: nothing offers one, and winget lies in a folder of the user', async (t) => {
  const { r, calls } = await uninstall(t, un({ kind: 'winget', id: 'Invented.Tool' }));
  assert.deepEqual(calls, []);
  assert.match(reason(r), /^bad-command/);
});

test('uninstall on macOS: the whole app goes to quarantine, a cask to Homebrew', async (t) => {
  const file = '/Applications/Invented.app/Contents/MacOS/Invented';
  const app = await uninstall(t, un({ kind: 'app-bundle' }), { platform: 'darwin', file });
  assert.deepEqual([app.r.done, app.calls, app.r.freedBytes], [['f1'], [], 0], reason(app.r));
  assert.equal(app.s.ctx.fs.existsSync('/Applications/Invented.app'), false);
  assert.deepEqual((await app.s.restore()).held, ['f1']);
  assert.deepEqual((await app.s.restore('f1')).restored, ['/Applications/Invented.app']);
  const other = await uninstall(t, un({ kind: 'app-bundle', name: 'Else' }), { platform: 'darwin', file });
  assert.match(reason(other.r), /^bad-command/);
  const brew = await uninstall(t, un({ kind: 'brew', id: 'invented' }), { platform: 'darwin', file });
  assert.deepEqual(brew.calls, [['brew', 'uninstall', '--cask', 'invented']]);
  assert.deepEqual((await uninstall(t, un({ kind: 'brew', id: '--force' }), { platform: 'darwin', file })).calls, []);
});

test('uninstall on Linux gives the command and runs nothing', async (t) => {
  for (const [tool, want] of [['apt-get', 'sudo apt remove invented'], ['rpm', 'sudo dnf remove invented'], ['snap', 'sudo snap remove invented'], ['flatpak', 'flatpak uninstall invented']]) {
    const { r, calls } = await uninstall(t, un({ kind: 'pkg-manager', id: 'invented', command: [tool, 'x'] }), { platform: 'linux', file: '/opt/i/a' });
    assert.ok(reason(r).includes(want), reason(r));
    assert.deepEqual(calls, []);
  }
  const bad = await uninstall(t, un({ kind: 'pkg-manager', id: 'a; id', command: ['apt-get'] }), { platform: 'linux', file: '/opt/i/a' });
  assert.match(reason(bad.r), /^unsafe-name/);
});

// ---------------------------------------------------------------- start, quoting, plan, CLI

test('start passes the argument text through unchanged and says when a program is missing', { skip: process.platform !== 'win32' }, async (t) => {
  // node stands in for an uninstaller: it writes down how its arguments arrived, ends by itself, and is waited for
  const dir = nodeFs.mkdtempSync(path.join(os.tmpdir(), 'pcc start '));
  t.after(() => nodeFs.rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }));
  const script = path.join(dir, 'a.js');
  const out = path.join(dir, 'out.json');
  nodeFs.writeFileSync(script, `const fs = require('fs'); fs.writeFileSync(${JSON.stringify(`${out}.tmp`)}, JSON.stringify({ pid: process.pid, args: [process.argv0, ...process.argv.slice(2)] })); fs.renameSync(${JSON.stringify(`${out}.tmp`)}, ${JSON.stringify(out)});`);
  assert.deepEqual(await exec.start(process.execPath, `"${script}" /DIR="C:\\A B" & %PATH% x`), { started: true });
  const until = async (done) => { for (let i = 0; i < 200 && !done(); i++) await new Promise((r) => { setTimeout(r, 50); }); return done(); };
  await until(() => nodeFs.existsSync(out));
  const { pid, args } = JSON.parse(nodeFs.readFileSync(out, 'utf8'));
  assert.deepEqual(args, [process.execPath, '/DIR=C:\\A B', '&', '%PATH%', 'x']);
  const ended = () => { try { process.kill(pid, 0); return false; } catch (e) { return e.code === 'ESRCH'; } }; // 0 only asks
  assert.equal(await until(ended), true, 'the child has ended');
  assert.equal((await exec.start(path.join(dir, 'none.exe'))).error, 'ENOENT');
});

test('values in a command for the user are quoted for their shell', () => {
  assert.equal(psQuote("a'b\u2019c$x"), "'a''b\u2019\u2019c$x'");
  assert.equal(shQuote("a'b $x"), "'a'\\''b $x'");
  assert.equal(shQuote('a.service'), 'a.service');
});

test('X9: the plan and the guard name what is stopped, switched off, moved and uninstalled', (t) => {
  const s = setup(t, 'win32');
  const plan = s.approve(
    s.finding('a', [EVIL], [stopOf(EVIL, [{ pid: 11, path: EVIL }, { pid: 12, path: EVIL }])]),
    s.finding('b', [EVIL], [{ type: 'disable-autostart', reversible: true, entries: [{ kind: 'run-key', name: 'x9', location: 'HKCU\\Run' }] }]),
    s.finding('c', [EVIL], [un({ kind: 'exe', command: ['C:\\Program Files\\Invented\\u.exe'] })]),
    s.finding('d', [EVIL], [sealAction(EVIL)]),
  );
  const asked = decide({ session_id: 's1', tool_name: 'Bash', tool_input: { command: 'node "/p/bin/pc-care.js" act --session s1' } }, { env: s.env, now: NOW, pluginRoot: '/p' });
  for (const text of [summarizePlan(plan), asked.hookSpecificOutput.permissionDecisionReason]) {
    assert.match(text, /stop process x9svc\.exe \(pid 11, 12\)/);
    assert.match(text, /disable autostart x9 \(run-key in HKCU\\Run\)/);
    assert.match(text, /uninstall Invented \(starts C:\\Program Files\\Invented\\u\.exe\)/);
    assert.match(text, /move to quarantine .*x9svc\.exe; if it is running, stop it first/);
  }
});

test('X9: none of these actions can be rolled up', () => {
  const { mustBeNamed, rollUp } = require('../lib/findings');
  for (const type of ['stop-process', 'disable-autostart', 'quarantine-file', 'uninstall']) {
    const f = (id) => ({ id, skill: 'security-scan', kind: 'x', category: 'c', tier: 'safe', title: id, paths: [], sizeBytes: 0, reasons: [], actions: [{ type, reversible: type !== 'stop-process' }] });
    assert.equal(mustBeNamed(f('a')), true, type);
    assert.deepEqual(rollUp([f('a'), f('b')]).map((x) => x.id), ['a', 'b']);
  }
});

test('CLI restore and the guard say what is switched on again and what has to be named', async (t) => {
  const m = windows({ runKeys: [runKey()] });
  const s = await autostart(t, m, 'x9');
  await s.off();
  const call = async (...argv) => {
    const out = [];
    const code = await main(['restore', s.run.id, ...argv], { env: s.env, ctx: s.ctx, stdout: { write: (x) => out.push(x) }, stderr: { write: (x) => out.push(x) } });
    return [code, out.join('')];
  };
  const [held, text] = await call();
  assert.equal(held, 1);
  assert.match(text, new RegExp(`left as it is f1: .*restore ${s.run.id} f1`));
  const ask = (ids) => decide({ session_id: 's1', tool_name: 'Bash', tool_input: { command: `node "/p/bin/pc-care.js" restore ${s.run.id}${ids}` } }, { env: s.env, now: NOW, pluginRoot: '/p', platform: 'win32', userHome: HOMES.win32, fs: s.ctx.fs });
  assert.match(ask(' f1').hookSpecificOutput.permissionDecisionReason, /switch the startup entry x9 \(run-key\) on again/);
  assert.match(ask('').hookSpecificOutput.permissionDecisionReason, /stays away unless its id is named/);
  const [code, done] = await call('f1');
  assert.equal(code, 0);
  assert.match(done, /switched on x9 \(run-key\)/);
});

test('report --json does not print the fingerprint of a startup command', async (t) => {
  const m = windows({ runKeys: [runKey()] });
  const s = await autostart(t, m, 'x9');
  s.approve(s.finding('f1', [EVIL], [s.action]));
  assert.match(s.action.entries[0].fingerprint, /^[0-9a-f]{64}$/);
  const { startRun: again } = require('../lib/runs');
  const run = again({ env: s.env, sessionId: 's2', skill: 'security-scan', scope: ['C:\\'], now: new Date() });
  nodeFs.copyFileSync(path.join(runDir(s.env, s.run.id), 'findings.json'), path.join(runDir(s.env, run.id), 'findings.json'));
  const out = [];
  assert.equal(await main(['report', '--session', 's2', '--json'], { env: s.env, stdout: { write: (x) => out.push(x) }, stderr: { write() {} } }), 0);
  assert.equal(JSON.parse(out.join('')).findings[0].actions[0].entries[0].name, 'x9');
  assert.doesNotMatch(out.join(''), /fingerprint/);
});

// ---------------------------------------------------------------- review of round 1

const recordFile = (s) => path.join(runDir(s.env, s.run.id), 'switched-off.json');
const editRecords = (s, change) => {
  const list = s.records();
  change(list);
  nodeFs.writeFileSync(recordFile(s), JSON.stringify(list));
};
const FOREIGN = '/tmp/foreign.plist';
const why = (r) => r.failed.map((f) => f.reason).join(' | ');
const lines = (text) => text.split('\n').map((l) => l.trim());

test('I1: a second restore never loads another file that took the name, and says where the original is', async (t) => {
  const m = mac();
  const { s } = await macRun(t, m);
  m.fs.writeFileSync(m.file, 'someone else');
  const first = await s.restore('f1');
  assert.deepEqual([first.renamed.length, first.enabled], [1, []]);
  const second = await s.restore('f1');
  assert.deepEqual([second.enabled, m.calls.filter((c) => c[0] === 'bootstrap')], [[], []]);
  assert.ok(why(second).includes(`${m.file}.restored-1`), why(second));
  // put back by hand it is the same file again, and is switched on
  m.fs.renameSync(`${m.file}.restored-1`, m.file);
  assert.equal((await s.restore('f1')).enabled.length, 1);
  assert.equal(m.calls.filter((c) => c[0] === 'bootstrap').length, 1);
});

test('I1: after the quarantine batch is gone, a file with the same name is not loaded', async (t) => {
  const m = mac();
  const { s } = await macRun(t, m);
  for (const k of [...m.fs.nodes.keys()]) if (k.includes('.pc-care-quarantine/')) m.fs.nodes.delete(k);
  m.fs.writeFileSync(m.file, 'someone else');
  const r = await s.restore('f1');
  assert.deepEqual([r.enabled, m.calls.filter((c) => c[0] === 'bootstrap')], [[], []]);
  assert.match(why(r), /not in quarantine/);
});

test('I1: a record whose file is not the one of its entry is refused, and that file is never used', async (t) => {
  const m = mac();
  const { s } = await macRun(t, m);
  m.fs.writeFileSync(FOREIGN, 'someone else');
  editRecords(s, ([r]) => { r.before.file = FOREIGN; });
  const r = await s.restore('f1');
  assert.deepEqual([r.enabled, r.failed.length], [[], 1]);
  assert.ok(!m.calls.some((c) => c.includes(FOREIGN)));
});

test('I2: when only the note "done" cannot be written the entry counts as switched off and can be restored', async (t) => {
  const m = windows({ runKeys: [runKey()] });
  const s = await autostart(t, m, 'x9');
  const { renameSync } = nodeFs;
  t.after(() => { nodeFs.renameSync = renameSync; });
  m.before = () => {
    nodeFs.renameSync = (a, b) => {
      if (String(b).endsWith('switched-off.json')) throw Object.assign(new Error('busy'), { code: 'EACCES' });
      return renameSync(a, b);
    };
  };
  const r = await s.off();
  nodeFs.renameSync = renameSync;
  m.before = null;
  assert.deepEqual([r.done, r.skipped], [['f1'], []]);
  assert.match(renderActSummary(r), /switched off x9 \(run-key\).*its record could not be completed/);
  assert.equal(s.records()[0].state, 'started');
  assert.deepEqual((await s.restore('f1')).enabled, ['x9 (run-key)']);
  assert.deepEqual(m.approved, []);
});

test('I3: a user unit that runs something else now, or cannot be read, is not switched on', async (t) => {
  for (const [alter, want] of [
    [(m) => { m.program = '/tmp/other'; }, /runs something else/],
    [(m) => { m.unreadable = true; }, /could not be read/],
    [(m) => { m.known = false; m.fs.unlinkSync(m.file); }, /could not be read|not there/],
    [(m) => { m.fs.writeFileSync(m.file, 'changed'); }, /changed|something else/],
  ]) {
    const m = units();
    const { s } = await unitRun(t, m);
    const n = m.calls.length;
    alter(m);
    const r = await s.restore('f1');
    assert.deepEqual([r.enabled, m.calls.slice(n)], [[], []], String(alter));
    assert.match(why(r), want);
  }
});

test('I3: an edited unit file path never reaches systemctl', async (t) => {
  for (const other of ['/tmp/x/other.service', '/tmp/x/evil.service']) {
    const m = units({ linked: true });
    const { s } = await unitRun(t, m);
    m.fs.writeFileSync(other, 'someone else');
    editRecords(s, ([r]) => { r.before.file = other; });
    const r = await s.restore('f1');
    assert.deepEqual(r.enabled, []);
    assert.ok(!m.calls.some((c) => c.includes(other)), other);
  }
});

test('I3: a linked unit that turns out to run something else is unlinked again', async (t) => {
  const m = units({ linked: true });
  const { s } = await unitRun(t, m);
  m.program = '/tmp/other';
  const r = await s.restore('f1');
  assert.deepEqual([r.enabled, m.on, m.known], [[], false, false]);
  assert.match(why(r), /something else/);
});

// Every path the file system is asked about.
function watched(files) {
  const real = diskFs(files);
  const seen = [];
  const watch = (o) => new Proxy(o, {
    get: (target, key) => (typeof target[key] !== 'function' ? target[key] : Object.assign((...a) => {
      if (typeof a[0] === 'string') seen.push(a[0]);
      return target[key](...a);
    }, { native: target[key].native && ((...a) => { seen.push(a[0]); return target[key].native(...a); }) })),
  });
  const fs = watch(real);
  const promises = watch(real.promises);
  return { seen, fs: new Proxy(fs, { get: (target, key) => (key === 'promises' ? promises : key === 'statfsSync' ? (p) => { seen.push(p); throw new Error('none'); } : target[key]) }) };
}
const SHARE = '\\\\host.example.invalid\\share\\';

test('I4: no file on another computer is touched when its entry is switched off or put back', async (t) => {
  // the last one is on this computer, but in a form Windows reads as another path
  for (const [value, netDrives] of [[`${SHARE}a.exe`, []], ['Z:\\tools\\a.exe', ['Z:\\']], [H('AppData\\sys.\\a.exe'), []]]) {
    const w = watched({ [EVIL]: 'x' });
    const m = windows({ runKeys: [runKey('x9', value)], netDrives });
    const s = await autostart(t, m, 'x9', { fs: w.fs });
    const r = await s.go(s.finding('f1', [value], [s.action]));
    assert.deepEqual([r.done, m.changes.length], [['f1'], 1], reason(r));
    await s.restore('f1');
    const asked = m.exec.calls.filter((c) => c.args.length === 4 && Buffer.from(c.opts.input, 'base64').toString('utf8').includes('a.exe'));
    assert.equal(asked.length, 0, `${value}: no signature check either`);
    assert.deepEqual(w.seen.filter((p) => p.startsWith('\\\\') || p.startsWith('Z:') || p.includes('sys.')), [], value);
  }
});

test('I4: the other actions and an edited record or manifest do not touch another computer either', async (t) => {
  const file = `${SHARE}a.exe`;
  for (const action of [sealAction(file), un({ kind: 'exe', command: [file] }), stopOf(file, [{ pid: 1001, path: file }])]) {
    const w = watched({ [EVIL]: 'x' });
    const m = processes('win32', [...SELF, { pid: 1001, path: file }]);
    const s = setup(t, 'win32', { ...m.ctx, fs: w.fs });
    await s.go(s.finding('f1', [file], [action]));
    assert.deepEqual(w.seen.filter((p) => p.startsWith('\\\\')), [], action.type);
  }
  const w = watched({ [EVIL]: 'x', [`${STARTUP}\\go.lnk`]: 'link' });
  const m = windows({ startup: [{ folder: STARTUP, scope: 'user', file: 'go.lnk', target: EVIL, args: '' }] });
  const s = await autostart(t, m, 'go.lnk', { fs: w.fs });
  await s.off();
  editRecords(s, ([r]) => { r.entry.location = SHARE.slice(0, -1); r.before.file = `${SHARE}go.lnk`; });
  const [manifest] = [...w.fs.nodes.keys()].filter((k) => k.endsWith('manifest.json'));
  const list = JSON.parse(w.fs.readFileSync(manifest));
  list[0].original = `${SHARE}go.lnk`;
  w.fs.writeFileSync(manifest, JSON.stringify(list));
  const r = await s.restore('f1');
  assert.deepEqual([r.enabled, r.restored], [[], []]);
  assert.match(why(r), /its file is on another computer/);
  assert.deepEqual(w.seen.filter((p) => p.startsWith('\\\\')), []);
});

const planText = (s, ...findings) => summarizePlan(s.approve(...findings));

test('I5: the prompt shows the arguments of an uninstaller, masked and visibly cut', (t) => {
  const s = setup(t, 'win32');
  const exe = 'C:\\Program Files\\Invented\\u.exe';
  const text = planText(s, s.finding('a', [EVIL], [un({ kind: 'exe', command: [exe, '/S', '--password', 'hunter2x', 'C:\\data\\keep\\list.txt'], argLine: 'x' })]));
  assert.match(text, /u\.exe \/S --password \*\*\* C:\\data\\keep\\list\.txt/);
  assert.doesNotMatch(text, /hunter2x/);
  const long = planText(s, s.finding('a', [EVIL], [un({ kind: 'exe', command: [exe, ...Array(200).fill('/S')], argLine: 'x' })]));
  assert.match(long, /\/S \.\.\. \(\d+ characters left out\)/);
  assert.match(planText(s, s.finding('a', [EVIL], [un({ kind: 'msi', id: GUID, command: ['msiexec.exe', '/x', GUID] })])), /uninstall Invented \(starts .*msiexec\.exe \/x \{11111111-2222-3333-4444-555555555555\}\)/i);
});

test('I5: a program that runs what it is given is no uninstaller, unless it is the program\'s own', async (t) => {
  const { splitCommand, allowFor } = require('../lib/scan/disk/programs');
  const own = 'C:\\Program Files\\Invented';
  for (const name of ['node', 'python', 'pythonw', 'python3.12', 'java', 'javaw', 'perl', 'ruby', 'php', 'deno', 'AutoHotkey64']) {
    for (const exe of [`C:\\Program Files\\Runtime\\${name}.exe`, H(`AppData\\Local\\Programs\\${name}.exe`)]) {
      const command = [exe, 'C:\\data\\x.js'];
      const { r, calls } = await uninstall(t, un({ kind: 'exe', command, argLine: command[1] }), { evidence: { installLocation: own } });
      assert.deepEqual(calls, [], exe);
      assert.match(reason(r), /Settings > Apps/, exe);
      assert.match(splitCommand(`"${exe}" C:\\data\\x.js`, allowFor(setup(t, 'win32').ctx, own)).why, /runs whatever it is given/, exe);
    }
    const mine = [`${own}\\runtime\\${name}.exe`, `${own}\\un.js`];
    const ok = await uninstall(t, un({ kind: 'exe', command: [mine[0], 'C:\\Program', 'Files\\Invented\\un.js'], argLine: mine[1] }), { evidence: { installLocation: own } });
    assert.equal(ok.calls.length, 1, name);
  }
  // a folder that holds other programs too is nobody's own
  for (const shared of ['C:\\Program Files', H('AppData\\Local'), H('AppData\\Local\\Programs')]) {
    const { calls } = await uninstall(t, un({ kind: 'exe', command: [`${shared}\\node.exe`] }), { evidence: { installLocation: shared } });
    assert.deepEqual(calls, [], shared);
  }
});

test('I6: only a file that is surely gone counts as gone', async (t) => {
  for (const [code, off] of [['EACCES', false], ['EPERM', false], ['EIO', false], ['ENOENT', true], ['ENOTDIR', true]]) {
    const fs = diskFs({});
    fs.lstatSync = (p) => { throw Object.assign(new Error('x'), { code: p === EVIL ? code : 'ENOENT' }); };
    const m = windows({ runKeys: [runKey()] });
    const s = await autostart(t, m, 'x9', { fs });
    const r = await s.off();
    assert.equal(m.changes.length, off ? 1 : 0, code);
    if (!off) assert.match(reason(r), /^not-checked/, code);
  }
});

test('I7: a unit that is still enabled for all users is not called switched off', async (t) => {
  const m = units({ global: true });
  const { s, r } = await unitRun(t, m);
  assert.deepEqual(r.done, []);
  assert.match(reason(r), /^still-on/);
  assert.ok(lines(renderActSummary(r)).includes('sudo systemctl --global disable evil.service'));
  assert.doesNotMatch(renderActSummary(r), /switched off/);
  // it was stopped: a restore starts it, and adds nothing that was not there
  const n = m.calls.length;
  assert.deepEqual((await s.restore('f1')).failed, []);
  assert.deepEqual(m.calls.slice(n), [['--user', 'start', '--', 'evil.service']]);
});

test('I7: what cannot be read back is said to be unconfirmed', async (t) => {
  const m = units();
  m.isEnabled = { code: 1, stderr: 'no answer' };
  const { r } = await unitRun(t, m);
  assert.match(renderActSummary(r), /evil\.service \(systemd\): .*could not be confirmed/);
  assert.doesNotMatch(renderActSummary(r), /switched off/);
  const w = windows({ runKeys: [runKey()] });
  w.blind = true;
  const text = renderActSummary(await (await autostart(t, w, 'x9')).off());
  assert.match(text, /x9 \(run-key\): .*could not be confirmed/);
  assert.doesNotMatch(text, /switched off/);
});

test('I7: when the reading back breaks down, the change is still reported and can be put back', async (t) => {
  const m = windows({ runKeys: [runKey()] });
  const s = await autostart(t, m, 'x9');
  const rows = m.runKeys;
  m.before = () => { m.runKeys = [null]; }; // a row no list should hold
  const r = await s.off();
  assert.deepEqual(r.done, ['f1'], reason(r));
  assert.match(renderActSummary(r), /could not be confirmed/);
  m.before = null;
  m.runKeys = rows;
  assert.deepEqual((await s.restore('f1')).enabled, ['x9 (run-key)']);
});

test('I7: a tool that answers 0 and changes nothing is a failure, with the command', async (t) => {
  const svc = windows({ services: [{ name: 'Svc', path: EVIL, start: 'Auto', delayed: false }] });
  const task = windows({ tasks: [{ name: 'T', folder: '\\', state: 'Ready', execute: EVIL, args: '' }] });
  for (const [m, name, command] of [[svc, 'Svc', "sc.exe config 'Svc' start= disabled"], [task, 'T', "schtasks.exe /Change /TN '\\T' /DISABLE"]]) {
    m.ignored = true;
    const r = await (await autostart(t, m, name, { isAdmin: true })).off();
    assert.deepEqual(r.done, []);
    assert.match(reason(r), /^still-on/);
    assert.ok(lines(renderActSummary(r)).includes(command), renderActSummary(r));
  }
});

test('I7: an agent that stays loaded is said', async (t) => {
  const { r } = await macRun(t, mac({ sticky: true }));
  assert.match(renderActSummary(r), /still loaded/);
});

test('M1: a command for the user stands on a line of its own', async (t) => {
  const m = windows({ services: [{ name: 'Svc', path: EVIL, start: 'Auto', delayed: false }] });
  const text = renderActSummary(await (await autostart(t, m, 'Svc')).off());
  assert.ok(lines(text).includes("sc.exe config 'Svc' start= disabled"), text);
  assert.match(text, /PowerShell as administrator.*:\n/);
  const p = { pid: 1001, path: EVIL };
  const stop = renderActSummary(await stopWorld(t, [p], { onSignal: () => {} }).stop(EVIL, [p]));
  assert.ok(lines(stop).includes(`& '${SYS}taskkill.exe' /PID 1001 /F`), stop);
});

test('M2, M7: a name with control or invisible characters is switched off as it is and shown cleaned', async (t) => {
  const name = 'up\u200bdate\u001b[31m\nDone: all fine';
  const m = windows({ runKeys: [runKey(name)] });
  const s = await autostart(t, m, name);
  const r = await s.off();
  assert.deepEqual([r.done, m.changes[0] && m.changes[0][2]], [['f1'], name]);
  const text = renderActSummary(r);
  const out = [];
  await main(['restore', s.run.id, 'f1'], { env: s.env, ctx: s.ctx, stdout: { write: (x) => out.push(x) }, stderr: { write: (x) => out.push(x) } });
  assert.equal(m.changes.length, 2);
  for (const shown of [text, out.join('')]) {
    assert.doesNotMatch(shown, /[\u001b\u200b]/);
    assert.ok(!lines(shown).some((l) => l.startsWith('Done: all')), shown);
  }
  assert.match(text, /hidden characters/);
  // in a command it could not be typed as shown
  const all = windows({ runKeys: [runKey(name, EVIL, 'HKLM')] });
  assert.match(reason(await (await autostart(t, all, name)).off()), /^unsafe-name/);
  // a skipped entry is shown cleaned too
  const gone = windows({ runKeys: [runKey(name)] });
  const g = await autostart(t, gone, name);
  gone.runKeys = [runKey('a')];
  const both = { ...g.action, entries: [...(await offered(g.ctx, 'a')).entries, ...g.action.entries] };
  const mixed = renderActSummary(await g.go(g.finding('f1', [EVIL], [both])));
  assert.match(mixed, /partial/);
  assert.ok(!/[\u001b\u200b]/.test(mixed) && !lines(mixed).some((l) => l.startsWith('Done: all')), mixed);
});

test('M3: a process missing from an incomplete list has not ended until its id says so', async (t) => {
  const p = { pid: 1001, path: EVIL };
  const { m, stop } = stopWorld(t, [p], { onSignal: () => {} });
  m.onWait = () => { m.hidden = [1001]; };
  const r = await stop(EVIL, [p]);
  assert.deepEqual(r.done, []);
  assert.match(reason(r), /^not-checked: .*ended/);
  assert.equal(m.signals.length, 1);
  // before the first signal it is not called gone either
  const early = stopWorld(t, [p]);
  early.m.hidden = [1001];
  assert.match(reason(await early.stop(EVIL, [p])), /^not-checked/);
  // the id is free: it has ended, whatever the list lacks
  const done = stopWorld(t, [p, { pid: 1002, path: EVIL }]);
  done.m.onWait = () => { done.m.hidden = [1002]; };
  assert.deepEqual((await done.stop(EVIL, [p])).done, ['f1']);
});

test('M4: another window of the program pc-care runs in is not stopped', async (t) => {
  const p = { pid: 1001, path: 'C:\\apps\\TERM.exe' };
  const { m, stop } = stopWorld(t, [p]);
  assert.match(reason(await stop(p.path, [p])), /^own-process: .*same program/);
  assert.deepEqual(m.signals, []);
});

test('M5: the plan says that a process is ended by force after 5 seconds', (t) => {
  const s = setup(t, 'win32');
  assert.match(planText(s, s.finding('a', [EVIL], [stopOf(EVIL, [{ pid: 11, path: EVIL }])])), /5 seconds.*force.*unsaved work/);
});

test('M8: a damaged record costs only itself, and is named', async (t) => {
  const m = windows({ runKeys: [runKey()] });
  const s = await autostart(t, m, 'x9');
  await s.off();
  editRecords(s, (list) => list.unshift(null, 'junk', { findingId: 'f1', state: 'done' }, { findingId: 'f1', state: 'done', entry: { kind: 'run-key', name: 7, location: 'x' }, before: {} }));
  const ask = decide({ session_id: 's1', tool_name: 'Bash', tool_input: { command: `node "/p/bin/pc-care.js" restore ${s.run.id} f1` } }, { env: s.env, now: NOW, pluginRoot: '/p', platform: 'win32', userHome: HOMES.win32, fs: s.ctx.fs });
  assert.match(ask.hookSpecificOutput.permissionDecisionReason, /switch the startup entry x9 \(run-key\) on again/);
  const r = await s.restore('f1');
  assert.deepEqual(r.enabled, ['x9 (run-key)']);
  assert.equal(r.failed.length, 4);
  for (const n of [1, 2, 3, 4]) assert.ok(why(r).includes(`record ${n} `), why(r));
});

test('Y1: the plan and the prompt show what an entry runs, masked and visibly cut', (t) => {
  const s = setup(t, 'win32');
  const entry = (command) => s.finding('b', [EVIL], [{ type: 'disable-autostart', reversible: true, entries: [{ kind: 'run-key', name: 'x9', location: 'HKCU\\Run', command }] }]);
  assert.match(planText(s, entry('tool.exe --token ***')), /disable autostart x9 \(run-key in HKCU\\Run\), which runs: tool\.exe --token \*\*\*/);
  const asked = decide({ session_id: 's1', tool_name: 'Bash', tool_input: { command: 'node "/p/bin/pc-care.js" act --session s1' } }, { env: s.env, now: NOW, pluginRoot: '/p' });
  assert.match(asked.hookSpecificOutput.permissionDecisionReason, /which runs: tool\.exe/);
  assert.match(planText(s, entry('a'.repeat(400))), /a \.\.\. \(100 characters left out\)/);
});

// ---------------------------------------------------------------- fix round 2

const LEFT_OUT = / \.\.\. \(\d+ characters? left out\)/;
const TEMP_JS = H('AppData\\Local\\Temp\\run.js');
const uninstallText = (t, exe, args, argLine = 'x') => {
  const s = setup(t, 'win32');
  return planText(s, s.finding('a', [EVIL], [un({ kind: 'exe', command: [exe, ...args], argLine })]));
};

test('S1: padding in an uninstall command hides neither the script nor that something is missing', (t) => {
  const node = 'C:\\Program Files\\Invented\\node.exe';
  for (const space of [' ', '\u00a0', '\u3000', '\u3164', '\u2800']) {
    const title = `--title=C:\\a${space.repeat(400)}b.txt`;
    const text = uninstallText(t, node, [title, TEMP_JS], `"${title}" "${TEMP_JS}"`);
    assert.ok(text.includes(`node.exe --title=C:\\a b.txt ${TEMP_JS})`), text);
  }
});

test('S1: a script behind the cut of an uninstall command is still shown', (t) => {
  const node = 'C:\\Program Files\\Invented\\node.exe';
  const pad = Array(300).fill('-v');
  for (const args of [[...pad, TEMP_JS], [...pad, `--require=${TEMP_JS}`], [...pad, 'run.js'], [...pad, H('AppData\\Local\\Temp\\a=b\\run.js')], [...Array(40).fill('C:\\data\\list.txt'), TEMP_JS]]) {
    const text = uninstallText(t, node, args, args.join(' '));
    assert.match(text, LEFT_OUT);
    const file = args[args.length - 1].replace('--require=', '');
    assert.ok(text.includes(file), `${file}\n${text}`);
  }
  // a longer name that begins the same is not the same file
  const twin = uninstallText(t, node, [`${TEMP_JS}on`, ...pad, TEMP_JS], 'x');
  assert.ok(twin.replace(`${TEMP_JS}on`, '').includes(TEMP_JS), twin);
  // what is masked stays masked there
  assert.ok(!uninstallText(t, node, [...pad, '--token', 'C:\\k\\hunter2.txt'], 'x').includes('hunter2'));
});

test('S1: a long path in the plan keeps its file name and shows its cut', (t) => {
  const deep = `C:\\Program Files\\Invented\\${'d\\'.repeat(250)}uninst.exe`;
  const text = uninstallText(t, deep, []);
  assert.match(text, LEFT_OUT);
  assert.match(text, /starts C:\\Program Files\\.*\\uninst\.exe\)/);
  const s = setup(t, 'win32');
  for (const action of [sealAction(deep), { ...stopOf(deep, [{ pid: 11, path: EVIL }]), scriptHost: true }]) {
    const other = planText(s, s.finding('a', [EVIL], [action]));
    assert.match(other, LEFT_OUT);
    assert.match(other, /uninst\.exe/);
  }
});

test('S1: a padded startup command shows the program it runs, and every cut', async (t) => {
  const entryText = async (value) => {
    const m = windows({ runKeys: [runKey('x9', value)] });
    const s = await autostart(t, m, 'x9');
    return planText(s, s.finding('f1', [EVIL], [s.action]));
  };
  const node = '"C:\\Program Files\\Runtime\\node.exe"';
  const spaces = await entryText(`${node} --title="C:\\a${' '.repeat(400)}b.txt" "${TEMP_JS}"`);
  assert.ok(spaces.includes(TEMP_JS), spaces);
  assert.doesNotMatch(spaces, LEFT_OUT);
  const pad = '-v '.repeat(300);
  for (const [value, file] of [
    [`${node} ${pad}"${TEMP_JS}"`, TEMP_JS],
    [`${node} ${pad}run.js`, 'run.js'],
    [`${SYS}cmd.exe /c echo ${pad}& ${EVIL}`, EVIL],
    [`${SYS}cmd.exe /c echo ${[1, 2, 3, 4, 5, 6, 7].map((n) => `C:\\data\\${n}.txt`).join(' ')} ${pad}& ${EVIL}`, EVIL],
  ]) {
    const text = await entryText(value);
    assert.match(text, LEFT_OUT, value);
    assert.ok(text.includes(file), text);
  }
  // more files than are listed: their number is said
  assert.match(await entryText(`${SYS}cmd.exe /c echo ${pad}${Array.from({ length: 20 }, (_, n) => `C:\\data\\${n}.exe`).join(' ')}`), /and \d+ more/);
});

test('S1: the commands of a systemd unit, a launch agent and a crontab line are cut with a mark and name what they run', async (t) => {
  const pad = '-v '.repeat(300).trim();
  const m = units();
  m.execs = [`/usr/bin/true ${pad}`, `/usr/bin/true ${pad}`, `/usr/bin/python3 ${pad} /home/alice/.x/late.py`];
  const linux = setup(t, 'linux', { exec: m.exec, fs: m.fs });
  const unit = planText(linux, linux.finding('f1', ['/home/alice/.x/a'], [await offered(linux.ctx, 'evil.service')]));
  const a = mac();
  a.plist = PLIST.replace('<string>/opt/x/a</string>', `<string>/usr/bin/python3</string>${'<string>-v</string>'.repeat(300)}<string>/opt/x/late.py</string>`);
  const apple = setup(t, 'darwin', { exec: a.exec, fs: a.fs });
  const agent = planText(apple, apple.finding('f1', ['/opt/x/a'], [await offered(apple.ctx, 'invalid.example.agent')]));
  for (const text of [unit, agent]) {
    assert.match(text, LEFT_OUT);
    assert.match(text, /late\.py/);
  }
  const cron = fakeExec((cmd) => (cmd === 'crontab' ? { stdout: `5 4 * * * /opt/x/a ${pad} /opt/x/late.sh\n` } : { code: 1, error: 'ENOENT' }));
  const [line] = (await listPersistence({ ...linux.ctx, exec: cron })).filter((e) => e.kind === 'cron');
  assert.match(line.command, /^5 4 \* \* \* \/opt\/x\/a .* \.\.\. \(\d+ characters left out\)$/);
  assert.ok(line.mentions.includes('/opt/x/late.sh'));
});

test('S2: bootout is always run, and "not loaded" is only taken from an answer that says so', async (t) => {
  const order = async (answer) => {
    const m = mac({ loaded: false, answer });
    const { s, r } = await macRun(t, m);
    assert.deepEqual(r.done, ['f1'], reason(r));
    return { m, s, text: renderActSummary(r), before: s.records()[0].before };
  };
  const known = await order();
  assert.deepEqual(known.m.calls.map((c) => c[0]), ['bootout']);
  assert.equal(known.before.loaded, false);
  assert.doesNotMatch(known.text, /could not be read|still loaded/);
  for (const answer of [{ code: 1 }, { code: 113 }, { code: 5, stderr: 'Input/output error' }, { code: 125, stderr: 'Domain does not support specified action' }, { code: 113, stderr: 'Could not find domain for user gui: 501' }, { timedOut: true, code: null }]) {
    const { m, text, before } = await order(answer);
    assert.deepEqual(m.calls.map((c) => c[0]), ['bootout'], JSON.stringify(answer));
    assert.equal(before.loaded, null);
    assert.match(text, /whether it is still loaded could not be read, so it may still run/);
  }
});

test('S2: an agent whose state was unread but which bootout unloaded is loaded again when its file cannot be moved', async (t) => {
  for (const [loaded, want] of [[true, ['bootout', 'bootstrap']], [false, ['bootout']]]) {
    const m = mac({ loaded });
    m.unread = true;
    m.fs.renameSync = () => { throw Object.assign(new Error('no'), { code: 'EACCES' }); };
    const { r } = await macRun(t, m);
    assert.deepEqual(r.done, []);
    assert.deepEqual(m.calls.map((c) => c[0]), want);
  }
});

test('S2: whether it is loaded is asked again after bootout, whatever was said before', async (t) => {
  for (const [before, after, want] of [[true, false, /still loaded, so it can run/], [false, true, /could not be read, so it may still run/]]) {
    const m = mac({ loaded: before, sticky: before });
    m.unread = before;
    const real = m.exec;
    const s = setup(t, 'darwin', {
      fs: m.fs,
      exec: { ...real, run: async (cmd, args, opts) => {
        const r = await real.run(cmd, args, opts);
        if (args[0] === 'bootout') m.unread = after;
        return r;
      } },
    });
    const r = await s.go(s.finding('f1', ['/opt/x/a'], [await offered(s.ctx, 'invalid.example.agent')]));
    assert.match(renderActSummary(r), want);
  }
});

test('S1: many data files do not crowd out what can be run, and how many are not listed is exact', (t) => {
  const { winCommand } = require('../lib/scan/security/command');
  const data = (n) => Array.from({ length: n }, (_, i) => `C:\\data\\${i}.txt`);
  const run = winCommand(`"C:\\apps\\t.exe" ${data(7).join(' ')} C:\\apps\\late.exe`, {});
  assert.deepEqual([run.mentions[0], run.mentions.length, run.unlisted], ['C:\\apps\\late.exe', 5, 3]);
  const node = 'C:\\Program Files\\Invented\\node.exe';
  const text = uninstallText(t, node, [...data(60), 'late.js'], [...data(60), 'late.js'].join(' '));
  assert.match(text, /it runs or names late\.js, /);
  const s = setup(t, 'win32');
  const entry = (more) => planText(s, s.finding('b', [EVIL], [{ type: 'disable-autostart', reversible: true, entries: [{ kind: 'run-key', name: 'x9', location: 'HKCU\\Run', command: 'a.exe', ...more }] }]));
  assert.match(entry({ mentions: ['C:\\a\\b.exe'], unlisted: 3 }), /which runs: a\.exe; it runs or names C:\\a\\b\.exe and 3 more/);
  assert.match(entry({ unlisted: 1 }), /; it names 1 more file$/m);
});

test('S3: an installer named after a runtime is no interpreter, a versioned runtime is', (t) => {
  const { runsOthers } = require('../lib/interpreters');
  for (const name of ['python-3.12.1', 'python-3.12.1-amd64', 'node-v20', 'node-20', 'ruby-3.2', 'php-8.3', 'perl-5.38', 'autohotkey-2.0']) assert.equal(runsOthers(name), false, name);
  for (const name of ['python3.12', 'python3', 'python312', 'pythonw3.12', 'perl5.38', 'ruby3.2', 'php8', 'lua5.4', 'autohotkey64', 'autohotkeyu32', 'autoit3_x64']) assert.equal(runsOthers(name), true, name);
  const { splitCommand, allowFor } = require('../lib/scan/disk/programs');
  const file = 'C:\\ProgramData\\Package Cache\\x\\python-3.12.1.exe';
  assert.deepEqual(splitCommand(`"${file}" /uninstall`, allowFor(setup(t, 'win32').ctx, null)).command, [file, '/uninstall']);
});

test('S4: a path on another computer does not switch off the check of the files on this one', async (t) => {
  const own = 'C:\\apps\\maker\\lib.dll';
  const run = async (args, { signer = 'Microsoft Corporation', netDrives = [], files = { [own]: 'x' }, lstat, execute = `${SYS}rundll32.exe` } = {}) => {
    const w = watched(files);
    const fs = lstat ? new Proxy(w.fs, { get: (o, k) => (k === 'lstatSync' ? lstat : o[k]) }) : w.fs;
    const m = windows({ tasks: [{ name: 'T', folder: '\\', state: 'Ready', execute, args }], signer, netDrives });
    const s = await autostart(t, m, 'T', { fs });
    const r = await s.off();
    assert.deepEqual(w.seen.filter((p) => p.startsWith('\\\\') || p.startsWith('Z:') || p.includes('sys.')), [], args);
    const asked = m.exec.calls.filter((c) => c.args.length === 4 && c.opts.input).map((c) => Buffer.from(c.opts.input, 'base64').toString('utf8')).filter((x) => x.startsWith('[')).flatMap((x) => JSON.parse(x));
    assert.ok(!asked.some((p) => p.includes('host.example') || p.includes('Z:') || p.includes('sys.')), asked.join());
    return { off: m.changes.length === 1, why: reason(r) };
  };
  // the last item: whether the maker's signature on the local file is enough to refuse. It is not when what is left
  // out can itself be run (E12e)
  for (const [args, netDrives, refused] of [
    [`${own},Run ${SHARE}a.txt`, [], true], [`${own},Run ${SHARE}a.dll`, [], false], [`${own},Run Z:\\t\\a.exe`, ['Z:\\'], false], [`${own},Run C:\\sys.\\a.dll`, [], true],
    [`${SHARE}a.dat,Run ${own}`, [], false], // which one is loaded cannot be told
  ]) {
    const maker = await run(args, { netDrives });
    assert.equal(maker.off, !refused, args);
    if (refused) assert.match(maker.why, /^system-entry/, args);
    assert.equal((await run(args, { netDrives, signer: 'Invented Tools Ltd' })).off, true, args);
    assert.match((await run(args, { netDrives, signer: 'broken' })).why, /^not-checked/, args);
    assert.match((await run(args, { netDrives, lstat: () => { throw Object.assign(new Error('x'), { code: 'EACCES' }); } })).why, /^not-checked/, args);
  }
  // T3: an ordinary program of the maker is given a file on another computer: that loads nothing from there
  assert.match((await run(`${SHARE}a.txt`, { execute: 'C:\\apps\\maker\\tool.exe', files: { 'C:\\apps\\maker\\tool.exe': 'x' } })).why, /^system-entry/);
  // nothing on this computer to look at
  assert.equal((await run(`${SHARE}a.dll,Run`)).off, true);
  // the maker's own PowerShell says nothing about a script on another computer that it runs
  const pwsh = 'C:\\Program Files\\PowerShell\\7\\pwsh.exe';
  assert.equal((await run(`-File ${SHARE}a.ps1`, { execute: pwsh, files: { [pwsh]: 'x' } })).off, true);
});

test('B3: the record of an action says when it was done in part or could not be confirmed', async (t) => {
  const flags = (s) => { const x = s.logged().find((l) => l.outcome === 'done'); return [x.partial, x.unconfirmed]; };
  const [a, b] = [{ pid: 1001, path: EVIL }, { pid: 1002, path: EVIL }];
  const stop = async (now, onSignal) => {
    const w = stopWorld(t, now, onSignal ? { onSignal } : {});
    assert.deepEqual((await w.stop(EVIL, [a, b])).done, ['f1']);
    return flags(w.s);
  };
  assert.deepEqual(await stop([a, b]), [undefined, undefined]);
  assert.deepEqual(await stop([a, { ...b, at: LATER }]), [true, undefined]);
  assert.deepEqual(await stop([a]), [undefined, undefined], 'one that had ended by itself is not left running');
  // switched off: one of two, then one that cannot be read back
  const m = windows({ runKeys: [runKey('a'), runKey('b', EVIL, 'HKLM')] });
  const two = setup(t, 'win32', { exec: m.exec, fs: diskFs({ [EVIL]: 'x' }) });
  const entries = [...(await offered(two.ctx, 'a')).entries, ...(await offered(two.ctx, 'b')).entries];
  await two.go(two.finding('f1', [EVIL], [{ type: 'disable-autostart', reversible: true, entries }]));
  assert.deepEqual(flags(two), [true, undefined]);
  const w = windows({ runKeys: [runKey()] });
  const whole = await autostart(t, w, 'x9');
  await whole.off();
  assert.deepEqual(flags(whole), [undefined, undefined]);
  const v = windows({ runKeys: [runKey()] });
  v.blind = true;
  const blind = await autostart(t, v, 'x9');
  await blind.off();
  assert.deepEqual(flags(blind), [undefined, true]);
});

test('B2, B3: an app that went to quarantine is recorded as that, not as an uninstaller that was started', async (t) => {
  const app = await uninstall(t, un({ kind: 'app-bundle' }), { platform: 'darwin', file: '/Applications/Invented.app/Contents/MacOS/Invented' });
  assert.equal(app.s.logged()[0].kind, 'app-bundle');
});
