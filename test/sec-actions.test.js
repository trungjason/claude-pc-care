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
      return { stdout: JSON.stringify(m.procs.map((p) => ({ ProcessId: p.pid, ParentProcessId: p.ppid || 0, Name: p.name || path.win32.basename(p.path || 'x.exe'), ExecutablePath: p.path, CommandLine: p.line || `"${p.path}"`, CreationDate: p.at || STARTED }))) };
    }
    if (cmd === `${SYS}taskkill.exe`) {
      assert.ok(!args.includes('/T'), 'children are not stopped');
      signal(Number(args[1]), args.includes('/F'));
      return { code: args.includes('/F') ? 0 : 1 };
    }
    if (cmd === 'powershell.exe' && args.length === 4) return { stdout: JSON.stringify([signer ? { i: 0, s: 'Valid', cert: true, subject: `CN=${signer}`, issuer: 'CN=x' } : { i: 0, s: 'NotSigned', cert: false }]) };
    throw new Error(`unexpected: ${cmd} ${args.join(' ').slice(0, 80)}`);
  });
  m.ctx = { exec: m.exec, wait: async (ms) => { m.waits.push(ms); m.events.push('wait'); if (m.onWait) m.onWait(); }, kill: (pid, s) => signal(pid, s === 'SIGKILL'), selfPid: 500 };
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
  assert.match(reason(await stop(EVIL, [p])), /^needs-admin: .*System32\\taskkill\.exe' \/PID 1001 \/F/);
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
      kill: (pid, sig) => { signals.push([pid, sig]); if (kill) kill(); if (sig === 'SIGKILL') live = false; },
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
  assert.match(reason(denied.r), /^needs-admin: .*sudo kill 1001/);
});

// ---------------------------------------------------------------- disable-autostart, win32

// An invented Windows: its lists, and the tools that change them. `fail` maps a tool to an exit code.
function windows({ runKeys = [], approved = [], startup = [], tasks = [], services = [], errors = [], signer, fail = {} } = {}) {
  const m = { runKeys, approved, startup, tasks, services, changes: [], before: null, fail, signer, errors };
  const filler = { name: 'Other', folder: '\\', state: 'Ready', execute: 'C:\\apps\\o.exe', args: '' };
  const change = (what) => {
    if (m.before) m.before();
    m.changes.push(what);
  };
  m.exec = fakeExec((cmd, args, opts) => {
    if (opts.input === PERSISTENCE_SCRIPT) {
      return { stdout: JSON.stringify({ runKeys: m.runKeys, approved: m.approved, startup: m.startup, tasks: [filler, ...m.tasks], classes: [], services: [{ name: 'OtherSvc', path: 'C:\\apps\\s.exe', start: 'Auto', delayed: false }, ...m.services], netDrives: [], errors: m.errors }) };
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
  assert.match(reason(await (await autostart(t, svc, "My 'Svc'")).off()), /^needs-admin: .*sc\.exe config 'My ''Svc''' start= disabled/);
  const all = windows({ runKeys: [runKey("it's", EVIL, 'HKLM')] });
  const why = reason(await (await autostart(t, all, "it's")).off());
  assert.match(why, /^needs-admin: .*LocalMachine\.CreateSubKey\('Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run'\)\.SetValue\('it''s', \[byte\[\]\]\(3,0,0,0,0,0,0,0,0,0,0,0\), 'Binary'\)/);
  const common = windows({ startup: [{ folder: 'C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Startup', scope: 'common', file: 'a.lnk', target: EVIL, args: '' }] });
  assert.match(reason(await (await autostart(t, common, 'a.lnk')).off()), /^needs-admin: .*StartupApproved\\StartupFolder/);
  const task = windows({ tasks: [{ name: 'T', folder: '\\', state: 'Ready', execute: EVIL, args: '' }], fail: { schtasks: 1 } });
  const s = await autostart(t, task, 'T');
  assert.match(reason(await s.off()), /^needs-admin: .*schtasks\.exe \/Change \/TN '\\T' \/DISABLE/);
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

function mac({ bootout = 0, dir } = {}) {
  const agents = dir || `${HOMES.darwin}/Library/LaunchAgents`;
  const file = `${agents}/a.plist`;
  const m = { file, calls: [] };
  m.exec = fakeExec((cmd, args) => {
    if (cmd === 'plutil') return { stdout: PLIST };
    if (cmd === 'launchctl' && args[0] === 'print-disabled') return { stdout: 'disabled services = {\n}\n' };
    if (cmd === 'crontab') return { code: 1, stderr: 'no crontab for x' };
    if (cmd === 'codesign') return { code: 1, stderr: 'code object is not signed at all' };
    if (cmd === 'launchctl') {
      m.calls.push([...args, m.fs.existsSync(file)]);
      return { code: args[0] === 'bootout' ? bootout : 0 };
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
  for (const [bootout, loads] of [[0, true], [3, false]]) {
    const m = mac({ bootout });
    const { s, r } = await macRun(t, m);
    assert.deepEqual([r.done, r.skipped], [['f1'], []]);
    assert.deepEqual(m.calls, [['bootout', 'gui/501', m.file, true]]);
    assert.equal(m.fs.existsSync(m.file), false);
    const back = await s.restore('f1');
    assert.deepEqual([back.restored, back.failed], [[m.file], []]);
    assert.deepEqual(m.calls.slice(1), loads ? [['bootstrap', 'gui/501', m.file, true]] : []);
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

function units({ scope = 'user', state = 'active', enableByName = 0 } = {}) {
  const m = { calls: [] };
  const file = '/home/alice/units/evil.service';
  m.exec = fakeExec((cmd, args) => {
    if (cmd === 'dpkg') return { code: 1 };
    if (cmd !== 'systemctl') return { code: 1, error: 'ENOENT' };
    const mine = args.includes('--user') === (scope === 'user');
    if (args.includes('list-unit-files')) return { stdout: mine ? 'evil.service enabled\n' : 'other.service enabled\n' };
    if (args.includes('show')) return { stdout: mine ? `Id=evil.service\nFragmentPath=${file}\n${state ? `ActiveState=${state}\n` : ''}ExecStart={ path=/home/alice/.x/a ; argv[]=/home/alice/.x/a ; ignore_errors=no }\n` : '' };
    m.calls.push(args);
    return { code: args.includes('enable') && !args.includes(file) ? enableByName : 0 };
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
  // a unit linked in from another folder is enabled again by its file
  const linked = units({ state: 'inactive', enableByName: 1 });
  const { s } = await unitRun(t, linked);
  assert.deepEqual((await s.restore('f1')).failed, []);
  assert.deepEqual(linked.calls[2], ['--user', 'enable', '--', linked.file]);
});

test('systemd system unit: the sudo command for the user, even for root', async (t) => {
  for (const isAdmin of [false, true]) {
    const m = units({ scope: 'system' });
    const { r } = await unitRun(t, m, { isAdmin });
    assert.match(reason(r), /^needs-admin: .*sudo systemctl disable --now evil\.service/);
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
  assert.match(reason(r), /^needs-admin: .*Start-Process -FilePath 'C:\\Program Files\\It''s\\u\.exe' -ArgumentList '"\/D=a b"'/);
  assert.deepEqual(r.done, []);
});

test('uninstall: winget by exact id only', async (t) => {
  const { calls } = await uninstall(t, un({ kind: 'winget', id: 'Invented.Tool' }));
  assert.deepEqual(calls, [['start', H('AppData\\Local\\Microsoft\\WindowsApps\\winget.exe'), 'uninstall --exact --id Invented.Tool --silent']]);
  for (const id of ['Invented', '--all', 'a.b --force', 'a."b']) assert.deepEqual((await uninstall(t, un({ kind: 'winget', id }))).calls, []);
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
  // node stands in for an uninstaller: it writes down how its arguments arrived
  const dir = nodeFs.mkdtempSync(path.join(os.tmpdir(), 'pcc start '));
  t.after(() => nodeFs.rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }));
  const script = path.join(dir, 'a.js');
  const out = path.join(dir, 'out.json');
  nodeFs.writeFileSync(script, `const fs = require('fs'); fs.writeFileSync(${JSON.stringify(`${out}.tmp`)}, JSON.stringify([process.argv0, ...process.argv.slice(2)])); fs.renameSync(${JSON.stringify(`${out}.tmp`)}, ${JSON.stringify(out)});`);
  assert.deepEqual(await exec.start(process.execPath, `"${script}" /DIR="C:\\A B" & %PATH% x`), { started: true });
  for (let i = 0; i < 200 && !nodeFs.existsSync(out); i++) await new Promise((r) => { setTimeout(r, 50); });
  assert.deepEqual(JSON.parse(nodeFs.readFileSync(out, 'utf8')), [process.execPath, '/DIR=C:\\A B', '&', '%PATH%', 'x']);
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
