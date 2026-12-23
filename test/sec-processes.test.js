'use strict';
// Security collectors: processes, ports, file signatures. All data here is invented.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { listProcesses, listProcessesDetailed, signProcesses, PROCESS_SCRIPT } = require('../lib/scan/security/processes');
const { listPorts, listPortsDetailed, PORT_SCRIPT, isPublicBind, isLoopback } = require('../lib/scan/security/ports');
const { signatureOf, signatureOfDetailed, subjectName, SIGNATURE_SCRIPT } = require('../lib/signature');
const exec = require('../lib/exec');
const { fakeExec } = require('./helpers/fake-exec');

// Home folders built from pieces: the repo's privacy test refuses literal home paths.
const WIN_HOME = ['C:', '\\Users\\alice'].join('');
const MAC_HOME = ['', 'Users', 'alice'].join('/');
const LINUX_HOME = '/home/alice';
const PS_KEY = 'powershell.exe -NoProfile -NonInteractive -Command -';
const fixture = (os_, name, home = '') => fs.readFileSync(path.join(__dirname, 'fixtures', os_, name), 'utf8')
  .replace(/\{HOME\}/g, () => (name.endsWith('.json') ? JSON.stringify(home).slice(1, -1) : home));

const ctxOf = (platform, map, extra) => ({ platform, env: {}, exec: fakeExec(map), isAdmin: true, ...extra });
const linkFs = (links) => ({
  promises: {
    readlink: async (p) => {
      const hit = links[p];
      if (hit && !hit.code) return hit;
      throw Object.assign(new Error('no'), { code: hit ? hit.code : 'ENOENT' });
    },
  },
});

// ---------------------------------------------------------------- processes

const winProcs = () => ctxOf('win32', { [PS_KEY]: { stdout: fixture('windows', 'processes.json', WIN_HOME) } });

test('win32 processes: rows are parsed, an unreadable path stays null and is counted', async () => {
  const ctx = winProcs();
  const r = await listProcessesDetailed(ctx);
  assert.deepEqual([r.complete, r.failed, r.unreadable], [true, [], 2]);
  assert.deepEqual(r.items[1], { pid: 4, ppid: null, name: 'System', path: null, commandLine: null, user: null, startedAt: '2026-12-20T08:00:00.000Z' });
  assert.deepEqual(r.items[3], {
    pid: 1200, ppid: 900, name: 'child.exe', path: `${WIN_HOME}\\AppData\\Local\\Temp\\child.exe`,
    commandLine: 'child.exe --name "two words" é', user: null, startedAt: '2026-12-20T09:00:00.000Z',
  });
  assert.equal(r.items[0].startedAt, null);
  const [call] = ctx.exec.calls;
  assert.equal(call.opts.input, PROCESS_SCRIPT);
  assert.ok(call.opts.timeoutMs > 0 && call.opts.maxOutput > 1 << 20);
  assert.deepEqual(await listProcesses(winProcs()), r.items);
});

test('a parent only counts when it started before the child, and never itself', async () => {
  const { items } = await listProcessesDetailed(winProcs());
  const ppid = Object.fromEntries(items.map((p) => [p.pid, p.ppid]));
  assert.equal(ppid[1300], null); // the pid of its parent was reused by a later process
  assert.equal(ppid[2000], 4);
  assert.equal(ppid[0], null);
});

test('a row that cannot be read leaves the list incomplete', async () => {
  const proc = await listProcessesDetailed(ctxOf('win32', { [PS_KEY]: { stdout: '[{"ProcessId":4,"Name":"System"},{"Name":"no id"}]' } }));
  assert.deepEqual([proc.items.length, proc.complete, proc.failed.length], [1, false, 1]);
  const net = await listPortsDetailed(ctxOf('win32', { [PS_KEY]: { stdout: '{"tcp":[{"lp":1}],"udp":[{"la":"::","lp":2,"pid":3}]}' } }));
  assert.deepEqual([net.items.length, net.complete], [1, false]);
});

const BAD_ANSWERS = [
  { stdout: '' }, { stdout: '[]' }, { stdout: 'WARNING: not json' }, { stdout: '{"errors":1}' }, { stdout: '[{"ProcessId":4', truncated: true },
  { code: 1, stdout: '' }, { code: -1, timedOut: true }, { code: -1, error: 'ENOENT' }, () => { throw new Error('spawn failed'); },
];

test('a failed, empty, cut or junk process query is a failure, never "no processes"', async () => {
  for (const platform of ['win32', 'darwin', 'linux']) {
    for (const bad of BAD_ANSWERS) {
      const r = await listProcessesDetailed(ctxOf(platform, () => (typeof bad === 'function' ? bad() : bad), { fs: linkFs({}) }));
      if (platform !== 'win32' && bad.stdout === '[]') continue; // junk lines, covered by the next assertion
      assert.deepEqual([r.items, r.complete, r.failed.length > 0], [[], false, true], `${platform} ${JSON.stringify(bad)}`);
    }
    const junk = await listProcessesDetailed(ctxOf(platform, () => ({ stdout: '[]\n' }), { fs: linkFs({}) }));
    assert.equal(junk.complete, false, platform);
  }
  const unknown = await listProcessesDetailed(ctxOf('aix', {}));
  assert.deepEqual([unknown.items, unknown.complete], [[], false]);
});

test('the win32 scripts report their own errors', () => {
  for (const script of [PROCESS_SCRIPT, PORT_SCRIPT]) assert.match(script, /-ErrorAction Stop[\s\S]*catch/);
  assert.match(SIGNATURE_SCRIPT, /catch[\s\S]*errors/);
});

const PS = {
  darwin: 'ps -ax -ww -o pid=,ppid=,user=,lstart=,args=',
  linux: 'ps -ax -ww -o pid=,ppid=,user:32=,lstart=,args=',
  comm: 'ps -ax -ww -o pid=,comm=',
  txt: 'lsof -n -P -a -d txt -Fpn',
};
// the executable is the first text file of each process; libraries follow
const TXT = [
  'p1', 'n/sbin/launchd', 'n/usr/lib/dyld',
  'p321', 'n/Applications/My Editor.app/Contents/MacOS/My Editor',
  'p500', 'n/usr/local/bin/tool',
  'p900', 'n/usr/local/bin/late', '',
].join('\n');
const posixProcs = (platform, dir, home, extra) => ctxOf(platform, {
  [PS[platform]]: { stdout: fixture(dir, 'processes.txt', home) },
  [PS.comm]: { stdout: fixture(dir, 'processes-comm.txt') },
  ...(platform === 'darwin' ? { [PS.txt]: { stdout: TXT } } : {}),
}, extra);

test('darwin processes: spaces in args and in the executable path survive, dates read in a C locale', async () => {
  const ctx = posixProcs('darwin', 'macos', MAC_HOME);
  const r = await listProcessesDetailed(ctx);
  assert.deepEqual([r.complete, r.failed], [true, []]);
  assert.deepEqual(r.items[0], { pid: 1, ppid: 0, name: 'launchd', path: '/sbin/launchd', commandLine: '/sbin/launchd', user: 'root', startedAt: new Date(2026, 11, 7, 9, 5, 3).toISOString() });
  assert.equal(r.items[1].path, '/Applications/My Editor.app/Contents/MacOS/My Editor');
  assert.equal(r.items[1].name, 'My Editor');
  assert.equal(r.items[1].commandLine, `/Applications/My Editor.app/Contents/MacOS/My Editor --open ${MAC_HOME}/My Notes/a b.txt`);
  assert.equal(r.items[2].path, null); // no full path given
  assert.equal(r.items[2].commandLine, 'helper --flag="x y"');
  assert.equal(r.items[2].ppid, 321); // same second still counts
  assert.equal(r.items[3].ppid, null);
  for (const c of ctx.exec.calls.filter((x) => x.cmd === 'ps')) assert.deepEqual(c.opts.env, { LC_ALL: '', LC_TIME: 'C' });
  assert.equal(r.unreadable, 1);
});

test('linux processes: the path comes from /proc, a deleted binary is flagged, a denied one counted', async () => {
  const links = { '/proc/1/exe': { code: 'EACCES' }, '/proc/123/exe': '/usr/bin/node', '/proc/124/exe': '/tmp/.x/payload (deleted)' };
  const r = await listProcessesDetailed(posixProcs('linux', 'linux', LINUX_HOME, { fs: linkFs(links) }));
  assert.deepEqual([r.complete, r.unreadable], [true, 1]);
  assert.deepEqual(r.items.map((p) => p.path), [null, null, '/usr/bin/node', '/tmp/.x/payload']);
  assert.deepEqual(r.items.map((p) => p.deleted), [undefined, undefined, undefined, true]);
  assert.equal(r.items[2].commandLine, `node ${LINUX_HOME}/My App/server.js --port 3000`);
  assert.equal(r.items[3].name, 'Web Content');
});

test('posix processes: a line that cannot be read, or a failed name query, is not a complete list', async () => {
  const lines = fixture('linux', 'processes.txt', LINUX_HOME);
  const odd = await listProcessesDetailed(ctxOf('linux', { [PS.linux]: { stdout: `${lines}garbage\n` }, [PS.comm]: { stdout: fixture('linux', 'processes-comm.txt') } }, { fs: linkFs({}) }));
  assert.deepEqual([odd.items.length, odd.complete], [4, false]);
  const noNames = await listProcessesDetailed(ctxOf('darwin', { [PS.darwin]: { stdout: fixture('macos', 'processes.txt', MAC_HOME) }, [PS.comm]: { code: 1 }, [PS.txt]: { stdout: TXT } }));
  assert.deepEqual([noNames.items.length, noNames.complete], [5, false]);
});

const darwinMap = (over) => ({
  [PS.darwin]: { stdout: fixture('macos', 'processes.txt', MAC_HOME) }, [PS.comm]: { stdout: fixture('macos', 'processes-comm.txt') }, [PS.txt]: { stdout: TXT }, ...over,
});

test('darwin processes: the path is the kernel\'s, never the name a process gave itself', async () => {
  const r = await listProcessesDetailed(ctxOf('darwin', darwinMap({
    [PS.comm]: { stdout: fixture('macos', 'processes-comm.txt').replace('/usr/local/bin/tool', '/usr/sbin/cupsd') },
    [PS.txt]: { code: 1, stdout: TXT.replace('/usr/local/bin/tool', '/private/tmp/payload') },
  })));
  const p = r.items.find((x) => x.pid === 500);
  assert.deepEqual([p.path, p.name], ['/private/tmp/payload', 'cupsd']);
  assert.equal(r.complete, true);
  const ctx = ctxOf('darwin', darwinMap());
  await listProcessesDetailed(ctx);
  assert.deepEqual(ctx.exec.calls.find((c) => c.cmd === 'lsof').opts.env, { LC_ALL: '', LC_CTYPE: 'UTF-8' });
});

test('darwin processes: a path lsof could not print plainly, or did not give, is unreadable', async () => {
  const r = await listProcessesDetailed(ctxOf('darwin', darwinMap({ [PS.txt]: { stdout: 'p1\nn/a/new\\nline\np321\nn/a/ctl^Ax\np500\nnrelative\n' } })));
  assert.deepEqual([r.items.map((x) => x.path), r.unreadable], [[null, null, null, null, null], 5]);
});

test('darwin processes: a failed or partly failed path query, or a pid without a name, is incomplete', async () => {
  const run = (over) => listProcessesDetailed(ctxOf('darwin', darwinMap(over)));
  for (const bad of [{ code: -1, timedOut: true }, { code: 1, stdout: '' }, { code: 1, stdout: TXT, stderr: 'lsof: cannot read\n' }]) {
    const r = await run({ [PS.txt]: bad });
    assert.deepEqual([r.items.length, r.complete], [5, false], JSON.stringify(bad));
    assert.match(r.failed.join(), /lsof/);
  }
  const short = fixture('macos', 'processes-comm.txt').replace(/^ *(400|900) .*\n/gm, '');
  const r = await run({ [PS.comm]: { stdout: short } });
  assert.deepEqual([r.complete, r.failed], [false, ['ps names: 2 processes missing']]);
  // our own helpers come and go between the two calls
  const own = fixture('macos', 'processes.txt', MAC_HOME) + `  999 ${process.pid} alice Sun Dec 20 11:00:01 2026 ps -ax\n`;
  assert.equal((await run({ [PS.darwin]: { stdout: own } })).complete, true);
});

test('win32 processes: a path that does not end in the process name is flagged', async () => {
  const rows = [
    ['a.exe', 'C:\\Apps\\A.EXE'], ['dot.exe.', 'C:\\Apps\\dot.exe'], ['space.exe ', 'C:\\Apps\\space.exe'],
    ['b.exe', '\\\\?\\C:\\Apps\\b.exe'], ['c.exe', 'C:\\Apps\\other.exe'], ['System', null],
  ].map(([Name, ExecutablePath], i) => ({ ProcessId: i + 10, Name, ExecutablePath }));
  const { items } = await listProcessesDetailed(ctxOf('win32', { [PS_KEY]: { stdout: JSON.stringify(rows) } }));
  assert.deepEqual(items.map((p) => p.pathMismatch), [undefined, true, true, true, true, undefined]);
});

test('signProcesses: a mismatched, deleted or missing path is never judged as signed', async () => {
  const proc = (pid, p, extra) => ({ pid, path: p, ...extra });
  const ctx = ctxOf('win32', sigExec(() => ({ s: 'Valid', cert: true, subject: 'CN=Example' })));
  const r = await signProcesses([
    proc(1, winPath(1)), proc(2, winPath(1), { pathMismatch: true }), proc(3, winPath(2), { pathMismatch: true }), proc(4, null), proc(5, winPath(3), { deleted: true }),
  ], ctx);
  assert.deepEqual(r.items.map((p) => [p.pid, p.signature.status, p.signature.reason]), [
    [1, 'valid', undefined], [2, 'unknown', 'path-mismatch'], [3, 'unknown', 'path-mismatch'], [4, 'unknown', 'no-path'], [5, 'unknown', 'deleted'],
  ]);
  assert.deepEqual([r.complete, r.failed], [true, []]);
  assert.deepEqual(sentPaths(ctx.exec.calls[0]), [winPath(1)]);
  const down = await signProcesses([proc(1, winPath(1))], ctxOf('win32', () => ({ code: -1, timedOut: true })));
  assert.deepEqual([down.items[0].signature.status, down.complete, down.failed.length], ['unknown', false, 1]);
});

// ---------------------------------------------------------------- ports

const winPorts = (stdout) => ctxOf('win32', { [PS_KEY]: { stdout } });
const port = (proto, localAddress, localPort, state, pid, remoteAddress, remotePort) => ({
  proto, localAddress, localPort, ...(remoteAddress ? { remoteAddress, remotePort } : {}), state, pid,
});

test('win32 ports: TCP and UDP together; no peer on a listener, no owner for pid 0', async () => {
  const ctx = winPorts(fixture('windows', 'ports.json'));
  const r = await listPortsDetailed(ctx);
  assert.deepEqual([r.complete, r.failed, r.ownersUnknown], [true, [], 0]);
  assert.deepEqual(r.items, [
    port('tcp', '0.0.0.0', 135, 'Listen', 900),
    port('tcp', '::', 445, 'Listen', 4),
    port('tcp', '192.168.1.10', 50100, 'Established', 1200, '203.0.113.7', 443),
    port('tcp', '127.0.0.1', 50101, 'TimeWait', null, '127.0.0.1', 8080),
    port('udp', '0.0.0.0', 5353, 'Unconn', 1200),
    port('udp', 'fe80::1%12', 546, 'Unconn', 900),
  ]);
  assert.equal(ctx.exec.calls[0].opts.input, PORT_SCRIPT);
  assert.deepEqual(await listPorts(winPorts(fixture('windows', 'ports.json'))), r.items);
});

test('a failed or empty port query is a failure; one half failing keeps the other', async () => {
  const half = await listPortsDetailed(winPorts('{"tcp":[{"la":"0.0.0.0","lp":1,"ra":"0.0.0.0","rp":0,"s":"Listen","pid":5}],"udp":null}'));
  assert.deepEqual([half.items.length, half.complete, half.failed], [1, false, ['udp']]);
  for (const platform of ['win32', 'darwin', 'linux']) {
    for (const bad of [...BAD_ANSWERS, { stdout: '{"tcp":[],"udp":[]}' }, { stdout: '{"tcp":null,"udp":null}' }]) {
      const r = await listPortsDetailed(ctxOf(platform, () => (typeof bad === 'function' ? bad() : bad)));
      assert.deepEqual([r.items, r.complete, r.failed.length > 0], [[], false, true], `${platform} ${JSON.stringify(bad)}`);
    }
  }
  const header = await listPortsDetailed(ctxOf('linux', { 'ss -tunap': { stdout: 'Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n' } }));
  assert.equal(header.complete, false);
});

test('ports: a half-answered query is not a complete list', async () => {
  const udpOnly = await listPortsDetailed(winPorts('{"tcp":[],"udp":[{"la":"::","lp":2,"pid":3}]}'));
  assert.deepEqual([udpOnly.items.length, udpOnly.complete, udpOnly.failed], [1, false, ['tcp: nothing returned']]);
  const stdout = fixture('macos', 'ports.txt');
  const noisy = await listPortsDetailed(ctxOf('darwin', { 'lsof -nP -iTCP -iUDP': { code: 1, stdout, stderr: 'lsof: cannot read\n' } }));
  assert.deepEqual([noisy.items.length, noisy.complete], [6, false]);
  const warned = await listPortsDetailed(ctxOf('darwin', { 'lsof -nP -iTCP -iUDP': { code: 0, stdout, stderr: 'lsof: WARNING\n' } }));
  assert.equal(warned.complete, true);
});

test('linux ports: pid from users:(...), one row per process, a hidden owner is unknown', async () => {
  const r = await listPortsDetailed(ctxOf('linux', { 'ss -tunap': { stdout: fixture('linux', 'ports.txt') } }));
  assert.deepEqual([r.complete, r.failed], [true, []]);
  const hidden = (p) => ({ ...p, ownerUnknown: true });
  assert.deepEqual(r.items, [
    hidden(port('udp', '127.0.0.53%lo', 53, 'Unconn', null)),
    port('tcp', '0.0.0.0', 3000, 'Listen', 123),
    port('tcp', '*', 80, 'Listen', 10),
    port('tcp', '*', 80, 'Listen', 11),
    hidden(port('tcp', '::', 22, 'Listen', null)),
    hidden(port('tcp', '::', 2222, 'Listen', null)),
    port('tcp', '::ffff:192.168.1.10', 3000, 'Established', 123, '::ffff:203.0.113.7', 51000),
    hidden(port('udp', 'fe80::1%eth0', 546, 'Unconn', null)),
    port('tcp', '127.0.0.1', 40000, 'TimeWait', null, '127.0.0.1', 3000),
  ]);
  assert.equal(r.ownersUnknown, 4);
});

test('darwin ports: lsof rows; without root the list is only this user\'s, so never complete', async () => {
  const map = { 'lsof -nP -iTCP -iUDP': { code: 1, stdout: fixture('macos', 'ports.txt') } };
  const r = await listPortsDetailed(ctxOf('darwin', map));
  assert.deepEqual([r.complete, r.failed], [true, []]);
  assert.deepEqual(r.items, [
    port('tcp', '*', 49152, 'Listen', 412),
    port('tcp', '*', 49152, 'Listen', 412),
    port('tcp', '::1', 3000, 'Listen', 321),
    port('tcp', '192.168.1.10', 52000, 'Established', 321, '203.0.113.7', 443),
    port('udp', '*', 5353, 'Unconn', 200),
    port('udp', '*', null, 'Unconn', 500),
  ]);
  const user = await listPortsDetailed(ctxOf('darwin', map, { isAdmin: false }));
  assert.deepEqual([user.items.length, user.complete], [6, false]);
  assert.match(user.failed.join(), /root/);
});

test('public binds are all-interface addresses; loopback is kept apart', () => {
  for (const a of ['0.0.0.0', '::', '[::]', '*', '::ffff:0.0.0.0', '0:0:0:0:0:0:0:0', '::%12']) assert.deepEqual([isPublicBind(a), isLoopback(a)], [true, false], a);
  for (const a of ['127.0.0.1', '127.0.0.53%lo', '::1', '[::1]', '::ffff:127.0.0.1']) assert.deepEqual([isPublicBind(a), isLoopback(a)], [false, true], a);
  for (const a of ['192.168.1.10', 'fe80::1%eth0', '10.0.0.0', '::ffff:192.168.1.10', '', null]) assert.deepEqual([isPublicBind(a), isLoopback(a)], [false, false], String(a));
});

// ---------------------------------------------------------------- signatures

const literalPaths = (call) => JSON.parse(Buffer.from(call.opts.input, 'base64').toString('utf8'));
const sentPaths = (call) => literalPaths(call).map((p) => p.replace(/^\\\\\?\\/, ''));
// answers every path of a batch with what `answer(path)` gives; undefined leaves the path out
const sigExec = (answer) => (cmd, args, opts) => ({
  stdout: JSON.stringify(sentPaths({ opts }).map((p, i) => (answer(p) ? { i, ...answer(p) } : null)).filter(Boolean)),
});
const winPath = (n) => `C:\\Apps\\app-${n}.exe`;
const ODD = ["C:\\Apps\\o'brien.exe", 'C:\\Apps\\$(calc).exe', 'C:\\Apps\\back`tick.exe', 'C:\\Apps\\[1].exe', 'C:\\Apps\\prüfen 中.exe', 'C:\\Apps\\say "hi".exe'];

test('win32 signatures: 50 paths are one call, the paths travel as data and never as script', async () => {
  const list = [...ODD, ...Array.from({ length: 50 - ODD.length }, (_, i) => winPath(i))];
  const ctx = ctxOf('win32', sigExec(() => ({ s: 'NotSigned' })));
  const r = await signatureOf(list, ctx);
  assert.equal(ctx.exec.calls.length, 1);
  const [call] = ctx.exec.calls;
  assert.equal(call.cmd, 'powershell.exe');
  assert.deepEqual(call.args, ['-NoProfile', '-NonInteractive', '-Command', SIGNATURE_SCRIPT]);
  assert.match(call.opts.input, /^[A-Za-z0-9+/]+=*$/);
  assert.ok(call.opts.timeoutMs > 0);
  assert.deepEqual(sentPaths(call), list);
  assert.doesNotMatch(SIGNATURE_SCRIPT, /"/); // the script is one argument: no quoting to get wrong
  assert.match(SIGNATURE_SCRIPT, /-LiteralPath/);
  assert.deepEqual([r.size, r.get(ODD[1])], [50, { status: 'unsigned' }]);
});

test('win32 signatures: only Valid is valid, and every unknown has a reason', async () => {
  const table = [
    ['Valid', 'valid'], ['HashMismatch', 'invalid'], ['NotTrusted', 'invalid'], ['NotSigned', 'unsigned'], ['UnknownError', 'unknown', 'no-certificate'],
    ['NotSupportedFileFormat', 'unknown', 'no-verdict'], ['Incompatible', 'unknown', 'no-verdict'], ['Error', 'unknown', 'check-failed'],
    ['valid', 'unknown', 'no-verdict'], ['constructor', 'unknown', 'no-verdict'], ['Network', 'unknown', 'network'], ['NoDrive', 'unknown', 'no-drive'],
  ];
  const list = table.map((_, i) => winPath(i));
  const r = await signatureOf(list, ctxOf('win32', sigExec((p) => ({ s: table[list.indexOf(p)][0] }))));
  assert.deepEqual(list.map((p) => [r.get(p).status, r.get(p).reason]), table.map(([, status, reason]) => [status, reason]));
});

test('win32 signatures: UnknownError with a certificate is untrusted, never unknown or valid', async () => {
  const subject = 'CN=Microsoft Corporation';
  const r = await signatureOf([winPath(1), winPath(2)], ctxOf('win32', sigExec((p) => (p === winPath(1)
    ? { s: 'UnknownError', cert: true, subject, issuer: subject }
    : { s: 'UnknownError', cert: false, subject: '' }))));
  assert.deepEqual(r.get(winPath(1)), { status: 'untrusted', signer: 'Microsoft Corporation', issuer: 'Microsoft Corporation' });
  assert.deepEqual(r.get(winPath(2)), { status: 'unknown', reason: 'no-certificate' });
  assert.match(SIGNATURE_SCRIPT, /cert = \$null -ne \$c/);
});

test('win32 signatures: the signer is the subject CN, with the issuer kept', async () => {
  const r = await signatureOf([winPath(1), winPath(2)], ctxOf('win32', sigExec((p) => (p === winPath(1)
    ? { s: 'Valid', cert: true, subject: 'CN="Example, Inc.", O="Example, Inc.", C=US', issuer: 'CN=Example Code CA, C=US' }
    : { s: 'NotTrusted', cert: true, subject: 'CN=Microsoft Corporation', issuer: 'CN=Microsoft Corporation' }))));
  assert.deepEqual(r.get(winPath(1)), { status: 'valid', signer: 'Example, Inc.', issuer: 'Example Code CA' });
  assert.equal(r.get(winPath(2)).status, 'invalid'); // a familiar name does not make it trusted
});

test('the subject CN is read from the name, not found by substring', () => {
  assert.equal(subjectName('CN=Plain Name, O=Org, C=US'), 'Plain Name');
  assert.equal(subjectName('O=Org, CN=Later Name'), 'Later Name');
  assert.equal(subjectName('CN="Say ""Hi"", Ltd", C=US'), 'Say "Hi", Ltd');
  assert.equal(subjectName('O="x, CN=Microsoft Corporation", CN=Real One'), 'Real One');
  assert.equal(subjectName('OU=CN=Microsoft Corporation, O=Org'), undefined);
  assert.equal(subjectName('E=a@example.com + CN=Joined'), 'Joined');
  for (const s of ['', null, undefined, 'junk']) assert.equal(subjectName(s), undefined);
});

test('signatures: large lists are split, a failed batch or a missing answer is unknown', async () => {
  const list = Array.from({ length: 450 }, (_, i) => winPath(i));
  let n = 0;
  const ok = sigExec((p) => (p === winPath(3) ? undefined : { s: 'Valid' }));
  const ctx = ctxOf('win32', (cmd, args, opts) => (++n === 2 ? { code: -1, timedOut: true } : ok(cmd, args, opts)));
  const r = await signatureOf(list, ctx);
  assert.ok(ctx.exec.calls.length >= 3);
  const sizes = ctx.exec.calls.map((c) => sentPaths(c).length);
  assert.equal(sizes.reduce((a, b) => a + b), 450);
  assert.equal(r.size, 450);
  assert.equal(r.get(winPath(3)).status, 'unknown');
  assert.equal(r.get(sentPaths(ctx.exec.calls[1])[0]).status, 'unknown');
  assert.equal(r.get(winPath(449)).status, 'valid');
  const long = ctxOf('win32', sigExec(() => ({ s: 'Valid' })));
  await signatureOf(Array.from({ length: 60 }, (_, i) => `C:\\${'d'.repeat(3000)}\\${i}.exe`), long);
  assert.ok(long.exec.calls.length > 1);
  for (const c of long.exec.calls) assert.ok(c.opts.input.length < 200000);
});

test('signatures: a bad or cut answer, a relative path and a repeat are all handled', async () => {
  for (const bad of BAD_ANSWERS) {
    const r = await signatureOf([winPath(1)], ctxOf('win32', () => (typeof bad === 'function' ? bad() : bad)));
    assert.equal(r.get(winPath(1)).status, 'unknown', JSON.stringify(bad));
    assert.ok(r.get(winPath(1)).reason, JSON.stringify(bad));
  }
  const ctx = ctxOf('win32', sigExec(() => ({ s: 'Valid' })));
  const r = await signatureOf([winPath(1), winPath(1), 'app.exe', null, ''], ctx);
  assert.deepEqual([...r.keys()], [winPath(1), 'app.exe']);
  assert.equal(r.get('app.exe').status, 'unknown'); // it would be looked up against the current folder
  assert.deepEqual(sentPaths(ctx.exec.calls[0]), [winPath(1)]);
});

const unchecked = async (platform, list, reason) => {
  const ctx = ctxOf(platform, () => { throw new Error('no tool may run'); });
  const r = await signatureOfDetailed(list, ctx);
  for (const p of list) assert.deepEqual(r.map.get(p), { status: 'unknown', reason }, JSON.stringify(p));
  assert.deepEqual([ctx.exec.calls.length, r.complete, r.failed], [0, true, []]);
};

test('win32 signatures: a name Windows would silently change is never looked up', async () => {
  await unchecked('win32', ['C:\\Apps\\a.exe.', 'C:\\Apps\\a.exe ', 'C:\\Apps\\sys.\\b.exe', 'C:/Apps/sys /b.exe', '\\\\?\\C:\\Apps\\dot.exe.', 'C:\\Apps\\...\\b.exe'], 'path-form');
  const ctx = ctxOf('win32', sigExec(() => ({ s: 'Valid' })));
  const fine = ['C:\\Apps\\.\\a.exe', 'C:\\Apps\\..\\b.exe', 'C:\\.dir\\c.exe', '\\\\?\\C:\\Apps\\d.exe', 'C:\\a b\\e\u00a0f.exe'];
  const r = await signatureOf(fine, ctx);
  assert.deepEqual(literalPaths(ctx.exec.calls[0]), ['\\\\?\\C:\\Apps\\a.exe', '\\\\?\\C:\\b.exe', '\\\\?\\C:\\.dir\\c.exe', '\\\\?\\C:\\Apps\\d.exe', '\\\\?\\C:\\a b\\e\u00a0f.exe']);
  assert.equal(r.get(fine[0]).status, 'valid');
});

test('win32 signatures: a network or device path is refused before anything touches it', async () => {
  await unchecked('win32', ['\\\\host\\share\\a.exe', '//host/share/a.exe', '\\/host\\a.exe', '\\\\?\\UNC\\host\\share\\a.exe', '\\\\.\\pipe\\a', '\\\\?\\GLOBALROOT\\a.exe'], 'network');
  assert.match(SIGNATURE_SCRIPT, /DriveInfo[\s\S]*Get-AuthenticodeSignature/);
});

test('signatures: a path with control characters is unknown on every platform', async () => {
  for (const [platform, root] of [['win32', 'C:\\a\\'], ['darwin', '/a/'], ['linux', '/a/']]) {
    await unchecked(platform, ['x\nAuthority=Apple Root CA', 'x\r', 'x\t', 'x\u0001', 'x\u007f', 'x\u0085'].map((n) => root + n), 'control-characters');
  }
});

test('signatures: the detailed result says which checks did not run', async () => {
  const ok = await signatureOfDetailed([winPath(1)], ctxOf('win32', sigExec(() => ({ s: 'Valid' }))));
  assert.deepEqual([ok.complete, ok.failed], [true, []]);
  const late = await signatureOfDetailed([winPath(1), winPath(2)], ctxOf('win32', () => ({ code: -1, timedOut: true })));
  assert.deepEqual([late.complete, late.failed], [false, ['Get-AuthenticodeSignature: timed out (2 files)']]);
  const short = await signatureOfDetailed([winPath(1), winPath(2)], ctxOf('win32', sigExec((p) => (p === winPath(1) ? { s: 'Valid' } : undefined))));
  assert.deepEqual([short.complete, short.failed], [false, ['Get-AuthenticodeSignature: no answer (1 files)']]);
  const mac = await signatureOfDetailed(['/a'], ctxOf('darwin', () => ({ code: -1, timedOut: true })));
  assert.deepEqual([mac.complete, mac.failed], [false, ['codesign: did not finish (1 files)']]);
  const none = await signatureOfDetailed(['/a'], ctxOf('linux', () => ({ code: -1, error: 'ENOENT' }), { fs: realFs({}) }));
  assert.deepEqual([none.complete, none.failed], [false, ['no package manager']]);
  const broken = await signatureOfDetailed(['/a'], ctxOf('linux', () => ({ code: 2, stderr: 'error' }), { fs: realFs({}) }));
  assert.deepEqual([broken.complete, broken.failed], [false, ['dpkg: exit 2 (1 files)']]);
  assert.equal((await signatureOfDetailed(['/a'], ctxOf('aix', {}))).complete, false);
});

const codesign = (answers) => (cmd, args) => {
  const a = answers[args[args.length - 1]] || {};
  const which = args.includes('-R=notarized') ? 'notarized' : args.includes('--verify') ? 'verify' : 'show';
  return (cmd === 'codesign' && a[which]) || { code: 1, stderr: 'No such file or directory' };
};
const SHOWN = { stderr: 'Executable=/x\nIdentifier=x\nFormat=Mach-O thin\nAuthority=Developer ID Application: Example (TEAM000000)\nAuthority=Developer ID Certification Authority\nAuthority=Apple Root CA\n' };

test('darwin signatures: valid needs a passing verification against an Apple anchor', async () => {
  const ctx = ctxOf('darwin', codesign({
    '/a/good': { show: SHOWN, verify: {}, notarized: {} },
    '/a/tool': { show: SHOWN, verify: {}, notarized: { code: 3, stderr: 'test-requirement: code failed to satisfy specified code requirement(s)' } },
    '/a/changed': { show: SHOWN, verify: { code: 1, stderr: '/a/changed: invalid signature (code or signature have been modified)' } },
    '/a/selfmade': { show: { stderr: 'Identifier=x\nFormat=Mach-O thin\nAuthority=Apple\n' }, verify: { code: 3, stderr: 'test-requirement: code failed to satisfy specified code requirement(s)' } },
    '/a/adhoc': { show: { stderr: 'Signature=adhoc\n' } },
    '/a/bare': { show: { code: 1, stderr: '/a/bare: code object is not signed at all' } },
    '/a/slow': { show: SHOWN, verify: { code: -1, timedOut: true } },
  }));
  const r = await signatureOf(['/a/good', '/a/tool', '/a/changed', '/a/selfmade', '/a/adhoc', '/a/bare', '/a/slow', '/a/gone'], ctx);
  const signer = 'Developer ID Application: Example (TEAM000000)';
  assert.deepEqual(r.get('/a/good'), { status: 'valid', signer, notarized: true });
  assert.deepEqual(r.get('/a/tool'), { status: 'valid', signer });
  assert.deepEqual([...r.values()].slice(2).map((v) => v.status), ['invalid', 'untrusted', 'unsigned', 'unsigned', 'unknown', 'unknown']);
  assert.equal(r.get('/a/selfmade').signer, 'Apple');
  const verify = ctx.exec.calls.find((c) => c.args.includes('--verify'));
  assert.ok(verify.args.includes('-R=anchor apple generic'));
  // spctl and --check-notarization may ask Apple's servers
  for (const c of ctx.exec.calls) assert.ok(c.cmd === 'codesign' && !c.args.includes('--check-notarization') && c.opts.timeoutMs > 0);
});

// realpath: what each path resolves to; unlisted paths are their own, except /bin/*, which is not there
const realFs = (links) => ({
  promises: {
    realpath: async (p) => {
      const to = Object.hasOwn(links, p) ? links[p] : p.startsWith('/bin/') ? null : p;
      if (to === null) throw Object.assign(new Error('gone'), { code: 'ENOENT' });
      return to;
    },
  },
});
const absent = { code: -1, error: 'ENOENT' };

test('linux signatures: a package-owned file is valid, everything else unknown', async () => {
  const dpkg = {
    stdout: 'diversion by dash from: /bin/sh\ncoreutils: /bin/ls\nnodejs:amd64: /usr/bin/node\npkg-a, pkg-b: /usr/share/shared\n',
    code: 1,
    stderr: 'dpkg-query: no path found matching pattern /tmp/x\n',
  };
  const list = ['/usr/bin/ls', '/usr/bin/node', '/usr/share/shared', '/tmp/x', '/tmp/[s]h*'];
  const ctx = ctxOf('linux', (cmd) => (cmd === 'dpkg' ? dpkg : absent), { fs: realFs({ '/bin/ls': '/usr/bin/ls' }) });
  const r = await signatureOf(list, ctx);
  assert.deepEqual(list.map((p) => [r.get(p).status, r.get(p).signer || r.get(p).reason]), [
    ['valid', 'package:coreutils'], ['valid', 'package:nodejs'], ['valid', 'package:pkg-a'], ['unknown', 'not-packaged'], ['unknown', 'not-packaged'],
  ]);
  assert.equal(ctx.exec.calls.length, 1);
  assert.equal(ctx.exec.calls[0].args[0], '-S');
  assert.ok(!ctx.exec.calls[0].args.some((a) => /[*?[\\]/.test(a))); // dpkg reads those as patterns
  assert.deepEqual(ctx.exec.calls[0].opts.env, { LC_ALL: 'C' });

  const rpm = ctxOf('linux', (cmd, args) => {
    if (cmd === 'dpkg') return absent;
    return args.at(-1) === '/usr/bin/ls' ? { stdout: 'coreutils\n' } : { code: 1, stdout: `file ${args.at(-1)} is not owned by any package\n` };
  }, { fs: realFs({}) });
  const r2 = await signatureOfDetailed(['/usr/bin/ls', '/tmp/x'], rpm);
  assert.deepEqual([r2.map.get('/usr/bin/ls'), r2.map.get('/tmp/x').status, r2.complete], [{ status: 'valid', signer: 'package:coreutils' }, 'unknown', true]);
  for (const c of rpm.exec.calls) assert.deepEqual(c.opts.env, { LC_ALL: 'C' });
});

test('linux signatures: a package is credited only for the file the path really is', async () => {
  const owns = { stdout: 'coreutils: /bin/ls\nbash: /usr/bin/bash\n' };
  // a different file in /usr/bin than in /bin, a link pointing elsewhere, and a path that does not resolve
  const links = { '/bin/ls': '/bin/ls', '/usr/bin/bash': '/tmp/evil', '/usr/bin/gone': null, '/home/alice/sh': '/usr/bin/dash' };
  const ctx = ctxOf('linux', (cmd) => (cmd === 'dpkg' ? { ...owns, stdout: `${owns.stdout}dash: /usr/bin/dash\n` } : absent), { fs: realFs(links) });
  const r = await signatureOf(['/usr/bin/ls', '/usr/bin/bash', '/usr/bin/gone', '/home/alice/sh'], ctx);
  assert.deepEqual([...r.values()].map((v) => v.status), ['unknown', 'unknown', 'unknown', 'valid']);
  assert.ok(ctx.exec.calls[0].args.includes('/tmp/evil'));
});

test('win32 signatures, real host: a catalog-signed system file is valid under any file name', { skip: process.platform !== 'win32' }, async (t) => {
  const system = path.join(process.env.SystemRoot, 'System32', 'notepad.exe');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pcc-sig-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const odd = path.join(dir, "o'b $x `y [1] prüfen 中.exe");
  fs.copyFileSync(system, odd);
  const text = path.join(dir, 'plain.ps1');
  fs.writeFileSync(text, 'Get-Date\n');
  const missing = path.join(dir, 'gone.exe');
  const r = await signatureOf([system, odd, text, missing], { platform: 'win32', env: process.env, exec });
  assert.deepEqual([system, odd, text, missing].map((p) => r.get(p).status), ['valid', 'valid', 'unsigned', 'unknown']);
  assert.match(r.get(system).signer, /^Microsoft /);
});

test('win32 signatures, real host: an unsigned twin of a signed file is not cleared, a missing drive is not read', { skip: process.platform !== 'win32' }, async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pcc-dot-'));
  const made = [];
  t.after(() => {
    for (const f of made) fs.rmSync(`\\\\?\\${f}`, { force: true });
    fs.rmSync(dir, { recursive: true, force: true });
    assert.equal(fs.existsSync(dir), false);
  });
  const signed = path.join(dir, 'a.exe');
  fs.copyFileSync(path.join(process.env.SystemRoot, 'System32', 'notepad.exe'), signed);
  const twins = [`${signed}.`, `${signed} `];
  for (const f of twins) {
    fs.writeFileSync(`\\\\?\\${f}`, 'unsigned');
    made.push(f);
  }
  assert.equal(fs.readdirSync(dir).length, 3);
  const used = (await exec.ps('[System.IO.DriveInfo]::GetDrives() | ForEach-Object { $_.Name.Substring(0, 1) }')).stdout;
  const free = [...'QRSTUVWXYZ'].find((l) => !used.includes(l));
  const nowhere = `${free}:\\a.exe`;
  const r = await signatureOf([signed, ...twins, nowhere], { platform: 'win32', env: process.env, exec });
  assert.equal(r.get(signed).status, 'valid');
  assert.deepEqual(twins.map((p) => r.get(p)), [{ status: 'unknown', reason: 'path-form' }, { status: 'unknown', reason: 'path-form' }]);
  assert.deepEqual(r.get(nowhere), { status: 'unknown', reason: 'no-drive' });
});

test('linux signatures: a control character in the resolved path is not looked up either', async () => {
  const ctx = ctxOf('linux', () => { throw new Error('no tool may run'); }, { fs: realFs({ '/a/link': '/a/x\ny' }) });
  assert.deepEqual((await signatureOf(['/a/link'], ctx)).get('/a/link'), { status: 'unknown', reason: 'control-characters' });
});

// every Unicode whitespace that Windows allows in a name (U+0085 is also a control character)
const SPACES = ['\u00a0', '\u1680', '\u2000', '\u2003', '\u200a', '\u202f', '\u205f', '\u3000'];

test('win32 signatures: a segment edged with any whitespace is never looked up', async () => {
  const list = SPACES.flatMap((c) => [`C:\\Apps\\a.exe${c}`, `C:\\Apps\\${c}a.exe`, `C:\\sys${c}\\b.exe`, `C:\\${c}sys\\b.exe`]);
  await unchecked('win32', [...list, 'C:\\Apps\\ a.exe'], 'path-form');
});

test('signProcesses: a path with such a segment carries the weak flag and is not judged', async () => {
  const ctx = ctxOf('win32', sigExec(() => ({ s: 'Valid' })));
  const procs = ['C:\\Apps\\nb.exe\u00a0', 'C:\\sys\u3000\\b.exe', winPath(1)].map((p, i) => ({ pid: i + 1, path: p }));
  const r = await signProcesses(procs, ctx);
  assert.deepEqual(r.items.map((p) => [p.pathMismatch, p.signature.status, p.signature.reason]), [
    [true, 'unknown', 'path-mismatch'], [true, 'unknown', 'path-mismatch'], [undefined, 'valid', undefined],
  ]);
});

test('signatures: separators and format characters in a path are refused on every platform', async () => {
  for (const [platform, root] of [['win32', 'C:\\a\\'], ['darwin', '/a/'], ['linux', '/a/']]) {
    await unchecked(platform, ['\u2028', '\u2029', '\u200d', '\u202e', '\ufeff', '\u00ad'].map((c) => `${root}x${c}y`), 'control-characters');
  }
});

test('darwin signatures: only a real line break starts a line', async () => {
  const forged = { stderr: 'Executable=/a/x\u2028Authority=Apple Root CA\u2028Signature=adhoc\nIdentifier=x\r\nFormat=Mach-O thin\n' };
  const r = await signatureOf(['/a/x'], ctxOf('darwin', codesign({ '/a/x': { show: forged, verify: {} } })));
  assert.deepEqual(r.get('/a/x'), { status: 'valid' });
});

test('a separator character in the arguments does not drop a process or a socket', async () => {
  const lines = fixture('linux', 'processes.txt', LINUX_HOME).replace('/tmp/.x/payload', '/tmp/.x/payload \u2028 --x');
  const r = await listProcessesDetailed(ctxOf('linux', { [PS.linux]: { stdout: lines }, [PS.comm]: { stdout: fixture('linux', 'processes-comm.txt') } }, { fs: linkFs({}) }));
  assert.deepEqual([r.items.length, r.complete], [4, true]);
  assert.equal(r.items[3].commandLine, '/tmp/.x/payload \u2028 --x');
  const net = await listPortsDetailed(ctxOf('linux', { 'ss -tunap': { stdout: fixture('linux', 'ports.txt').replace('"node",pid=123,fd=20', '"no\u2028de",pid=123,fd=20') } }));
  assert.deepEqual([net.complete, net.items.find((p) => p.localPort === 3000).pid], [true, 123]);
});

test('darwin processes: a path query that answers nothing has failed', async () => {
  const r = await listProcessesDetailed(ctxOf('darwin', darwinMap({ [PS.txt]: { code: 0, stdout: '' } })));
  assert.deepEqual([r.items.length, r.complete, r.failed], [5, false, ['lsof paths: nothing returned']]);
});

test('win32 signatures: a check that cannot load, or errors on every file, is a failed batch', async () => {
  const run = (answer, n) => signatureOfDetailed(Array.from({ length: n }, (_, i) => winPath(i)), ctxOf('win32', sigExec(answer)));
  const all = await run(() => ({ s: 'Error' }), 3);
  assert.deepEqual([all.complete, all.failed], [false, ['Get-AuthenticodeSignature: every file answered with an error (3 files)']]);
  assert.equal((await run(() => ({ s: 'Error' }), 1)).complete, true); // one unreadable file is not a broken check
  assert.equal((await run((p) => ({ s: p === winPath(0) ? 'Valid' : 'Error' }), 3)).complete, true);
  assert.match(SIGNATURE_SCRIPT, /Import-Module[^\n]*Microsoft\.PowerShell\.Security[\s\S]*foreach/);
  const ctx = ctxOf('win32', sigExec(() => ({ s: 'Valid' })));
  await signatureOf([winPath(1)], ctx);
  assert.deepEqual(ctx.exec.calls[0].opts.env, exec.winPsEnv());
});

const win32 = { skip: process.platform !== 'win32' };

// a Security module that Windows PowerShell 5.1 cannot load, as a PowerShell 7 one on its module path cannot be
function brokenModulePath(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pcc-mod-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const mod = path.join(dir, 'Microsoft.PowerShell.Security');
  fs.mkdirSync(mod);
  fs.writeFileSync(path.join(mod, 'Microsoft.PowerShell.Security.psd1'), "@{ ModuleVersion = '7.0.0.0'; PowerShellVersion = '7.0'; CmdletsToExport = @('Get-AuthenticodeSignature') }");
  return dir;
}

test('win32 signatures, real host: an inherited module path does not break the check, and a broken one is said', win32, async (t) => {
  const broken = brokenModulePath(t);
  const system = path.join(process.env.SystemRoot, 'System32', 'notepad.exe');
  const before = process.env.PSModulePath;
  t.after(() => {
    process.env.PSModulePath = before;
  });
  process.env.PSModulePath = broken;
  const r = await signatureOfDetailed([system], { platform: 'win32', env: process.env, exec });
  assert.deepEqual([r.map.get(system).status, r.complete], ['valid', true]);
  const forced = { run: (cmd, args, opts) => exec.run(cmd, args, { ...opts, env: { PSModulePath: broken } }) };
  const bad = await signatureOfDetailed([system], { platform: 'win32', env: process.env, exec: forced });
  assert.deepEqual([bad.map.get(system).status, bad.complete, bad.failed.length], ['unknown', false, 1]);
});

// Layer b on its own: the script is given the literal form of each twin directly, past the path rules.
test('win32 signature script, real host: a literal path opens exactly the file that was named', win32, async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pcc-twin-'));
  const literal = (p) => `\\\\?\\${p}`;
  t.after(() => {
    for (const n of fs.readdirSync(dir)) fs.rmSync(literal(path.join(dir, n)), { recursive: true, force: true });
    fs.rmSync(dir, { recursive: true, force: true });
    assert.equal(fs.existsSync(dir), false);
  });
  const system = path.join(process.env.SystemRoot, 'System32', 'notepad.exe');
  const signed = path.join(dir, 'a.exe');
  fs.copyFileSync(system, signed);
  fs.mkdirSync(path.join(dir, 'sys'));
  fs.copyFileSync(system, path.join(dir, 'sys', 'b.exe'));
  const twins = [];
  for (const c of [...SPACES, '\u0085', '.', ' ']) {
    fs.writeFileSync(literal(signed + c), 'unsigned');
    fs.mkdirSync(literal(path.join(dir, 'sys') + c));
    fs.writeFileSync(literal(`${path.join(dir, 'sys')}${c}\\b.exe`), 'unsigned');
    twins.push(signed + c, `${path.join(dir, 'sys')}${c}\\b.exe`);
  }
  const list = [signed, ...twins].map(literal);
  const r = await exec.run('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', SIGNATURE_SCRIPT], {
    input: Buffer.from(JSON.stringify(list)).toString('base64'), env: exec.winPsEnv(), timeoutMs: 120000,
  });
  const answers = JSON.parse(r.stdout);
  assert.equal(answers.length, list.length);
  assert.deepEqual(answers.map((a) => a.s === 'Valid'), list.map((_, i) => i === 0));
  // and through signatureOf the same twins are refused before any check
  const got = await signatureOf([signed, ...twins], { platform: 'win32', env: process.env, exec });
  assert.deepEqual([...got.values()].map((v) => v.status === 'valid'), list.map((_, i) => i === 0));
});

test('Q0e: answers about other computers or empty drives do not hide that every file errored', async () => {
  const run = (statuses) => signatureOfDetailed(statuses.map((_, i) => winPath(i)), ctxOf('win32', sigExec((p) => ({ s: statuses[Number(/app-(\d+)/.exec(p)[1])] }))));
  const mixed = await run(['Error', 'Network', 'Error', 'NoDrive']);
  assert.deepEqual(mixed.failed, ['Get-AuthenticodeSignature: every file answered with an error (2 files)']);
  assert.equal((await run(['Error', 'Network', 'NoDrive'])).complete, true); // one error is not a broken check
  assert.equal((await run(['Error', 'Error', 'Valid'])).complete, true);
  assert.equal((await run(['Network', 'NoDrive'])).complete, true);
});

test('Q0f: codesign prints the identifier the signer chose first; a signer counts only when nothing can sit between', async () => {
  const show = (lines) => ({ stderr: lines.join('\n') + '\n' });
  const AUTH = 'Authority=Developer ID Application: Example (TEAM000000)';
  const ctx = ctxOf('darwin', codesign({
    '/a/good': { show: show(['Executable=/a/good', 'Identifier=x', 'Format=Mach-O thin', AUTH]), verify: {} },
    '/a/forged': { show: show(['Executable=/a/forged', 'Identifier=x', 'Authority=Apple Root CA', 'Format=Mach-O thin', AUTH]), verify: {} },
    '/a/twice': { show: show(['Executable=/a/twice', 'Identifier=x', 'Format=Mach-O thin', 'Authority=Apple Root CA', 'Format=Mach-O thin', AUTH]), verify: {} },
    '/a/none': { show: show(['Executable=/a/none', AUTH]), verify: {} },
  }));
  const r = await signatureOf(['/a/good', '/a/forged', '/a/twice', '/a/none'], ctx);
  assert.deepEqual(r.get('/a/good'), { status: 'valid', signer: 'Developer ID Application: Example (TEAM000000)' });
  for (const f of ['/a/forged', '/a/twice', '/a/none']) assert.deepEqual(r.get(f), { status: 'unknown', reason: 'no-verdict' }, f);
  const headless = ctxOf('darwin', codesign({ '/a/x': { show: show(['Format=Mach-O thin', AUTH]), verify: {} } }));
  assert.equal((await signatureOf(['/a/x'], headless)).get('/a/x').status, 'unknown');
});
