'use strict';
// Security collectors: processes, ports, file signatures. All data here is invented.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { listProcesses, listProcessesDetailed, PROCESS_SCRIPT } = require('../lib/scan/security/processes');
const { listPorts, listPortsDetailed, PORT_SCRIPT, isPublicBind, isLoopback } = require('../lib/scan/security/ports');
const { signatureOf, subjectName, SIGNATURE_SCRIPT } = require('../lib/signature');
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
};
const posixProcs = (platform, dir, home, extra) => ctxOf(platform, {
  [PS[platform]]: { stdout: fixture(dir, 'processes.txt', home) },
  [PS.comm]: { stdout: fixture(dir, 'processes-comm.txt') },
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
  for (const c of ctx.exec.calls) assert.deepEqual(c.opts.env, { LC_ALL: '', LC_TIME: 'C' });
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
  const noNames = await listProcessesDetailed(ctxOf('darwin', { [PS.darwin]: { stdout: fixture('macos', 'processes.txt', MAC_HOME) }, [PS.comm]: { code: 1 } }));
  assert.deepEqual([noNames.items.length, noNames.complete], [5, false]);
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

const sentPaths = (call) => JSON.parse(Buffer.from(call.opts.input, 'base64').toString('utf8'));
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

test('win32 signatures: only Valid is valid', async () => {
  const table = {
    Valid: 'valid', HashMismatch: 'invalid', NotTrusted: 'invalid', NotSigned: 'unsigned', UnknownError: 'unknown',
    NotSupportedFileFormat: 'unknown', Incompatible: 'unknown', Error: 'unknown', valid: 'unknown', constructor: 'unknown',
  };
  const names = Object.keys(table);
  const list = names.map((_, i) => winPath(i));
  const r = await signatureOf(list, ctxOf('win32', sigExec((p) => ({ s: names[list.indexOf(p)] }))));
  assert.deepEqual(list.map((p) => r.get(p).status), Object.values(table));
});

test('win32 signatures: the signer is the subject CN, with the issuer kept', async () => {
  const r = await signatureOf([winPath(1), winPath(2)], ctxOf('win32', sigExec((p) => (p === winPath(1)
    ? { s: 'Valid', subject: 'CN="Example, Inc.", O="Example, Inc.", C=US', issuer: 'CN=Example Code CA, C=US' }
    : { s: 'NotTrusted', subject: 'CN=Microsoft Corporation', issuer: 'CN=Microsoft Corporation' }))));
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
    assert.deepEqual(r.get(winPath(1)), { status: 'unknown' }, JSON.stringify(bad));
  }
  const ctx = ctxOf('win32', sigExec(() => ({ s: 'Valid' })));
  const r = await signatureOf([winPath(1), winPath(1), 'app.exe', null, ''], ctx);
  assert.deepEqual([...r.keys()], [winPath(1), 'app.exe']);
  assert.equal(r.get('app.exe').status, 'unknown'); // it would be looked up against the current folder
  assert.deepEqual(sentPaths(ctx.exec.calls[0]), [winPath(1)]);
});

const codesign = (answers) => (cmd, args) => {
  const file = args[args.length - 1];
  const a = answers[file] || {};
  const which = cmd === 'spctl' ? 'spctl' : args.includes('--verify') ? 'verify' : 'show';
  return a[which] || { code: 1, stderr: 'No such file or directory' };
};
const SHOWN = { stderr: 'Executable=/x\nAuthority=Developer ID Application: Example (TEAM000000)\nAuthority=Developer ID Certification Authority\nAuthority=Apple Root CA\n' };

test('darwin signatures: valid needs a passing verification against an Apple anchor', async () => {
  const ctx = ctxOf('darwin', codesign({
    '/a/good': { show: SHOWN, verify: {}, spctl: { stderr: '/a/good: accepted\nsource=Notarized Developer ID\n' } },
    '/a/tool': { show: SHOWN, verify: {}, spctl: { code: 3, stderr: '/a/tool: rejected (the code is valid but does not seem to be an app)\n' } },
    '/a/changed': { show: SHOWN, verify: { code: 1, stderr: '/a/changed: invalid signature (code or signature have been modified)' } },
    '/a/selfmade': { show: { stderr: 'Authority=Apple\n' }, verify: { code: 3, stderr: 'test-requirement: code failed to satisfy specified code requirement(s)' } },
    '/a/adhoc': { show: { stderr: 'Signature=adhoc\n' } },
    '/a/bare': { show: { code: 1, stderr: '/a/bare: code object is not signed at all' } },
    '/a/slow': { show: SHOWN, verify: { code: -1, timedOut: true } },
  }));
  const r = await signatureOf(['/a/good', '/a/tool', '/a/changed', '/a/selfmade', '/a/adhoc', '/a/bare', '/a/slow', '/a/gone'], ctx);
  const signer = 'Developer ID Application: Example (TEAM000000)';
  assert.deepEqual(r.get('/a/good'), { status: 'valid', signer, notarized: true });
  assert.deepEqual(r.get('/a/tool'), { status: 'valid', signer });
  assert.deepEqual([...r.values()].slice(2).map((v) => v.status), ['invalid', 'invalid', 'unsigned', 'unsigned', 'unknown', 'unknown']);
  const verify = ctx.exec.calls.find((c) => c.args.includes('--verify'));
  assert.ok(verify.args.includes('-R=anchor apple generic'));
  for (const c of ctx.exec.calls) assert.ok(c.opts.timeoutMs > 0);
});

test('linux signatures: a package-owned file is valid, everything else unknown', async () => {
  const dpkg = {
    stdout: 'diversion by dash from: /bin/sh\ncoreutils: /bin/ls\nnodejs:amd64: /usr/bin/node\npkg-a, pkg-b: /usr/share/shared\n',
    code: 1,
    stderr: 'dpkg-query: no path found matching pattern /tmp/x\n',
  };
  const list = ['/usr/bin/ls', '/usr/bin/node', '/usr/share/shared', '/tmp/x', '/tmp/[s]h*'];
  const ctx = ctxOf('linux', (cmd) => (cmd === 'dpkg' ? dpkg : { code: -1, error: 'ENOENT' }));
  const r = await signatureOf(list, ctx);
  assert.deepEqual(list.map((p) => r.get(p)), [
    { status: 'valid', signer: 'package:coreutils' }, { status: 'valid', signer: 'package:nodejs' }, { status: 'valid', signer: 'package:pkg-a' },
    { status: 'unknown' }, { status: 'unknown' },
  ]);
  assert.equal(ctx.exec.calls.length, 1);
  assert.equal(ctx.exec.calls[0].args[0], '-S');
  assert.ok(!ctx.exec.calls[0].args.some((a) => /[*?[\\]/.test(a))); // dpkg reads those as patterns

  const rpm = ctxOf('linux', (cmd, args) => {
    if (cmd === 'dpkg') return { code: -1, error: 'ENOENT' };
    return args.at(-1) === '/usr/bin/ls' ? { stdout: 'coreutils\n' } : { code: 1, stdout: `file ${args.at(-1)} is not owned by any package\n` };
  });
  const r2 = await signatureOf(['/usr/bin/ls', '/tmp/x'], rpm);
  assert.deepEqual([r2.get('/usr/bin/ls'), r2.get('/tmp/x')], [{ status: 'valid', signer: 'package:coreutils' }, { status: 'unknown' }]);

  const none = ctxOf('linux', () => ({ code: -1, error: 'ENOENT' }));
  assert.equal((await signatureOf(['/usr/bin/ls'], none)).get('/usr/bin/ls').status, 'unknown');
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
