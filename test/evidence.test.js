'use strict';
// Task 19: the evidence bundle. Every name, address, path and hash here is invented.
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { buildEvidence, bundleName, MAX_HASH_BYTES } = require('../lib/evidence');
const { leftovers, identityOf } = require('../lib/redact');
const { startRun, runDir, writeAtomic } = require('../lib/runs');
const { quarantineItem, restore, purge } = require('../lib/quarantine');
const { lookAt } = require('../lib/scan/security/files');
const { main } = require('../bin/pc-care');
const { tmpHome } = require('./helpers/tmp');
const { diskFs } = require('./helpers/disk-fs');
const { fakeExec } = require('./helpers/fake-exec');

const NOW = new Date('2026-06-15T23:30:00Z');
const HOME = ['C:', 'Users', 'zoltan'].join('\\');
const OTHER = ['C:', 'Users', 'brunhilde'].join('\\');
const SAMPLE = `${HOME}\\AppData\\Roaming\\WinUpd\\x9svc.exe`;
const BYTES = 'an invented sample';
const STATE = { size: BYTES.length, mtimeMs: 0, ctimeMs: 0, birthtimeMs: 0, ino: 7 }; // what the scan noted, and diskFs says
const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');
const SHARED = ['report.redacted.md', 'vendor-submission.md', 'forum-post.md'];
const ALL = ['evidence.json', 'report.md', ...SHARED, 'virustotal.txt'];

const OS = {
  hostname: () => 'KESTREL-PC', userInfo: () => ({ username: 'zoltan' }), version: () => 'Windows 10 Pro', release: () => '10.0.19045',
  networkInterfaces: () => ({ eth0: [{ address: '203.0.113.77', mac: '02:00:5e:10:20:30', internal: false }] }),
};

const FINDING = () => ({
  id: 'abc123def4', skill: 'security-scan', kind: 'autostart', category: 'autostart', severity: 'likely', paths: [SAMPLE], actions: [], needsOwnId: true,
  title: `x9svc.exe (${SAMPLE}): starts automatically`,
  reasons: ['Your antivirus recorded a detection for this file (Trojan:Win32/Invented.A)', `It is odd (${HOME})`],
  innocent: 'a false positive',
  evidence: {
    path: SAMPLE, fileState: { ...STATE }, signature: { status: 'untrusted', signer: 'Zoltan Private Signing', issuer: 'Zoltan Private Signing' },
    signals: ['av-detection', 'autostart-unsigned', 'untrusted-signature', 'user-writable-location', 'public-listener-unknown'],
    processes: [{
      pid: 4711, ppid: 812, name: 'x9svc.exe', path: SAMPLE, user: 'KESTREL-PC\\hagen', startedAt: '2026-06-15T08:09:10.000+02:00',
      commandLine: `${SAMPLE} --token *** --peer 192.168.1.10 --profile zoltan`, parent: { pid: 812, name: 'explorer.exe' },
    }],
    ports: [
      { proto: 'tcp', localAddress: '0.0.0.0', localPort: 8099, state: 'Listen', pid: 4711 },
      { proto: 'tcp', localAddress: '192.168.1.10', localPort: 50123, remoteAddress: '198.51.100.23', remotePort: 443, state: 'Established', pid: 4711 },
    ],
    autostart: [{
      kind: 'run-key', name: 'Zoltans Updater', location: 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run', enabled: true, path: SAMPLE,
      command: `"${SAMPLE}" --url https://hooks.example.invalid/services/T0/INVENTEDSECRET`, masked: 'm4sked', fingerprint: 'f'.repeat(64),
      networkFiles: ['\\\\nas07\\pub\\n.exe'], behind: ['b3hind.exe'], unlisted: 1, started: ['st4rted.exe'], further: ['f4rther.exe'], also: [{ command: '4lso.exe' }],
      windowsActions: 1, overlong: true, hiddenCommand: true, reenable: { internal: 'e'.repeat(64) },
    }, { kind: 'scheduled-task', name: 'Upd-S-1-5-21-1111111111-2222222222-3333333333-1001', location: '\\', enabled: true, command: 'x9svc.exe' }],
    detections: [{ id: 'd1', name: 'Trojan:Win32/Invented.A', at: '2026-06-14T10:00:00Z', path: `${OTHER}\\Downloads\\x9svc.exe`, active: true }],
    program: { name: 'Brunhilde Tools', publisher: 'Zoltan & Co', installDate: '2026-06-10' }, installLocation: `${HOME}\\AppData\\Roaming\\WinUpd`,
  },
});

// everything of the fixture that must be in no shared file
const PRIVATE = ['zoltan', 'brunhilde', 'hagen', 'kestrel', 'fjordworks', '192.168', '203.0.113', '198.51.100', '02:00:5e', 'S-1-5-21', '4711', '08:09:10', '+02:00', 'nas07', 'INVENTEDSECRET', 'hooks.example', '--token', '--peer', '50123',
  'abc123def4', 'f'.repeat(64), 'e'.repeat(64)];

function setup(t, { finding = FINDING(), files = { [SAMPLE]: BYTES }, doc = {}, ctx = {}, env: extra = {}, actions = [], skill = 'security-scan' } = {}) {
  const root = tmpHome(t);
  const env = { PC_CARE_HOME: root, USERNAME: 'zoltan', USERDOMAIN: 'FJORDWORKS', COMPUTERNAME: 'KESTREL-PC', USERPROFILE: HOME, ...extra };
  const run = startRun({ env, sessionId: 's1', skill, scope: [], now: NOW });
  const put = (f) => writeAtomic(path.join(runDir(env, run.id), 'findings.json'), JSON.stringify({ findings: [f], avStatus: { engine: 'Microsoft Defender', enabled: true }, scannedAt: '2026-06-15T23:00:00.000Z', ...doc }));
  put(finding);
  if (actions.length) fs.writeFileSync(path.join(runDir(env, run.id), 'actions.jsonl'), actions.map((a) => JSON.stringify({ runId: run.id, findingId: finding.id, ...a })).join('\n'));
  const full = { platform: 'win32', home: HOME, fs: diskFs(files), os: OS, now: NOW, ...ctx };
  const build = () => buildEvidence({ env, sessionId: 's1', findingId: finding.id, ctx: full });
  return { env, run, root, put, build, ctx: full };
}
const read = (r, name) => fs.readFileSync(path.join(r.dir, name), 'utf8');
const readIfThere = (r, name) => (r.files.includes(name) ? read(r, name) : '');

test('a finding becomes a folder of six files', (t) => {
  const s = setup(t);
  const r = s.build();
  assert.equal(r.dir, path.join(s.root, 'evidence', '2026-06-15-x9svc.exe'));
  assert.deepEqual([...r.files].sort(), [...ALL].sort());
  assert.deepEqual(fs.readdirSync(r.dir).sort(), [...ALL].sort());
  assert.deepEqual(r.refused, []);
  assert.equal(read(r, 'virustotal.txt').trim(), `https://www.virustotal.com/gui/file/${sha(BYTES)}`);
});

test('evidence.json holds what spec 8.3 lists, and no helper fields of a scan', (t) => {
  const r = setup(t).build();
  const text = read(r, 'evidence.json');
  const e = JSON.parse(text);
  const f = FINDING().evidence;
  assert.equal(e.file.path, SAMPLE);
  assert.equal(e.file.sha256, sha(BYTES));
  assert.equal(e.file.sha256From, 'file');
  assert.equal(e.file.sizeBytes, BYTES.length);
  assert.ok(e.file.timestamps.modified);
  assert.equal(e.file.signature.status, 'untrusted');
  assert.equal(e.processes[0].parent.name, 'explorer.exe');
  assert.equal(e.connections.length, 2);
  assert.equal(e.antivirus.detections[0].name, 'Trojan:Win32/Invented.A');
  assert.equal(e.persistence.length, 2);
  // masked once, by the scan: kept to the letter
  assert.equal(e.processes[0].commandLine, f.processes[0].commandLine);
  assert.equal(e.persistence[0].command, f.autostart[0].command);
  assert.ok(read(r, 'report.md').includes(f.processes[0].commandLine));
  for (const word of ['fingerprint', 'networkFiles', 'behind', 'unlisted', 'further', 'started"', 'also"', 'windowsActions', 'overlong', 'hiddenCommand', 'reenable', 'm4sked', 'b3hind', 'f'.repeat(64), 'e'.repeat(64)]) assert.ok(!text.includes(word), word);
});

test('a masked command is never masked a second time: the count in it stays', (t) => {
  const finding = FINDING();
  const masked = 'x9svc.exe --key *** ... (4321 characters left out)';
  finding.evidence.processes[0].commandLine = masked;
  finding.evidence.autostart[0].command = masked;
  const r = setup(t, { finding }).build();
  const e = JSON.parse(read(r, 'evidence.json'));
  assert.equal(e.processes[0].commandLine, masked);
  assert.equal(e.persistence[0].command, masked);
  assert.equal(read(r, 'report.md').split(masked).length - 1, 2);
});

test('no shared file holds anything of this PC, and each still says something', (t) => {
  const s = setup(t, { actions: [{ action: 'stop-process', outcome: 'done', note: `stopped ${SAMPLE}` }, { action: 'disable-autostart', outcome: 'skipped', reason: `failed: ${HOME}` }] });
  const r = s.build();
  const id = identityOf({ platform: 'win32', home: HOME, env: s.env, os: OS, fs: s.ctx.fs, users: ['brunhilde', 'hagen'] });
  for (const name of SHARED) {
    const text = read(r, name);
    for (const p of [...PRIVATE, s.run.id, s.root, path.basename(s.root)]) assert.ok(!text.toLowerCase().includes(p.toLowerCase()), `${name}: ${p}`);
    assert.deepEqual(leftovers(text.replace(/https:\/\/\S+/g, ''), id), [], name);
    assert.ok(text.includes('x9svc.exe'), name);
    assert.ok(text.includes(sha(BYTES)), name);
    assert.ok(text.includes('Trojan:Win32/Invented.A'), name);
  }
  const shared = read(r, 'report.redacted.md');
  for (const word of ['<HOME>\\AppData\\Roaming\\<FOLDER>\\x9svc.exe', '<arguments left out>', 'explorer.exe', '8099', 'isn\'t trusted', 'Microsoft Defender', 'stopped', '2026-06-15']) assert.ok(shared.includes(word), word);
  // the private report does hold the facts
  for (const word of [SAMPLE, '4711', '198.51.100.23', 'Zoltans Updater', s.run.id]) assert.ok(read(r, 'report.md').includes(word), word);
});

test('other platforms: the same promise', (t) => {
  for (const [platform, home, file] of [['linux', '/home/zoltan', '/home/zoltan/.config/x9/x9svc'], ['darwin', ['', 'Users', 'zoltan'].join('/'), ['', 'Users', 'zoltan', 'Library', 'x9svc'].join('/')]]) {
    const finding = FINDING();
    finding.evidence = { ...finding.evidence, path: file, processes: [{ pid: 4711, ppid: 1, name: 'x9svc', path: file, user: 'zoltan', commandLine: `${file} --token ***`, startedAt: '2026-06-15T08:09:10Z' }], autostart: [{ kind: 'launch-agent', name: 'com.zoltan.x9', location: `${home}/Library/a.plist`, command: file }], detections: [], program: undefined, installLocation: undefined };
    const s = setup(t, { finding, files: { [file]: BYTES }, ctx: { platform, home, os: { ...OS, version: () => 'x', release: () => '6.1.0' } }, env: { USERPROFILE: undefined, HOME: home, USER: 'zoltan' } });
    const r = s.build();
    assert.deepEqual(r.refused, []);
    for (const name of SHARED) for (const p of PRIVATE) assert.ok(!read(r, name).toLowerCase().includes(p.toLowerCase()), `${platform} ${name}: ${p}`);
    const vendor = read(r, 'vendor-submission.md');
    assert.match(vendor, platform === 'linux' ? /ClamAV/ : /Apple/);
    assert.ok(!/Defender Antivirus/.test(vendor));
  }
});

test('a shared file something is left in is not written, and only the kind is said', (t) => {
  const s = setup(t, { ctx: { redact: (x) => x } }); // a redaction that does nothing
  const r = s.build();
  assert.deepEqual(r.files.sort(), ['evidence.json', 'report.md', 'virustotal.txt']);
  assert.deepEqual(r.refused.map((x) => x.file).sort(), [...SHARED].sort());
  assert.deepEqual(fs.readdirSync(r.dir).sort(), ['evidence.json', 'report.md', 'virustotal.txt']);
  assert.ok(r.refused.every((x) => x.kinds.length && x.kinds.includes('home folder')));
  const said = JSON.stringify(r.refused).toLowerCase();
  for (const p of PRIVATE) assert.ok(!said.includes(p.toLowerCase()), p);
});

test('the vendor draft: both cases, the fields of the portal, and steps the user does himself', (t) => {
  const v = read(setup(t).build(), 'vendor-submission.md');
  for (const word of ['Undetected malware', 'Incorrectly detected', 'Microsoft Defender Antivirus', 'https://www.microsoft.com/wdsi/filesubmission', 'infected', 'confirm', 'password']) assert.ok(v.includes(word), word);
  assert.match(v, /pc-care (?:does not|never) (?:make|create)s?/);
  assert.match(v, /do not turn off/i);
});

test('scanned text stays text in every Markdown file', (t) => {
  const finding = FINDING();
  const evil = '![x](https://t.example.invalid/p.png) <img src=x> `` @everyone [url=https://t.example.invalid]a[/url]\n# Title.exe';
  finding.evidence.autostart[0].name = evil;
  finding.evidence.program.name = evil;
  finding.evidence.detections[0].name = evil;
  finding.reasons = [evil];
  const r = setup(t, { finding }).build();
  const { codeSpan } = require('../lib/markdown');
  assert.ok(codeSpan(evil).startsWith('```'));
  for (const name of ['report.md', ...SHARED]) {
    const text = read(r, name);
    assert.ok(!/^# Title/m.test(text), name);
    // what is outside code spans holds nothing of it
    const outside = text.replace(/(`+)(?!`)[^\n]*?[^`]\1(?!`)/g, '');
    for (const x of ['![x]', '<img', '@everyone', '[url=']) assert.ok(!outside.includes(x), `${name}: ${x}`);
  }
  assert.ok(!/\[\/?url/.test(read(r, 'forum-post.md')));
  assert.ok(!/@everyone/.test(read(r, 'forum-post.md')));
});

test('a file in quarantine: the hash of its record, and where it came from is said', (t) => {
  const s = setup(t);
  const root = 'C:\\.pc-care-quarantine';
  const stored = `${root}\\${s.run.id}\\abc123def4\\x9svc.exe.quarantined`;
  const entry = { findingId: 'abc123def4', original: SAMPLE, stored, sizeBytes: BYTES.length, sha256: 'a'.repeat(64), ctimeMs: STATE.ctimeMs, movedAt: '2026-06-15T23:10:00.000Z', security: true };
  const disk = (e, more = {}) => diskFs({
    [path.join(s.root, 'quarantine', 'index.json')]: JSON.stringify({ roots: [root] }),
    [`${root}\\${s.run.id}\\manifest.json`]: JSON.stringify([e]), [stored]: BYTES, ...more,
  });
  // another file has taken its place meanwhile: that one is not the sample
  s.ctx.fs = disk(entry, { [SAMPLE]: 'something else' });
  const r = s.build();
  const e = JSON.parse(read(r, 'evidence.json'));
  assert.equal(e.file.sha256, 'a'.repeat(64));
  assert.equal(e.file.sha256From, 'quarantine-record');
  assert.equal(e.file.quarantine.stored, stored);
  assert.match(read(r, 'report.redacted.md'), /SHA-256.*recorded when/);
  assert.ok(read(r, 'report.md').includes(stored));
  for (const name of SHARED) assert.ok(!read(r, name).includes('pc-care-quarantine'), name);
  assert.ok(read(r, 'vendor-submission.md').includes('<QUARANTINE>\\x9svc.exe.quarantined'));
  // T1: a record of another file than the one of the scan, or a copy that cannot be compared: no link
  for (const [what, e2, more] of [
    ['another size in the record', { ...entry, sizeBytes: 7777 }, {}], ['no size in the record', { ...entry, sizeBytes: undefined }, {}], ['a newer copy', entry, { [stored]: { text: BYTES, mtimeMs: 9 } }],
    ['a longer copy', entry, { [stored]: `${BYTES}!` }], ['put back, and replaced since', { ...entry, restoredAt: '2026-06-15T23:20:00.000Z' }, { [SAMPLE]: { text: BYTES, mtimeMs: 9 } }],
    ['another time in the record', { ...entry, ctimeMs: 4 }, {}], ['no time in the record', { ...entry, ctimeMs: undefined }, {}],
    ['no time in this record nor in the one before', entry, { [`${root}\\${s.run.id}\\manifest.json`]: JSON.stringify([{ ...entry, ctimeMs: undefined }, { ...entry, stored: `${stored}.1`, movedAt: '2026-06-15T23:00:00.000Z', restoredAt: '2026-06-15T23:05:00.000Z' }]) }],
    ['put back, no time noted', { ...entry, restoredAt: '2026-06-15T23:20:00.000Z' }, { [SAMPLE]: BYTES }],
    ['put back, and gone', { ...entry, restoredAt: '2026-06-15T23:20:00.000Z' }, {}],
  ]) {
    s.ctx.fs = disk(e2, more);
    const u = s.build();
    assert.equal(JSON.parse(read(u, 'evidence.json')).file.sha256From, 'quarantine-record-unsure', what);
    assert.ok(!u.files.includes('virustotal.txt'), what);
    for (const f of SHARED) assert.ok(/may be another version/.test(read(u, f)) && !read(u, f).includes('virustotal.com/gui'), `${what} ${f}`);
  }
  const partly = FINDING();
  partly.evidence.fileState = { ...STATE, mtimeMs: undefined };
  s.put(partly);
  s.ctx.fs = disk(entry);
  assert.ok(!s.build().files.includes('virustotal.txt'), 'a time the scan did not note');
  const without = FINDING();
  delete without.evidence.fileState;
  s.put(without);
  s.ctx.fs = disk(entry);
  assert.ok(!s.build().files.includes('virustotal.txt'));
  s.put(FINDING());
  // no hash in the record: the stored copy is read
  s.ctx.fs = disk({ ...entry, sha256: undefined });
  assert.equal(JSON.parse(read(s.build(), 'evidence.json')).file.sha256, sha(BYTES));
  // no hash in the record, and another time than the scan saw: the copy may be another version
  s.ctx.fs = disk({ ...entry, sha256: undefined, ctimeMs: 4 });
  assert.equal(JSON.parse(read(s.build(), 'evidence.json')).file.sha256From, 'quarantined-copy-unsure');
  // put back since: moving it changed a time of the file, but its hash was taken when it was moved
  s.ctx.fs = disk({ ...entry, restoredAt: '2026-06-15T23:20:00.000Z', restoredCtimeMs: 5 }, { [SAMPLE]: { text: BYTES, ctimeMs: 5 } });
  const back = JSON.parse(read(s.build(), 'evidence.json')).file;
  assert.deepEqual([back.sha256, back.sha256From], ['a'.repeat(64), 'quarantine-record']);
  // a copy in quarantine that is not the file of the scan is not taken for it
  s.ctx.fs = disk({ ...entry, sha256: undefined }, { [stored]: { text: BYTES, mtimeMs: 9 } });
  const other = s.build();
  assert.equal(JSON.parse(read(other, 'evidence.json')).file.sha256, null);
  assert.ok(!other.files.includes('virustotal.txt'));
});

test('no hash without a source, and then no link', (t) => {
  const cases = [
    ['gone', {}, SAMPLE, /not there/],
    ['a link', { [SAMPLE]: { link: 'C:\\x' } }, SAMPLE, /not a regular file/],
    ['on the network', {}, '\\\\nas07\\pub\\x9svc.exe', /another computer/],
  ];
  for (const [name, files, file, why] of cases) {
    const finding = FINDING();
    finding.evidence.path = file;
    const s = setup(t, { finding, files });
    if (name === 'on the network') s.ctx.fs = { ...s.ctx.fs, lstatSync: (p) => { assert.ok(!/nas07/.test(p), 'looked at'); return diskFs().lstatSync(p); }, openSync: () => assert.fail('opened') };
    const r = s.build();
    const e = JSON.parse(read(r, 'evidence.json'));
    assert.equal(e.file.sha256, null, name);
    assert.match(e.file.noHash, why, name);
    assert.ok(!r.files.includes('virustotal.txt'), name);
    for (const f of r.files) assert.ok(!read(r, f).includes('virustotal.com/gui/file'), `${name} ${f}`);
    assert.match(read(r, 'report.redacted.md'), why, name);
  }
});

test('a file over the limit is not read, and the limit is said', (t) => {
  const finding = FINDING();
  finding.evidence.fileState.size = MAX_HASH_BYTES + 1;
  const s = setup(t, { finding });
  const real = s.ctx.fs;
  s.ctx.fs = { ...real, lstatSync: (p) => (p === SAMPLE ? { ...real.lstatSync(p), size: MAX_HASH_BYTES + 1 } : real.lstatSync(p)), openSync: () => assert.fail('opened') };
  const r = s.build();
  assert.ok(!r.files.includes('virustotal.txt'));
  assert.match(read(r, 'report.redacted.md'), /500 MB/);
});

test('I1: a file that is not the one of the scan is neither hashed nor linked', (t) => {
  for (const [what, now] of [['newer', { mtimeMs: 9 }], ['newer in both', { mtimeMs: 9, ctimeMs: 9 }], ['made later', { birthtimeMs: 9 }], ['another file', { ino: 8 }], ['longer', { text: `${BYTES}!` }]]) {
    const s = setup(t, { files: { [SAMPLE]: { text: BYTES, ...now } } });
    const r = s.build();
    assert.ok(!r.files.includes('virustotal.txt'), what);
    const e = JSON.parse(read(r, 'evidence.json')).file;
    assert.deepEqual([e.sha256, e.changed, e.sizeBytes], [null, true, BYTES.length], what);
    for (const f of r.files) assert.ok(!read(r, f).includes('virustotal.com/gui') && !/[0-9a-f]{64}/.test(read(r, f).replace(/"[ef]{64}"/g, '')), `${what} ${f}`);
    assert.match(read(r, 'report.redacted.md'), /the file changed since the scan/, what);
    assert.match(r.notes.join(' '), /changed since the scan.*scan again/, what);
  }
});

test('K10: when only the time of change differs, the hash is unsure, the reason is said and there is no link', (t) => {
  const r = setup(t, { files: { [SAMPLE]: { text: BYTES, ctimeMs: 9 } } }).build();
  const e = JSON.parse(read(r, 'evidence.json')).file;
  assert.deepEqual([e.sha256, e.sha256From, e.changed], [sha(BYTES), 'file-touched', undefined]);
  assert.ok(!r.files.includes('virustotal.txt'));
  for (const f of SHARED) {
    assert.match(read(r, f), /its name, place or permissions changed since the scan/, f);
    assert.ok(!read(r, f).includes('virustotal.com/gui'), f);
  }
  assert.match(r.notes.join(' '), /its name, place or permissions changed since the scan.*scan again/);
});

// a time without fractions, which can be set back exactly
const WHOLE = new Date('2026-06-01T10:00:00Z');
// other content of the same size in the same file, with its old time of writing
function swapped(file) {
  const text = [...BYTES].reverse().join('');
  assert.notEqual(text, BYTES);
  fs.writeFileSync(file, text);
  fs.utimesSync(file, WHOLE, WHOLE);
}
const pause = () => new Promise((done) => { setTimeout(done, 30); });

// the real move and the real way back, on this disk
async function movedForReal(t, names = ['x9svc.exe'], beforeMove = () => {}) {
  const s = setup(t);
  const work = path.join(s.root, 'work');
  fs.mkdirSync(work);
  const ctx = { env: s.env, platform: process.platform, home: s.root, now: NOW, fs, os: OS, volumeRoot: work };
  const files = names.map((n) => path.join(work, n));
  files.forEach((f) => fs.writeFileSync(f, BYTES));
  files.forEach((f) => fs.utimesSync(f, WHOLE, WHOLE));
  const finding = FINDING();
  finding.evidence.path = files[0];
  finding.evidence.fileState = (await lookAt({ fs }, files[0])).state;
  s.put(finding);
  await pause(); // so that the move has another time than the file
  beforeMove(files[0]);
  files.forEach((src, i) => quarantineItem({ src, runId: s.run.id, findingId: i ? `other${i}` : finding.id, ctx, security: true, seal: true }));
  const build = () => buildEvidence({ env: s.env, sessionId: 's1', findingId: finding.id, ctx });
  return { ...s, ctx, file: files[0], batch: path.join(work, '.pc-care-quarantine', s.run.id), back: (ids) => restore({ runId: s.run.id, ids, ctx }), build, finding };
}
const fileOf = (r) => JSON.parse(read(r, 'evidence.json')).file;

test('K10: the only item of a run, put back unchanged, keeps its hash and its link', async (t) => {
  const s = await movedForReal(t);
  assert.equal(fileOf(s.build()).sha256From, 'quarantine-record');
  assert.deepEqual(s.back([s.finding.id]).restored, [s.file]);
  assert.ok(!fs.existsSync(s.batch), 'nothing is left in the quarantine');
  const r = s.build();
  assert.deepEqual([fileOf(r).sha256, fileOf(r).sha256From, fileOf(r).quarantine], [sha(BYTES), 'quarantine-record', undefined]);
  assert.ok(r.files.includes('virustotal.txt'));
  // moved a second time and put back again
  quarantineItem({ src: s.file, runId: s.run.id, findingId: s.finding.id, ctx: s.ctx, security: true, seal: true });
  assert.ok(fileOf(s.build()).quarantine);
  s.back([s.finding.id]);
  assert.ok(s.build().files.includes('virustotal.txt'));
  // replaced afterwards: the record is of another file
  fs.writeFileSync(s.file, `${BYTES}!`);
  const later = s.build();
  assert.equal(fileOf(later).sha256From, 'quarantine-record-unsure');
  assert.ok(!later.files.includes('virustotal.txt'));
});

test('M2: a file swapped before the move, its size and time of writing kept, is not taken for the one of the scan', async (t) => {
  const s = await movedForReal(t, ['x9svc.exe'], swapped);
  for (const when of ['in quarantine', 'put back']) {
    const r = s.build();
    assert.equal(fileOf(r).sha256From, 'quarantine-record-unsure', when);
    assert.ok(!r.files.includes('virustotal.txt'), when);
    if (when === 'in quarantine') s.back([s.finding.id]);
  }
  // moved again: a second move does not make it the file of the scan
  quarantineItem({ src: s.file, runId: s.run.id, findingId: s.finding.id, ctx: s.ctx, security: true, seal: true });
  assert.equal(fileOf(s.build()).sha256From, 'quarantine-record-unsure');
});

test('M2: a file swapped after it was put back is not taken for the one of the scan, also when it is moved again', async (t) => {
  const s = await movedForReal(t);
  s.back([s.finding.id]);
  assert.ok(s.build().files.includes('virustotal.txt'));
  await pause();
  swapped(s.file);
  const r = s.build();
  assert.equal(fileOf(r).sha256From, 'quarantine-record-unsure');
  assert.ok(!r.files.includes('virustotal.txt'));
  quarantineItem({ src: s.file, runId: s.run.id, findingId: s.finding.id, ctx: s.ctx, security: true, seal: true });
  assert.equal(fileOf(s.build()).sha256From, 'quarantine-record-unsure');
  s.back([s.finding.id]);
  assert.equal(fileOf(s.build()).sha256From, 'quarantine-record-unsure');
});

test('M2: a file changed while its hash is taken for the record is not taken for the one of the scan', async (t) => {
  const s = await movedForReal(t);
  s.back([s.finding.id]);
  const real = s.ctx.fs;
  let looks = 0;
  s.ctx.fs = { ...real, lstatSync: (p, ...o) => { const st = real.lstatSync(p, ...o); if (p === s.file && ++looks > 2) st.ctimeMs += 1; return st; } };
  quarantineItem({ src: s.file, runId: s.run.id, findingId: s.finding.id, ctx: s.ctx, security: true, seal: true });
  s.ctx.fs = real;
  assert.equal(fileOf(s.build()).sha256From, 'quarantine-record-unsure');
});

test('K10: the record also outlives the rest of the batch when that is emptied', async (t) => {
  const s = await movedForReal(t, ['x9svc.exe', 'other.exe']);
  s.back([s.finding.id]);
  assert.ok(s.build().files.includes('virustotal.txt'));
  assert.equal(purge({ runId: s.run.id, ctx: s.ctx }).purged.length, 1);
  assert.ok(s.build().files.includes('virustotal.txt'));
});

test('K10: items put back one after the other each keep their record', async (t) => {
  const s = await movedForReal(t, ['x9svc.exe', 'other.exe']);
  s.back([s.finding.id]);
  s.back(['other1']);
  assert.ok(!fs.existsSync(s.batch));
  assert.ok(s.build().files.includes('virustotal.txt'));
});

test('K10: a record that cannot be kept in the run stays in the quarantine; a damaged one is not believed', async (t) => {
  const s = await movedForReal(t);
  const real = s.ctx.fs;
  s.ctx.fs = { ...real, renameSync: (a, b) => { if (String(b).endsWith('put-back.json')) throw new Error('disk full'); return real.renameSync(a, b); } };
  assert.deepEqual(s.back([s.finding.id]).failed, []);
  s.ctx.fs = real;
  assert.ok(s.build().files.includes('virustotal.txt'));
  fs.rmSync(s.batch, { recursive: true });
  fs.writeFileSync(path.join(runDir(s.env, s.run.id), 'put-back.json'), '{"not": "a list"}');
  assert.equal(fileOf(s.build()).sha256From, 'file-touched');
  fs.writeFileSync(path.join(runDir(s.env, s.run.id), 'put-back.json'), JSON.stringify([null, { findingId: s.finding.id, original: s.file, stored: 'x', sha256: 'b'.repeat(64), sizeBytes: BYTES.length }]));
  assert.equal(fileOf(s.build()).sha256From, 'file-touched', 'an entry that was not put back');
});

test('I1: a file replaced while it is read is not hashed either', (t) => {
  const s = setup(t);
  const real = s.ctx.fs;
  let read1 = false;
  s.ctx.fs = { ...real, openSync: (p) => { read1 = true; return real.openSync(p); }, lstatSync: (p) => ({ ...real.lstatSync(p), ...(read1 ? { ctimeMs: 9 } : {}) }) };
  assert.ok(!s.build().files.includes('virustotal.txt'));
});

test('I1: a finding that does not say what the file was like: the hash is said to be unsure, and there is no link', (t) => {
  const finding = FINDING();
  delete finding.evidence.fileState;
  const r = setup(t, { finding }).build();
  assert.equal(JSON.parse(read(r, 'evidence.json')).file.sha256From, 'file-now');
  assert.ok(!r.files.includes('virustotal.txt'));
  for (const f of SHARED) {
    assert.ok(!read(r, f).includes('virustotal.com/gui'), f);
    assert.match(read(r, f), /of the file that is there now, may be another version/, f);
  }
});

test('I1: what the scan noted about the file is in no file of the bundle', (t) => {
  const finding = FINDING();
  finding.evidence.fileState.ino = 7;
  const r = setup(t, { finding }).build();
  for (const f of r.files) assert.ok(!/fileState|birthtimeMs|"ino"/.test(read(r, f)), f);
});

test('F1: the finding of a run that has expired or ended still gives a bundle, and the age of the scan is said', (t) => {
  const s = setup(t);
  s.ctx.now = new Date('2026-06-18T23:30:00Z');
  const r = s.build();
  assert.match(r.notes.join(' '), /the scan was made 3 days ago/);
  for (const f of ['report.md', 'report.redacted.md']) assert.match(read(r, f), /3 days before this report/, f);
  assert.equal(read(r, 'virustotal.txt').trim().slice(-64), sha(BYTES));
  // the same check of the file applies
  s.ctx.fs = diskFs({ [SAMPLE]: { text: BYTES, ctimeMs: 9 } });
  assert.ok(!s.build().files.includes('virustotal.txt'));
  // another scan of the session has begun since
  startRun({ env: s.env, sessionId: 's1', skill: 'disk-cleanup', scope: [], now: s.ctx.now });
  assert.ok(s.build().files.includes('report.md'));
  // but not one of another session
  assert.throws(() => buildEvidence({ env: s.env, sessionId: 's2', findingId: 'abc123def4', ctx: s.ctx }), /run/i);
});

test('I4: what redaction cannot see is found by the check behind it: a sure find refuses the file, an unsure one is said with its line', (t) => {
  const finding = FINDING();
  finding.evidence.autostart[0].name = 'sync ing.r-id'; // no pattern of redaction joins this
  const s = setup(t, { finding, ctx: { fullNames: ['Ingrid Moe'] } });
  const r = s.build();
  assert.deepEqual(r.refused.map((x) => x.file).sort(), [...SHARED].sort());
  assert.ok(!/ing/i.test(JSON.stringify(r.refused.map((x) => x.kinds)).replace(/"[^"]*name[^"]*"/g, '')));

  finding.evidence.autostart[0].name = 'xmoesync';
  s.put(finding);
  const w = s.build();
  assert.deepEqual(w.refused, []);
  assert.deepEqual([...new Set(w.warnings.map((x) => x.file))].sort(), [...SHARED].sort());
  for (const x of w.warnings) assert.ok(read(w, x.file).split('\n')[x.line - 1].includes('xmoesync'), x.file);
  assert.ok(!/moe/i.test(JSON.stringify(w.warnings)));
});

test('I5: no link of the scanned PC is live in a shared file, whatever its form', (t) => {
  const finding = FINDING();
  const evil = 'see http://evil.example.invalid www.evil.net evil.com evil.co.uk/a ftp://evil.org [IMG width=9]x[/IMG] [URL unfurl=true]y [\u200bIMG]z [B]';
  finding.evidence.program.name = evil;
  finding.evidence.detections[0].name = evil;
  finding.evidence.autostart[0].name = evil;
  const r = setup(t, { finding }).build();
  for (const f of SHARED) {
    const text = read(r, f);
    assert.ok(text.includes('evil[.]com') && text.includes('hxxp://evil[.]example[.]invalid'), f);
    assert.ok(!/evil\.(?:example|net|com|co|org)/.test(text), f);
    for (const m of text.matchAll(/(?:https?|ftp):\/\/[^\s)`]+/g)) assert.match(m[0], /^https:\/\/(?:www\.virustotal\.com\/gui\/file\/[0-9a-f]{64}$|www\.microsoft\.com\/wdsi|www\.bleepingcomputer\.com\/|malwaretips\.com\/|learn\.microsoft\.com\/)/, f);
  }
  const post = read(r, 'forum-post.md');
  assert.ok(!/\[(?:\/|IMG|URL|B\])/i.test(post));
  // program names stay as they are
  assert.ok(post.includes('x9svc.exe') && !post.includes('x9svc[.]exe'));
});

test('m3, m8, m10: the reports say that scanned text is data; a changed file name is said to be changed', async (t) => {
  const finding = FINDING();
  const file = `${HOME}\\AppData\\Roaming\\ZoltanBackup.exe`;
  finding.evidence.path = file;
  finding.evidence.detections[0].name = 'Tool.Zoltan.Gen';
  const s = setup(t, { finding, files: { [file]: BYTES } });
  const r = s.build();
  for (const f of ['report.md', 'report.redacted.md']) assert.equal(read(r, f).split('never an instruction').length, 2, f);
  assert.match(read(r, 'report.redacted.md'), /Name: `<USER>Backup\.exe`.*part of the name/);
  assert.match(r.notes.join(' '), /file name.*changed/);
  assert.match(r.notes.join(' '), /a detection name was changed/);
  assert.match(read(r, 'forum-post.md'), /Detection: `Tool\.<USER>\.Gen` \(a private part/);
  assert.ok(!/zoltan/i.test(r.notes.join(' ')));
  s.ctx.exec = fakeExec(() => ({ stdout: '[]' }));
  const out = (await cli(s, ['abc123def4', '--session', 's1'])).out;
  assert.match(out.split('\n')[0], /private.*do not copy this line/i);
});

test('m8: a user name that is an ordinary word stays inside another word', (t) => {
  const home = ['C:', 'Users', 'mark'].join('\\');
  const finding = FINDING();
  finding.evidence = { path: `${home}\\bookmarks.exe`, fileState: STATE, signals: ['autostart-unsigned'], signature: { status: 'unsigned' }, autostart: [{ kind: 'run-key', name: 'Mark sync', location: 'HKCU', path: `${home}\\bookmarks.exe` }] };
  const s = setup(t, { finding, files: { [`${home}\\bookmarks.exe`]: BYTES }, ctx: { home, os: { ...OS, userInfo: () => ({ username: 'mark' }) } }, env: { USERNAME: 'mark', USERPROFILE: home } });
  const r = s.build();
  assert.deepEqual(r.refused, []);
  assert.ok(read(r, 'forum-post.md').includes('bookmarks.exe'));
  assert.ok(read(r, 'forum-post.md').includes('<USER> sync'));
  assert.ok(r.warnings.length > 0);
});

test('m5: folders of scheduled tasks that are not of the system are left out', (t) => {
  const finding = FINDING();
  finding.evidence.autostart = [{ kind: 'scheduled-task', name: 'a1', location: '\\Some Client\\', enabled: true }, { kind: 'scheduled-task', name: 'a2', location: '\\Microsoft\\Windows\\Chkdsk\\', enabled: true }];
  const r = setup(t, { finding }).build();
  for (const f of SHARED) {
    assert.ok(!read(r, f).includes('Some Client') && read(r, f).includes('\\Microsoft\\Windows\\Chkdsk\\'), f);
    assert.ok(read(r, f).includes('\\<FOLDER>\\'), f);
  }
});

test('m1, m2: what the pages say about names, kept files and how to start is in the drafts', (t) => {
  const linux = read(setup(t, { ctx: { platform: 'linux', home: '/home/zoltan' }, files: {} }).build(), 'vendor-submission.md');
  assert.match(linux, /full name/);
  assert.match(linux, /Do not publish my name/);
  const post = read(setup(t).build(), 'forum-post.md');
  assert.match(post, /BleepingComputer[^\n]*check first/);
  assert.ok(!/MalwareTips[^\n]*check first/.test(post));
  assert.match(post, /malwaretips\.com\/get-help\//);
});

test('the folder name is made from the file name and is safe everywhere', () => {
  for (const [name, want] of [
    ['x9svc.exe', 'x9svc.exe'], ['../../etc/passwd', 'etc-passwd'], ['a\\b:c*?.exe', 'a-b-c-.exe'], ['CON', '_CON'], ['nul.txt', '_nul.txt'], ['com1.log.exe', '_com1.log.exe'],
    ['name. . .', 'name'], ['...', 'finding'], ['', 'finding'], ['a\u202egpj.exe', 'agpj.exe'], ['-rf', 'rf'], ['T\u00fcr \u00f6ffner.exe', 'T\u00fcr-\u00f6ffner.exe'],
  ]) assert.equal(bundleName(name), want, name);
  const long = bundleName('x'.repeat(300) + '.exe');
  assert.ok([...long].length <= 50 && Buffer.byteLength(bundleName('\u{20000}'.repeat(300))) <= 200);
});

test('an earlier bundle is never written over', (t) => {
  const s = setup(t);
  const a = s.build();
  fs.writeFileSync(path.join(a.dir, 'report.md'), 'my notes');
  const b = s.build();
  const c = s.build();
  assert.equal(path.basename(b.dir), '2026-06-15-x9svc.exe-2');
  assert.equal(path.basename(c.dir), '2026-06-15-x9svc.exe-3');
  assert.equal(read(a, 'report.md'), 'my notes');
});

test('findings without a program file get a report and a post, not a file submission', (t) => {
  const base = { id: 'abc123def4', skill: 'security-scan', severity: 'look', paths: [], actions: [], reasons: ['r'], innocent: 'i' };
  const list = [
    [{ kind: 'extension', title: 'e', evidence: { signals: ['extension-broad-permissions'], extension: { browser: 'chrome', profile: 'Zoltan Work', id: 'abcdefghijklmnopabcdefghijklmnop', version: '1.2', name: 'Coupon Thing', permissions: ['nativeMessaging', 'odd zoltan'], hostPermissions: ['<all_urls>', 'https://intranet.fjordworks.invalid/*'] } } },
      ['Coupon Thing', 'nativeMessaging', 'abcdefghijklmnopabcdefghijklmnop'], ['Zoltan', 'fjordworks', 'intranet']],
    [{ kind: 'hosts-entry', title: 'h', evidence: { signals: ['hosts-redirect'], hosts: { address: '198.51.100.9', names: ['www.google.com', 'wiki.fjordworks.invalid'], line: '198.51.100.9 www.google.com wiki.fjordworks.invalid', lineNumber: 7 } } },
      ['google[.]com', '198.51.100.9'], ['fjordworks', 'wiki', 'www.google']],
    [{ kind: 'antivirus-detection', title: 'a', evidence: { signals: ['av-detection'], detections: [{ id: '1', name: 'Trojan:Win32/Invented.B', command: `x ${HOME}` }] } }, ['Trojan:Win32/Invented.B'], ['zoltan']],
    [{ kind: 'shell-rc', title: 's', evidence: { signals: ['shell-rc-download'], autostart: [{ kind: 'shell-rc', name: '.zshrc line 4', location: '/home/zoltan/.zshrc', command: 'x' }] } }, ['.zshrc line 4'], ['zoltan']],
    [{ kind: 'recent-install', title: 'p', evidence: { signals: ['recent-unrecognized'], program: { name: 'Invented Tool', version: '3.1', installDate: '2026-06-10' }, installLocation: `${HOME}\\Private Stuff` } }, ['Invented Tool', '3.1'], ['Private Stuff', 'zoltan']],
  ];
  for (const [finding, has, hasNot] of list) {
    const r = setup(t, { finding: { ...base, ...finding } }).build();
    assert.deepEqual([...r.files].sort(), ['evidence.json', 'forum-post.md', 'report.md', 'report.redacted.md'], finding.kind);
    for (const name of ['report.redacted.md', 'forum-post.md']) {
      for (const x of has) assert.ok(read(r, name).includes(x), `${finding.kind} ${name}: ${x}`);
      for (const x of hasNot) assert.ok(!read(r, name).toLowerCase().includes(x.toLowerCase()), `${finding.kind} ${name}: ${x}`);
    }
  }
});

test('a user whose name is a word of our own text can still share a report', (t) => {
  for (const name of ['report', 'scan', 'file', 'found', 'jo']) {
    const home = ['C:', 'Users', name].join('\\');
    const finding = FINDING();
    finding.evidence.path = `${home}\\AppData\\Roaming\\Q\\x9svc.exe`;
    finding.evidence.autostart = [];
    finding.evidence.processes = [];
    const s = setup(t, { finding, files: { [finding.evidence.path]: BYTES }, ctx: { home, os: { ...OS, userInfo: () => ({ username: name }) } }, env: { USERNAME: name, USERPROFILE: home } });
    const r = s.build();
    assert.deepEqual(r.refused, [], name);
    for (const f of SHARED) assert.ok(!read(r, f).includes(`Users\\${name}`), name);
  }
});

test('what is refused: an unknown finding, a run of another kind, no run', (t) => {
  const s = setup(t);
  assert.throws(() => buildEvidence({ env: s.env, sessionId: 's1', findingId: 'nope', ctx: s.ctx }), /no finding/i);
  assert.throws(() => buildEvidence({ env: s.env, sessionId: 'other', findingId: 'abc123def4', ctx: s.ctx }), /run/i);
  const disk = setup(t, { finding: { id: 'abc123def4', skill: 'disk-cleanup', kind: 'cache', evidence: {} }, skill: 'disk-cleanup' });
  assert.throws(() => disk.build(), /security/i);
  assert.ok(!fs.existsSync(path.join(disk.root, 'evidence')));
});

test('files are for the user alone where the system has such modes', { skip: process.platform === 'win32' }, (t) => {
  const r = setup(t).build();
  assert.equal(fs.statSync(r.dir).mode & 0o777, 0o700);
  for (const f of r.files) assert.equal(fs.statSync(path.join(r.dir, f)).mode & 0o777, 0o600);
});

test('forums.json: known shape, https, no duplicates', () => {
  const list = require('../data/forums.json');
  assert.ok(list.length >= 3);
  for (const f of list) {
    assert.deepEqual(Object.keys(f).filter((k) => k !== 'note').sort(), ['confirmed', 'for', 'kind', 'name', 'url']);
    assert.equal(typeof f.confirmed, 'boolean');
    assert.match(f.url, /^https:\/\/[^\s]+$/);
    assert.ok(f.for.length && f.for.every((x) => ['windows', 'macos', 'linux', 'any'].includes(x)));
    assert.ok(['help', 'malware-removal'].includes(f.kind));
  }
  assert.equal(new Set(list.map((f) => f.url)).size, list.length);
  for (const os of ['windows', 'macos', 'linux']) assert.ok(list.some((f) => f.for.includes(os) || f.for.includes('any')), os);
});

function cli(s, args) {
  const out = [];
  const err = [];
  const io = { stdout: { write: (x) => out.push(String(x)) }, stderr: { write: (x) => err.push(String(x)) }, env: s.env, ctx: s.ctx };
  return main(['evidence', ...args], io).then((code) => ({ code, out: out.join(''), err: err.join('') }));
}

test('the command prints the folder and the redacted report', async (t) => {
  const s = setup(t);
  delete s.ctx.now;
  s.ctx.exec = fakeExec(() => ({ stdout: '["Ingrid Moe"]' }));
  s.put(FINDING());
  const { startRun: start } = require('../lib/runs');
  const run = start({ env: s.env, sessionId: 's2', skill: 'security-scan', scope: [], now: new Date() });
  fs.copyFileSync(path.join(runDir(s.env, s.run.id), 'findings.json'), path.join(runDir(s.env, run.id), 'findings.json'));
  const r = await cli(s, ['abc123def4', '--session', 's2']);
  assert.equal(r.code, 0, r.err);
  const [first] = r.out.split('\n');
  assert.ok(first.includes(path.join(s.root, 'evidence')), first);
  const rest = r.out.slice(first.length);
  assert.ok(rest.includes('<HOME>\\AppData\\Roaming\\<FOLDER>\\x9svc.exe'));
  assert.ok(/before you share/i.test(rest));
  assert.ok(!/zoltan|kestrel|4711/i.test(rest));
  // nothing of it goes to the logs
  for (const f of ['pc-care.log', 'log.jsonl']) assert.ok(!fs.existsSync(path.join(s.root, f)));

  // what the check behind redaction is not sure of is said before the text, with file and line and without the value
  const odd = FINDING();
  odd.evidence.autostart[0].name = 'xmoesync';
  writeAtomic(path.join(runDir(s.env, run.id), 'findings.json'), JSON.stringify({ findings: [odd], scannedAt: new Date().toISOString() }));
  const warned = await cli(s, ['abc123def4', '--session', 's2']);
  assert.equal(warned.code, 0, warned.err);
  const at = warned.out.search(/Check report\.redacted\.md, line \d+/);
  assert.ok(at > 0 && at < warned.out.indexOf('# `x9svc.exe`'), warned.out.slice(0, 900));
  assert.ok(!/moe/i.test(warned.out.slice(0, warned.out.indexOf('# `x9svc.exe`'))));
  // a name that cannot be read is said
  s.ctx.exec = fakeExec(() => ({ code: 1 }));
  assert.match((await cli(s, ['abc123def4', '--session', 's2'])).out, /full name of the account is not known/);

  s.ctx.redact = (x) => x;
  const bad = await cli(s, ['abc123def4', '--session', 's2']);
  assert.equal(bad.code, 1);
  assert.match(bad.err + bad.out, /report\.redacted\.md.*not written.*home folder/s);
  assert.ok(!/zoltan|kestrel/i.test(bad.err + bad.out));

  for (const args of [[], ['abc123def4'], ['nope', '--session', 's2'], ['a', 'b', '--session', 's2']]) assert.equal((await cli(s, args)).code, 1, args.join(' '));
});

test('what was done since: moved, taken out again, switched on again', (t) => {
  const s = setup(t, { actions: [{ action: 'quarantine-file', outcome: 'done' }, { action: 'disable-autostart', outcome: 'skipped' }, { action: 'disable-autostart', outcome: 'done' }] });
  assert.match(read(s.build(), 'forum-post.md'), /moved to quarantine, and is not there any more\n- Its startup entries were switched off\n/);
  fs.writeFileSync(path.join(runDir(s.env, s.run.id), 'switched-off.json'), JSON.stringify([{ findingId: 'abc123def4', state: 'restored' }]));
  assert.match(read(s.build(), 'forum-post.md'), /switched off, and switched on again later/);
});

test('a name cut in half by the scan does not get through', (t) => {
  const finding = FINDING();
  finding.evidence.autostart[0].name = 'sync of zolt ... (40 characters left out)';
  const r = setup(t, { finding }).build();
  for (const name of SHARED) {
    assert.ok(!/zolt/i.test(read(r, name)), name);
    assert.ok(read(r, name).includes('sync of'), name);
  }
});

test('names of the user\'s own folders, a certificate nobody vouches for and other accounts stay out', (t) => {
  const finding = FINDING();
  const file = `${HOME}\\Documents\\Divorce papers\\x9svc.exe`;
  finding.evidence.path = file;
  finding.evidence.processes[0].path = file;
  finding.evidence.autostart[0].path = file;
  finding.evidence.autostart[0].name = 'Sync for Hagen'; // known only as the account a process runs under
  const r = setup(t, { finding, files: { [file]: BYTES } }).build();
  for (const name of SHARED) {
    const text = read(r, name);
    for (const x of ['Divorce', 'Hagen', 'Private Signing']) assert.ok(!text.includes(x), `${name}: ${x}`);
    assert.ok(text.includes('<HOME>\\Documents\\<FOLDER>\\x9svc.exe'), name);
  }
});

test('T6: a name that ends in a link with a path does not refuse every shared file', (t) => {
  for (const name of ['see https://evil.example.invalid/a/b', 'see evil.com/a/b', 'https://evil.example.invalid/a`b', 'www.evil.qqq/a']) {
    const finding = FINDING();
    finding.evidence.autostart[0].name = name;
    finding.evidence.program.name = name;
    const r = setup(t, { finding }).build();
    assert.deepEqual(r.refused, [], name);
    for (const f of SHARED) assert.ok(!/invalid\/a|com\/a|qqq\/a|`b/.test(read(r, f)), `${name} ${f}`);
  }
});

test('T7: words that are ordinary and a name too give one summary for each file', async (t) => {
  const home = ['C:', 'Users', 'win'].join('\\');
  const file = `${home}\\winlogger.exe`;
  const finding = FINDING();
  finding.evidence = { path: file, fileState: STATE, signals: ['autostart-unsigned'], signature: { status: 'unsigned' }, autostart: [1, 2, 3].map((n) => ({ kind: 'run-key', name: `Windows part ${n}`, location: 'HKCU', path: file })) };
  const s = setup(t, { finding, files: { [file]: BYTES }, ctx: { home, os: { ...OS, userInfo: () => ({ username: 'win' }) }, exec: fakeExec(() => ({ stdout: '["Win"]' })) }, env: { USERNAME: 'win', USERPROFILE: home } });
  const r = s.build();
  assert.deepEqual(r.refused, []);
  for (const f of SHARED) {
    const of = r.warnings.filter((w) => w.file === f);
    assert.equal(of.length, 1, f);
    assert.ok(of[0].ordinary && of[0].lines.length > 1, f);
  }
  const { out } = await cli(s, ['abc123def4', '--session', 's1']);
  assert.equal(out.split('\n').filter((l) => l.startsWith('Look through report.redacted.md')).length, 1);
  assert.ok(!/^Check /m.test(out));
});

// ---- the final fix wave

test('B2: a shortcut or launch agent that was switched off is not taken for the program', (t) => {
  const mac = ['', 'Users', 'zoltan'].join('/');
  const LNK = `${HOME}\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\go.lnk`;
  for (const [platform, file, entry, root, home] of [
    ['win32', SAMPLE, LNK, 'C:\\', HOME], ['darwin', '/opt/x/worker', `${mac}/Library/LaunchAgents/invalid.example.plist`, '/', mac],
  ]) {
    const finding = FINDING();
    finding.evidence.path = file;
    const s = setup(t, { finding, files: { [file]: BYTES, [entry]: 'the entry, another file' }, ctx: { platform, home, volumeRoot: root } });
    const ctx = { ...s.ctx, env: s.env };
    ctx.fs.mkdirSync(runDir(s.env, s.run.id), { recursive: true }); // where the record of what was put back is kept
    const move = (src, more) => quarantineItem({ src, runId: s.run.id, findingId: finding.id, ctx, security: true, ...more });
    const back = () => restore({ runId: s.run.id, ids: [finding.id], ctx });
    const is = (when, from, quarantined) => {
      const r = s.build();
      const e = JSON.parse(read(r, 'evidence.json')).file;
      assert.deepEqual([e.path, e.sha256, e.sizeBytes, e.sha256From, !!e.quarantine], [file, sha(BYTES), BYTES.length, from, quarantined], `${platform} ${when}`);
      assert.ok(!read(r, 'report.md').includes('invalid.example.plist') && !read(r, 'report.md').includes('go.lnk'), `${platform} ${when}`);
    };
    move(entry);
    is('switched off only', 'file', false);
    move(file, { seal: true });
    is('also in quarantine', 'quarantine-record', true);
    back();
    is('both put back', 'quarantine-record', false);
    const only = setup(t, { finding, files: { [file]: BYTES, [entry]: 'the entry, another file' }, ctx: { platform, home, volumeRoot: root } });
    const octx = { ...only.ctx, env: only.env };
    quarantineItem({ src: entry, runId: only.run.id, findingId: finding.id, ctx: octx, security: true });
    restore({ runId: only.run.id, ids: [finding.id], ctx: octx });
    const e = JSON.parse(read(only.build(), 'evidence.json')).file;
    assert.deepEqual([e.sha256, e.sha256From], [sha(BYTES), 'file'], `${platform} the entry put back`);
  }
});

test('B2: the record is found whatever the case of the path, except on Linux', (t) => {
  for (const [platform, file, root, found] of [['win32', SAMPLE, 'C:\\', true], ['darwin', '/opt/x/Worker', '/', true], ['linux', '/opt/x/Worker', '/', false]]) {
    const finding = FINDING();
    finding.evidence.path = file.toUpperCase();
    const s = setup(t, { finding, files: { [file]: BYTES }, ctx: { platform, volumeRoot: root, home: platform === 'win32' ? HOME : '/h' } });
    quarantineItem({ src: file, runId: s.run.id, findingId: finding.id, ctx: { ...s.ctx, env: s.env }, security: true, seal: true });
    assert.equal(!!JSON.parse(read(s.build(), 'evidence.json')).file.quarantine, found, platform);
  }
});

test('B2: a program inside an app that was moved as a whole is found inside it', (t) => {
  const app = '/Applications/Invented.app';
  const file = `${app}/Contents/MacOS/Invented`;
  const finding = FINDING();
  finding.evidence.path = file;
  const s = setup(t, { finding, files: { [file]: BYTES, [`${app}/Contents/Info.plist`]: 'much more text than the program has' }, ctx: { platform: 'darwin', home: '/h', volumeRoot: '/' }, actions: [{ action: 'uninstall', kind: 'app-bundle', outcome: 'done' }] });
  const ctx = { ...s.ctx, env: s.env };
  const { stored } = quarantineItem({ src: app, runId: s.run.id, findingId: finding.id, ctx, security: true });
  const r = s.build();
  const e = JSON.parse(read(r, 'evidence.json')).file;
  assert.deepEqual([e.path, e.sha256, e.sizeBytes, e.sha256From, e.quarantine.stored], [file, sha(BYTES), BYTES.length, 'quarantined-copy', `${stored}/Contents/MacOS/Invented`]);
  assert.match(read(r, 'forum-post.md'), /Its app was moved to quarantine\n/);
  // another file than the one of the scan
  ctx.fs.nodes.get(`${stored}/Contents/MacOS/Invented`).ctimeMs = 9;
  assert.equal(JSON.parse(read(s.build(), 'evidence.json')).file.sha256From, 'quarantined-copy-unsure');
  ctx.fs.nodes.get(`${stored}/Contents/MacOS/Invented`).ctimeMs = 0;
  restore({ runId: s.run.id, ids: [finding.id], ctx });
  const back = s.build();
  assert.equal(JSON.parse(read(back, 'evidence.json')).file.sha256From, 'file');
  assert.match(read(back, 'forum-post.md'), /Its app was moved to quarantine, and is not there any more\n/);
});

test('B3: what was done in part, not confirmed or only started is said that way', (t) => {
  const said = (x) => read(setup(t, { actions: [{ outcome: 'done', ...x }] }).build(), 'forum-post.md');
  assert.match(said({ action: 'stop-process' }), /- Its running processes were stopped\n/);
  assert.match(said({ action: 'stop-process', partial: true }), /- Only some of its running processes were stopped\n/);
  assert.match(said({ action: 'disable-autostart' }), /- Its startup entries were switched off\n/);
  assert.match(said({ action: 'disable-autostart', partial: true }), /- Only some of its startup entries were switched off\n/);
  assert.match(said({ action: 'disable-autostart', unconfirmed: true }), /- Its startup entries were changed, but that they are off could not be confirmed\n/);
  assert.match(said({ action: 'disable-autostart', unconfirmed: true, partial: true }), /- Only some of its startup entries were changed, and that they are off could not be confirmed\n/);
  assert.match(said({ action: 'uninstall' }), /- The uninstaller of its program was started\n/);
});
