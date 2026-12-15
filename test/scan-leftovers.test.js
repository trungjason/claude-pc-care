'use strict';
// Leftover-folder scanner (Task 12). Everything runs on the in-memory fs with invented folders, so every
// platform's paths work on any host; nothing here touches a real drive.
const test = require('node:test');
const assert = require('node:assert/strict');
const { scanLeftovers, scanLeftoversDetailed, matchScore, isShared } = require('../lib/scan/disk/leftovers');
const { validate } = require('../lib/findings');
const { isProtected } = require('../lib/protect');
const { evaluateSelection } = require('../lib/plan');
const { memFs } = require('./helpers/mem-fs');
const { fakeExec } = require('./helpers/fake-exec');

const NOW = new Date('2026-06-15T12:00:00Z');
const DAY = 864e5;
const ago = (days) => NOW.getTime() - days * DAY;
const HOMES = { win32: ['C:', '\\Users\\alice'].join(''), darwin: '/Users/alice', linux: '/home/alice' };
const WIN_ENV = (extra = {}) => ({
  ProgramData: 'C:\\ProgramData',
  LOCALAPPDATA: `${HOMES.win32}\\AppData\\Local`,
  APPDATA: `${HOMES.win32}\\AppData\\Roaming`,
  ProgramFiles: 'C:\\Program Files',
  'ProgramFiles(x86)': 'C:\\Program Files (x86)',
  SystemRoot: 'C:\\Windows',
  PATH: 'C:\\Windows\\System32;C:\\Windows',
  ...extra,
});
const OLD = { size: 4096, mtimeMs: ago(200) };
const file = (size = 4096, days = 200) => ({ size, mtimeMs: ago(days) });

function mk(platform, { files = {}, fsOpts = {}, env, scope, isAdmin = false } = {}) {
  const logs = [];
  const ctx = {
    platform,
    home: HOMES[platform],
    env: env || (platform === 'win32' ? WIN_ENV() : {}),
    now: NOW,
    exec: fakeExec({}),
    fs: memFs(files, { platform, ...fsOpts }),
    isAdmin,
    scope: scope || [platform === 'win32' ? 'C:\\' : '/'],
    budgetMs: undefined,
    scanStartedAt: Date.now(),
    log: (m) => logs.push(m),
  };
  return { ctx, logs };
}

const prog = (name, extra = {}) => ({ name, publisher: '', version: '1.0', executables: [], source: 'registry', isApp: true, ...extra });
const PROGRAMS = [
  prog('Foo Studio', { publisher: 'Contoso Software', installDir: 'C:\\Program Files\\Foo Studio', executables: ['C:\\Program Files\\Foo Studio\\foostudio.exe'] }),
  prog('Microsoft Visual Studio Code', { publisher: 'Microsoft Corporation' }),
];

// ---------------------------------------------------------------- matchScore

test('matchScore: a name nothing resembles scores under 0.3, the same name 1, and noise words do not count', () => {
  assert.ok(matchScore('OldApp', PROGRAMS) < 0.3);
  assert.equal(matchScore('Foo Studio', PROGRAMS), 1);
  assert.equal(matchScore('foo-studio', PROGRAMS), 1); // case and punctuation are ignored
  assert.equal(matchScore('FooStudio Inc.', PROGRAMS), 1); // so are company suffixes
  assert.ok(matchScore('Code', PROGRAMS) >= 0.6); // one word of "Microsoft Visual Studio Code"
  assert.ok(matchScore('Contoso', PROGRAMS) >= 0.6); // the publisher
  assert.ok(matchScore('ContosoSoftware', PROGRAMS) >= 0.6);
  assert.equal(matchScore('', PROGRAMS), 0);
  assert.equal(matchScore('OldApp', []), 0);
});

test('matchScore: bundle ids are compared by their parts, install folder names count, and a loose resemblance is in between', () => {
  const programs = [prog('Contoso Paint', { bundleId: 'com.contoso.paint', installDir: '/Applications/Contoso Paint.app' }), prog('BlueApp')];
  assert.ok(matchScore('com.contoso.paint', programs) >= 0.6);
  assert.ok(matchScore('com.contoso.paint.helper', programs) >= 0.6);
  assert.ok(matchScore('Contoso Paint.app', programs) >= 0.6);
  const loose = matchScore('GreenApp', programs);
  assert.ok(loose >= 0.3 && loose < 0.6, String(loose));
  assert.ok(matchScore('com.nothing.here', programs) < 0.3);
});

test('isShared: system folders are shared; Google only while a Google program is installed', () => {
  for (const n of ['Microsoft', 'Packages', 'Temp', 'Programs', 'Apple', 'com.apple.Safari', 'Windows']) assert.equal(isShared(n, PROGRAMS), true, n);
  assert.equal(isShared('Google', PROGRAMS), false);
  assert.equal(isShared('Google', [...PROGRAMS, prog('Google Chrome', { publisher: 'Google LLC' })]), true);
  assert.equal(isShared('OldApp', PROGRAMS), false);
});

// ---------------------------------------------------------------- win32

const OLD_APP = { 'C:\\ProgramData\\OldApp\\data.bin': file(5000) };

test('win32: ProgramData\\OldApp with no matching program is a high-confidence check-first finding, worded as "no match"', async () => {
  const { ctx } = mk('win32', { files: OLD_APP });
  const found = await scanLeftovers(ctx, { programs: PROGRAMS, complete: true });
  assert.equal(found.length, 1);
  const f = found[0];
  assert.deepEqual(validate(f), []);
  assert.equal(f.kind, 'leftover');
  assert.equal(f.skill, 'disk-cleanup');
  assert.equal(f.tier, 'check');
  assert.equal(f.confidence, 'high');
  assert.deepEqual(f.paths, ['C:\\ProgramData\\OldApp']);
  assert.equal(f.sizeBytes, 5000);
  assert.deepEqual(f.actions, [{ type: 'quarantine', reversible: true }]);
  assert.equal(f.needsAdmin, undefined);
  const text = f.title + f.reasons.join(' ');
  assert.match(text, /no installed program matches/i);
  assert.doesNotMatch(text, /leftover of an uninstalled/i);
  assert.ok(f.reasons.some((r) => /portable apps, command-line tools or games/i.test(r)), 'says what the programs list misses');
  // what the scanner offers is what act accepts
  const home = HOMES.win32;
  const o = { platform: 'win32', home, env: WIN_ENV(), scope: ['C:\\'], finding: f, action: 'quarantine' };
  assert.equal(isProtected(f.paths[0], { ...o, individuallyPicked: false }).protected, false);
  const ev = evaluateSelection(f, 'tier:check', new Map([[f.id, f]]));
  assert.equal(ev.ok && ev.allowed, true);
});

test('win32: AppData\\Roaming\\Code is not a leftover while Microsoft Visual Studio Code is installed', async () => {
  const files = { [`${HOMES.win32}\\AppData\\Roaming\\Code\\settings.json`]: file(300), [`${HOMES.win32}\\AppData\\Roaming\\OldTool\\settings.json`]: file(300) };
  const { ctx } = mk('win32', { files });
  const found = await scanLeftovers(ctx, { programs: PROGRAMS, complete: true });
  assert.deepEqual(found.map((f) => f.paths[0]), [`${HOMES.win32}\\AppData\\Roaming\\OldTool`]);
});

test('win32: a folder under Roaming or Local AppData holds settings and is at best your-call, never check', async () => {
  const files = { [`${HOMES.win32}\\AppData\\Roaming\\OldTool\\s.json`]: file(300), [`${HOMES.win32}\\AppData\\Local\\OtherTool\\s.json`]: file(300) };
  const found = await scanLeftovers(mk('win32', { files }).ctx, { programs: PROGRAMS, complete: true });
  assert.equal(found.length, 2);
  for (const f of found) {
    assert.equal(f.tier, 'yours');
    assert.equal(f.confidence, 'high');
    assert.ok(f.reasons.some((r) => /settings or saved data/i.test(r)));
    assert.deepEqual(validate(f), []);
  }
});

test('win32: shared folders (Microsoft, Packages, Temp, Programs) are never flagged', async () => {
  const files = {};
  for (const n of ['Microsoft', 'Packages', 'Temp', 'Programs', 'Apple Computer']) files[`C:\\ProgramData\\${n}\\x.bin`] = file(100);
  files[`${HOMES.win32}\\AppData\\Local\\Programs\\x.bin`] = file(100);
  files[`${HOMES.win32}\\AppData\\Local\\Temp\\x.bin`] = file(100);
  assert.deepEqual(await scanLeftovers(mk('win32', { files }).ctx, { programs: PROGRAMS, complete: true }), []);
});

test('win32: a folder changed in the last 30 days is skipped, by its newest file anywhere inside, not just its own time', async () => {
  const files = {
    'C:\\ProgramData\\Fresh\\a.bin': file(100, 1), // modified yesterday
    'C:\\ProgramData\\Deep\\x\\y\\z.bin': file(100, 2), // a recent file far inside
    'C:\\ProgramData\\Deep\\old.bin': file(100, 300),
    'C:\\ProgramData\\Edge\\a.bin': file(100, 31), // just over 30 days
    'C:\\ProgramData\\Edge2\\a.bin': file(100, 29), // just under
  };
  const { ctx } = mk('win32', { files, fsOpts: { dirMtimes: { 'C:\\ProgramData\\Deep': ago(300), 'C:\\ProgramData\\Deep\\x': ago(300), 'C:\\ProgramData\\Deep\\x\\y': ago(300) } } });
  const found = await scanLeftovers(ctx, { programs: PROGRAMS, complete: true });
  assert.deepEqual(found.map((f) => f.paths[0]), ['C:\\ProgramData\\Edge']);
});

test('win32: a folder that cannot be walked completely is never offered (it cannot be shown to be idle)', async () => {
  const files = { 'C:\\ProgramData\\Locked\\a.bin': file(100), 'C:\\ProgramData\\Locked\\sub\\b.bin': file(100) };
  const { ctx } = mk('win32', { files, fsOpts: { denied: ['C:\\ProgramData\\Locked\\sub'] } });
  assert.deepEqual(await scanLeftovers(ctx, { programs: PROGRAMS, complete: true }), []);
  // the time budget ran out
  const slow = mk('win32', { files: OLD_APP });
  slow.ctx.budgetMs = 5;
  slow.ctx.scanStartedAt = 0;
  slow.ctx.clock = (() => { let t = 0; return () => (t += 10); })();
  assert.deepEqual(await scanLeftovers(slow.ctx, { programs: PROGRAMS, complete: true }), []);
});

test('win32: an empty folder, and a link, are not listed', async () => {
  const { ctx } = mk('win32', { files: {}, fsOpts: { dirs: ['C:\\ProgramData\\Empty'], links: ['C:\\ProgramData\\Linked'] } });
  assert.deepEqual(await scanLeftovers(ctx, { programs: PROGRAMS, complete: true }), []);
});

test('win32: a loose resemblance is a medium-confidence your-call finding that names the closest program', async () => {
  const programs = [...PROGRAMS, prog('BlueApp')];
  const { ctx } = mk('win32', { files: { 'C:\\ProgramData\\GreenApp\\a.bin': file(100) } });
  const [f] = await scanLeftovers(ctx, { programs, complete: true });
  assert.equal(f.confidence, 'medium');
  assert.equal(f.tier, 'yours');
  assert.match(f.title, /may belong to an uninstalled program/);
  assert.ok(f.reasons.some((r) => /loosely resembles an installed program \(BlueApp\)/.test(r)));
});

test('win32: <vendor>\\<product> folders are examined two levels down when the vendor matches an installed program', async () => {
  const files = {
    'C:\\ProgramData\\Contoso\\OldProduct\\a.bin': file(100),
    'C:\\ProgramData\\Contoso\\Foo Studio\\b.bin': file(100),
    'C:\\ProgramData\\Gone Vendor\\Product\\c.bin': file(100),
    'C:\\ProgramData\\Microsoft\\Windows\\d.bin': file(100),
  };
  const found = await scanLeftovers(mk('win32', { files }).ctx, { programs: PROGRAMS, complete: true });
  assert.deepEqual(found.map((f) => f.paths[0]).sort(), ['C:\\ProgramData\\Contoso\\OldProduct', 'C:\\ProgramData\\Gone Vendor']);
});

test('win32: a folder an installed program lives in (by install folder or executable) is never a leftover', async () => {
  const programs = [prog('Zeta', { installDir: 'C:\\ProgramData\\Mystery', executables: [] }), prog('Eta', { executables: ['C:\\ProgramData\\Hidden\\bin\\eta.exe'] })];
  const files = { 'C:\\ProgramData\\Mystery\\a.bin': file(100), 'C:\\ProgramData\\Hidden\\bin\\eta.exe': file(100), 'C:\\ProgramData\\Other\\a.bin': file(100) };
  const found = await scanLeftovers(mk('win32', { files }).ctx, { programs, complete: true });
  assert.deepEqual(found.map((f) => f.paths[0]), ['C:\\ProgramData\\Other']);
});

test('win32: a folder holding a program that is on PATH is not a leftover', async () => {
  const files = {
    'C:\\ProgramData\\ToolX\\bin\\toolx.exe': file(100),
    'C:\\ProgramData\\ToolY\\toolY.exe': file(100),
    'C:\\Tools\\toolY.exe': file(100),
    'C:\\ProgramData\\ToolZ\\toolz.exe': file(100),
  };
  const env = WIN_ENV({ PATH: 'C:\\Windows;C:\\ProgramData\\ToolX\\bin;C:\\Tools' });
  const found = await scanLeftovers(mk('win32', { files, env }).ctx, { programs: PROGRAMS, complete: true });
  assert.deepEqual(found.map((f) => f.paths[0]), ['C:\\ProgramData\\ToolZ']);
});

test('win32: a folder a caches.json entry covers (or holds) is never also a leftover', async () => {
  const L = `${HOMES.win32}\\AppData\\Local`;
  const files = {
    [`${L}\\npm-cache\\a.bin`]: file(100), // npm-cache entry
    [`${L}\\Google\\Chrome\\User Data\\Default\\Cache\\c.bin`]: file(100), // holds Chrome's cache folder
    [`${L}\\Plain\\a.bin`]: file(100),
  };
  const found = await scanLeftovers(mk('win32', { files }).ctx, { programs: PROGRAMS, complete: true });
  assert.deepEqual(found.map((f) => f.paths[0]), [`${L}\\Plain`]);
});

test('win32: Program Files leftovers need admin unless elevated; a medium one is dropped (act would refuse it)', async () => {
  const files = { 'C:\\Program Files\\OldThing\\a.bin': file(100), 'C:\\Program Files\\BlueAppX\\a.bin': file(100), 'C:\\Program Files\\Foo Studio\\foostudio.exe': file(100) };
  const programs = [...PROGRAMS, prog('BlueAppY')];
  const plain = await scanLeftovers(mk('win32', { files }).ctx, { programs, complete: true });
  assert.deepEqual(plain.map((f) => f.paths[0]), ['C:\\Program Files\\OldThing']);
  const f = plain[0];
  assert.equal(f.tier, 'check');
  assert.equal(f.needsAdmin, true);
  assert.ok(f.reasons.some((r) => /admin rights/i.test(r) && /not a tier pick/i.test(r)));
  // act takes it when named individually, not by a tier pick
  const o = { platform: 'win32', home: HOMES.win32, env: WIN_ENV(), scope: ['C:\\'], finding: f, action: 'quarantine' };
  assert.equal(isProtected(f.paths[0], { ...o, individuallyPicked: true }).protected, false);
  assert.equal(isProtected(f.paths[0], { ...o, individuallyPicked: false }).protected, true);
  const admin = await scanLeftovers(mk('win32', { files, isAdmin: true }).ctx, { programs, complete: true });
  assert.equal(admin[0].needsAdmin, undefined);
});

test('win32: a GUID or hex-string folder, and a name too short to compare, are never flagged', async () => {
  const files = {
    'C:\\ProgramData\\{3F2504E0-4F89-11D3-9A0C-0305E82C3301}\\a.bin': file(100),
    'C:\\ProgramData\\0123456789abcdef0123\\a.bin': file(100),
    'C:\\ProgramData\\R\\a.bin': file(100),
    'C:\\ProgramData\\Qt\\a.bin': file(100),
  };
  assert.deepEqual(await scanLeftovers(mk('win32', { files }).ctx, { programs: PROGRAMS, complete: true }), []);
  assert.equal(matchScore('Qt', PROGRAMS), 1);
});

test('win32: nothing outside the run scope is offered', async () => {
  const { ctx } = mk('win32', { files: OLD_APP, scope: ['D:\\'] });
  assert.deepEqual(await scanLeftovers(ctx, { programs: PROGRAMS, complete: true }), []);
});

test('names are cleaned for display, but the path is exactly what is on disk', async () => {
  const name = 'Odd\u202eName\u0007 App';
  const { ctx } = mk('win32', { files: { [`C:\\ProgramData\\${name}\\a.bin`]: file(100) } });
  const [f] = await scanLeftovers(ctx, { programs: PROGRAMS, complete: true });
  assert.equal(f.paths[0], `C:\\ProgramData\\${name}`);
  assert.doesNotMatch(f.title + f.reasons.join(''), /[\u202e\u0007]/);
  assert.match(f.title, /OddName App/);
});

// ---------------------------------------------------------------- the programs list

test('an incomplete or empty program list gives no leftovers at all, and says why', async () => {
  const { ctx, logs } = mk('win32', { files: OLD_APP });
  const d = await scanLeftoversDetailed(ctx, { programs: PROGRAMS, complete: false, failed: ['registry'] });
  assert.deepEqual(d.findings, []);
  assert.equal(d.complete, false);
  assert.match(d.notes[0], /may be incomplete \(registry/);
  assert.equal(logs.length, 1);
  const empty = await scanLeftoversDetailed(mk('win32', { files: OLD_APP }).ctx, { complete: true, programs: [] });
  assert.deepEqual(empty.findings, []);
  assert.match(empty.notes[0], /no installed programs were found/);
  // the shared list is used when no programs are passed, and it decides completeness even for a list handed in
  // without saying so: a failing registry query switches leftovers off
  const registry = mk('win32', { files: OLD_APP });
  registry.ctx.exec = fakeExec({});
  assert.deepEqual(await scanLeftovers(registry.ctx), []);
  assert.ok(registry.logs.some((l) => /Leftover scan skipped/.test(l)));
  const handedIn = mk('win32', { files: OLD_APP });
  handedIn.ctx.exec = fakeExec({});
  assert.deepEqual(await scanLeftovers(handedIn.ctx, { programs: PROGRAMS }), []);
});

// ---------------------------------------------------------------- darwin and linux

test('darwin: Application Support, Preferences and Containers are information only, with the how-to first', async () => {
  const lib = '/Users/alice/Library';
  const files = {
    [`${lib}/Application Support/Old Tool/a.db`]: file(100),
    [`${lib}/Containers/com.old.tool/Data/a`]: file(100),
    [`${lib}/Preferences/OldTool/a`]: file(100),
    [`${lib}/Application Support/com.apple.sharedfilelist/a`]: file(100),
    [`${lib}/Containers/com.apple.Notes/a`]: file(100),
  };
  const found = await scanLeftovers(mk('darwin', { files }).ctx, { complete: true, programs: [prog('Foo Studio', { bundleId: 'com.contoso.foo' })] });
  assert.deepEqual(found.map((f) => f.paths[0]).sort(), [`${lib}/Application Support/Old Tool`, `${lib}/Containers/com.old.tool`, `${lib}/Preferences/OldTool`]);
  for (const f of found) {
    assert.deepEqual(f.actions, []);
    assert.equal(f.tier, 'yours');
    assert.match(f.reasons[0], /^Remove it by hand: in Finder/);
    assert.deepEqual(validate(f), []);
  }
});

test('darwin: ~/Library/Caches folders can be quarantined, and act accepts them', async () => {
  const files = { '/Users/alice/Library/Caches/com.old.tool/a': file(100), '/Users/alice/Library/Caches/com.apple.Safari/a': file(100) };
  const { ctx } = mk('darwin', { files });
  const found = await scanLeftovers(ctx, { complete: true, programs: [prog('Foo Studio', { bundleId: 'com.contoso.foo' })] });
  assert.equal(found.length, 1);
  const f = found[0];
  assert.deepEqual(f.actions, [{ type: 'quarantine', reversible: true }]);
  assert.equal(f.tier, 'check');
  assert.equal(isProtected(f.paths[0], { platform: 'darwin', home: HOMES.darwin, env: {}, scope: ['/'], finding: f, individuallyPicked: true, action: 'quarantine' }).protected, false);
});

test('linux: ~/.config and ~/.local/share hold settings and are at best your-call; ~/.cache is covered by its cache entry', async () => {
  const files = {
    '/home/alice/.config/oldtool/a': file(100),
    '/home/alice/.config/systemd/a': file(100),
    '/home/alice/.local/share/oldgame/save.dat': file(100),
    '/home/alice/.cache/oldtool/a': file(100),
  };
  const found = await scanLeftovers(mk('linux', { files }).ctx, { complete: true, programs: [prog('foo-studio')] });
  assert.deepEqual(found.map((f) => f.paths[0]).sort(), ['/home/alice/.config/oldtool', '/home/alice/.local/share/oldgame']);
  for (const f of found) {
    assert.equal(f.tier, 'yours');
    assert.deepEqual(f.actions, [{ type: 'quarantine', reversible: true }]);
  }
});

test('linux: an executable of the folder on PATH means it is not a leftover', async () => {
  const files = { '/home/alice/.local/share/mytool/mytool': { size: 100, mtimeMs: ago(200) }, '/usr/local/bin/mytool': 10, '/home/alice/.local/share/other/data': file(100) };
  const { ctx } = mk('linux', { files, env: { PATH: '/usr/bin:/usr/local/bin' } });
  const found = await scanLeftovers(ctx, { complete: true, programs: [prog('foo-studio')] });
  assert.deepEqual(found.map((f) => f.paths[0]), ['/home/alice/.local/share/other']);
});

test('never throws on an unusual platform or a missing folder', async () => {
  const { ctx } = mk('linux', { files: {} });
  assert.deepEqual(await scanLeftovers(ctx, { complete: true, programs: [prog('x')] }), []);
  const odd = mk('freebsd', { files: {} });
  assert.deepEqual(await scanLeftovers(odd.ctx, { complete: true, programs: [prog('x')] }), []);
});
