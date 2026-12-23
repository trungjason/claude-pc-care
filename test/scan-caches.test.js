'use strict';
// Cache scanner and system (hands off) scanner (Task 10). Scanning runs against fake homes: either an
// in-memory fs (test/helpers/mem-fs.js, so every platform's paths work on any host) or a real temp
// folder. Every OS tool goes through fakeExec; nothing here deletes or runs a cleaner.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { scanCaches, scanCachesDetailed, loadEntries, validateEntry, splitPattern } = require('../lib/scan/disk/caches');
const { scanSystem } = require('../lib/scan/disk/system');
const { validate, findingId } = require('../lib/findings');
const { isProtected } = require('../lib/protect');
const { fakeExec } = require('./helpers/fake-exec');
const { memFs } = require('./helpers/mem-fs');
const { tmpHome } = require('./helpers/tmp');
const { startRun, runDir } = require('../lib/runs');
const { approvePlan } = require('../lib/plan');
const { act } = require('../lib/act');
const { rollUp } = require('../lib/findings');

const NOW = new Date('2026-06-15T12:00:00Z');
const NOW_MS = NOW.getTime();
const HOUR = 3600e3;
const DAY = 24 * HOUR;
const MB = 2 ** 20;
const PLATFORMS = ['win32', 'darwin', 'linux'];
// Home folders are built from pieces: the repo's privacy test refuses literal home paths.
const HOMES = { win32: ['C:', '\\Users\\alice'].join(''), darwin: '/Users/alice', linux: '/home/alice' };
const VOLUME = { win32: 'C:\\', darwin: '/', linux: '/' };
const PS_KEY = 'powershell.exe -NoProfile -NonInteractive -Command -';

const pathFor = (platform) => (platform === 'win32' ? path.win32 : path.posix);
const at = (platform, ...segs) => pathFor(platform).join(HOMES[platform], ...segs);

function mk(platform, files = {}, o = {}) {
  const logs = [];
  const ctx = {
    platform,
    home: HOMES[platform],
    env: o.env || {},
    now: NOW,
    exec: o.exec || fakeExec({}),
    fs: memFs(files, { platform, ...o.fs }),
    isAdmin: !!o.isAdmin,
    scope: o.scope || [VOLUME[platform]],
    budgetMs: o.budgetMs,
    scanStartedAt: Date.now(),
    log: (m) => logs.push(m),
  };
  return { ctx, logs };
}

const byEntry = (findings, id) => findings.find((f) => f.id === findingId('cache', id));
const titles = (list) => list.map((f) => f.title).sort();

// ---------------------------------------------------------------- brief scenario

test('win32: npm cache and Chrome cache are two safe findings; profile files are never listed', async () => {
  const files = {
    [at('win32', 'AppData', 'Local', 'npm-cache', '_cacache', 'content.bin')]: 2 * MB,
    [at('win32', 'AppData', 'Local', 'Google', 'Chrome', 'User Data', 'Default', 'Cache', 'Cache_Data', 'data_0')]: 3000,
    [at('win32', 'AppData', 'Local', 'Google', 'Chrome', 'User Data', 'Default', 'Login Data')]: 500,
    [at('win32', 'AppData', 'Local', 'Google', 'Chrome', 'User Data', 'Default', 'Cookies')]: 400,
    [at('win32', 'AppData', 'Local', 'Google', 'Chrome', 'User Data', 'Local State')]: 100,
  };
  const { ctx, logs } = mk('win32', files);
  const found = await scanCaches(ctx);
  assert.equal(found.length, 2, titles(found).join(', '));
  assert.ok(found.every((f) => f.tier === 'safe' && f.kind === 'cache' && f.skill === 'disk-cleanup'));
  const npm = byEntry(found, 'npm-cache');
  assert.equal(npm.sizeBytes, 2 * MB);
  assert.deepEqual(npm.paths, [at('win32', 'AppData', 'Local', 'npm-cache')]);
  assert.deepEqual(npm.actions, [{ type: 'native-clean', reversible: false, command: ['npm', 'cache', 'clean', '--force'] }]);
  const chrome = byEntry(found, 'chrome-cache');
  assert.equal(chrome.sizeBytes, 3000);
  assert.deepEqual(chrome.paths, [at('win32', 'AppData', 'Local', 'Google', 'Chrome', 'User Data', 'Default', 'Cache')]);
  assert.deepEqual(chrome.actions, [{ type: 'delete-permanent', reversible: false }]);
  const listed = found.flatMap((f) => f.paths).join('\n').toLowerCase();
  assert.ok(!listed.includes('login data') && !listed.includes('cookies') && !listed.includes('local state'));
  assert.ok(chrome.reasons.some((r) => /close the browser/i.test(r)));
  for (const f of found) assert.deepEqual(validate(f), []);
  assert.deepEqual(logs, []);
});

test('the same scan on a real temp folder (host platform)', async (t) => {
  const platform = process.platform === 'win32' || process.platform === 'darwin' ? process.platform : 'linux';
  const home = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'pcc-caches-')));
  t.after(() => fs.rmSync(home, { recursive: true, force: true }));
  const put = (rel, size) => {
    const p = path.join(home, ...rel);
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, Buffer.alloc(size, 1));
  };
  const rels = {
    win32: { npm: ['AppData', 'Local', 'npm-cache', 'a.bin'], chrome: ['AppData', 'Local', 'Google', 'Chrome', 'User Data', 'Default', 'Cache', 'b.bin'], login: ['AppData', 'Local', 'Google', 'Chrome', 'User Data', 'Default', 'Login Data'] },
    darwin: { npm: ['.npm', 'a.bin'], chrome: ['Library', 'Caches', 'Google', 'Chrome', 'Default', 'Cache', 'b.bin'], login: ['Library', 'Application Support', 'Google', 'Chrome', 'Default', 'Login Data'] },
    linux: { npm: ['.npm', 'a.bin'], chrome: ['.cache', 'google-chrome', 'Default', 'Cache', 'b.bin'], login: ['.config', 'google-chrome', 'Default', 'Login Data'] },
  }[platform];
  put(rels.npm, 2 * MB);
  put(rels.chrome, 4096);
  put(rels.login, 300);
  // Never read a real Recycle Bin from a unit test.
  const noBin = { ...fs, promises: { ...fs.promises, lstat: async (p) => (/recycle\.bin/i.test(p) ? Promise.reject(Object.assign(new Error('x'), { code: 'ENOENT' })) : fs.promises.lstat(p)) } };
  const ctx = { platform, home, env: {}, now: NOW, exec: fakeExec({}), fs: noBin, isAdmin: false, scope: [home], scanStartedAt: Date.now(), log() {} };
  const found = await scanCaches(ctx);
  assert.equal(found.length, 2, titles(found).join(', '));
  assert.ok(found.every((f) => f.tier === 'safe'));
  assert.ok(!found.flatMap((f) => f.paths).join('\n').includes('Login Data'));
  assert.equal(byEntry(found, 'npm-cache').sizeBytes, 2 * MB);
});

// ---------------------------------------------------------------- data file

test('caches.json: every entry validates and is exactly one kind of item', () => {
  const entries = loadEntries();
  assert.ok(entries.length >= 25);
  const ids = new Set();
  for (const e of entries) {
    assert.deepEqual(validateEntry(e), [], e.id);
    assert.ok(!ids.has(e.id), `duplicate id ${e.id}`);
    ids.add(e.id);
    assert.ok(e.platforms.every((p) => PLATFORMS.includes(p)) && e.platforms.length > 0, e.id);
    assert.ok(['safe', 'check'].includes(e.tier), e.id);
    const kinds = [e.nativeClean, e.emptyBin, e.infoOnly].filter(Boolean).length;
    assert.ok(kinds <= 1, `${e.id}: more than one of nativeClean, emptyBin, infoOnly`);
    if (e.nativeClean) {
      assert.equal(e.nativeClean.reversible, false, e.id);
      assert.ok(Array.isArray(e.nativeClean.command) && e.nativeClean.command.every((a) => typeof a === 'string' && a));
    }
  }
  // the entries the plan requires
  for (const id of ['user-temp', 'windows-temp', 'chrome-cache', 'edge-cache', 'firefox-cache', 'brave-cache', 'npm-cache', 'pnpm-store', 'yarn-cache', 'pip-cache',
    'nuget-cache', 'gradle-cache', 'maven-repository', 'cargo-registry', 'go-build-cache', 'composer-cache', 'cocoapods-cache', 'xcode-derived-data', 'ios-simulator-caches',
    'homebrew-cache', 'android-avd', 'linux-user-cache', 'thumbnail-cache', 'crash-dumps', 'crash-dumps-system', 'windows-update-cleanup', 'windows-update-download',
    'delivery-optimization', 'journal-logs', 'recycle-bin']) {
    assert.ok(ids.has(id), `missing entry ${id}`);
  }
});

test('caches.json: admin entries are flagged; nothing under SystemRoot is a path an action could touch', () => {
  for (const e of loadEntries()) {
    const patterns = [].concat(e.paths || [], Object.values(e.paths && !Array.isArray(e.paths) ? e.paths : {}).flat(), e.location && typeof e.location === 'string' ? [e.location] : []);
    const underSystemRoot = patterns.some((p) => /^%SystemRoot%/i.test(p));
    if (underSystemRoot) {
      assert.equal(e.needsAdmin, true, `${e.id} is under SystemRoot and must need admin`);
      const pathsOf = Array.isArray(e.paths) ? e.paths : Object.values(e.paths).flat();
      assert.ok(!e.nativeClean || pathsOf.length === 0, `${e.id}: a native-clean item must not list SystemRoot paths`);
      assert.ok(e.nativeClean || e.infoOnly, `${e.id}: SystemRoot items are native-clean or information only`);
    }
    if (e.nativeClean && e.needsAdmin) assert.ok(e.location, `${e.id} needs a location to detect`);
  }
  assert.equal(loadEntries().find((e) => e.id === 'journal-logs').needsAdmin, true);
  assert.equal(loadEntries().find((e) => e.id === 'crash-dumps-system').needsAdmin, true);
});

test('caches.json: browser entries list cache folders only, never a profile root', () => {
  const allowed = new Set(['Cache', 'Code Cache', 'GPUCache', 'cache2']);
  const browsers = loadEntries().filter((e) => e.category === 'browser cache');
  assert.deepEqual(browsers.map((e) => e.id).sort(), ['brave-cache', 'chrome-cache', 'edge-cache', 'firefox-cache']);
  for (const e of browsers) {
    const pats = Array.isArray(e.paths) ? e.paths : Object.values(e.paths).flat();
    for (const p of pats) assert.ok(allowed.has(p.split(/[\\/]/).pop()), `${e.id}: ${p}`);
    assert.ok(e.note && /close the browser/i.test(e.note), e.id);
  }
});

test('validateEntry refuses unsafe or malformed entries', () => {
  const ok = { id: 'x', platforms: ['linux'], category: 'c', title: 't', tier: 'safe', reason: 'r', paths: ['~/.x'] };
  assert.deepEqual(validateEntry(ok), []);
  const bad = (patch) => validateEntry({ ...ok, ...patch });
  assert.ok(bad({ platforms: ['plan9'] }).length);
  assert.ok(bad({ tier: 'yours' }).length);
  assert.ok(bad({ paths: ['~'] }).length, 'bare home');
  assert.ok(bad({ paths: ['~/../etc'] }).length, 'parent segment');
  assert.ok(bad({ paths: ['%NOPE%/x'] }).length, 'unknown token');
  assert.ok(bad({ paths: ['relative/x'] }).length);
  assert.ok(bad({ paths: { win32: ['%TEMP%/x'] } }).length, 'paths for a platform the entry does not list');
  assert.ok(bad({ infoOnly: 'x', nativeClean: { command: ['a'], reversible: false } }).length, 'two kinds');
  assert.ok(bad({ nativeClean: { command: ['a'], reversible: true } }).length);
  assert.ok(bad({ nativeClean: { command: [], reversible: false } }).length);
  assert.ok(bad({ category: 'browser cache', paths: ['~/.x/User Data/Default'] }).length, 'profile root');
  assert.ok(bad({ paths: ['$XDG_CACHE_HOME'] }).length, 'bare token without contents');
  assert.deepEqual(bad({ paths: ['$XDG_CACHE_HOME'], contents: true }), []);
  assert.ok(bad({ minAgeHours: 24 }).length, 'minAgeHours needs contents');
});

// ---------------------------------------------------------------- live folders (C2)

test('user Temp: only direct children untouched for 24 h are listed, never the folder itself', async () => {
  const temp = at('win32', 'AppData', 'Local', 'Temp');
  const f = (name, size, ageMs) => [path.win32.join(temp, name), { size, mtimeMs: NOW_MS - ageMs }];
  const files = Object.fromEntries([
    f('old.tmp', 100, 2 * DAY),
    f('new.tmp', 50, 1 * HOUR),
    f('olddir\\a.bin', 1000, 3 * DAY),
    f('mixed\\old.bin', 10, 5 * DAY),
    f('mixed\\fresh.bin', 10, 2 * HOUR),
    f('locked\\x.bin', 10, 9 * DAY),
    f('edge.tmp', 5, 25 * HOUR),
    f('justunder.tmp', 5, 23 * HOUR),
  ]);
  const { ctx, logs } = mk('win32', files, { fs: { denied: [path.win32.join(temp, 'locked')], links: [path.win32.join(temp, 'lnk')] } });
  const found = await scanCaches(ctx);
  const temps = byEntry(found, 'user-temp');
  assert.deepEqual(temps.paths, [path.win32.join(temp, 'edge.tmp'), path.win32.join(temp, 'old.tmp'), path.win32.join(temp, 'olddir')]);
  assert.equal(temps.sizeBytes, 5 + 100 + 1000);
  assert.ok(!temps.paths.includes(temp));
  assert.deepEqual(temps.actions, [{ type: 'delete-permanent', reversible: false }]);
  assert.ok(temps.reasons.some((r) => /24 hours/.test(r)));
  assert.equal(temps.evidence.minAgeHours, 24); // act looks at the age again
  assert.deepEqual(logs, []);
});

test('a folder whose newest file is recent, or whose age cannot be read, stays out', async () => {
  const temp = at('win32', 'AppData', 'Local', 'Temp');
  const files = { [path.win32.join(temp, 'only-fresh', 'a')]: { size: 7, mtimeMs: NOW_MS - HOUR } };
  const { ctx } = mk('win32', files);
  assert.equal(byEntry(await scanCaches(ctx), 'user-temp'), undefined);
  // an over-budget walk cannot vouch for the newest file: the folder is left out and the finding is partial
  const files2 = { [path.win32.join(temp, 'big', 'a')]: { size: 7, mtimeMs: NOW_MS - 9 * DAY }, [path.win32.join(temp, 'f.tmp')]: { size: 9, mtimeMs: NOW_MS - 9 * DAY } };
  const { ctx: c2 } = mk('win32', files2, { budgetMs: 0 });
  const r = byEntry(await scanCaches(c2), 'user-temp');
  assert.ok(r, 'the old file is still offered');
  assert.equal(r.partial, true);
  assert.deepEqual(r.paths, [path.win32.join(temp, 'f.tmp')]);
  assert.ok(!r.paths.includes(path.win32.join(temp, 'big')));
});

test('crash dumps: user folders on win32 and macOS list old children; /var/crash needs admin', async () => {
  const dumps = at('win32', 'AppData', 'Local', 'CrashDumps');
  const w = mk('win32', { [path.win32.join(dumps, 'a.dmp')]: { size: 4000, mtimeMs: NOW_MS - 3 * DAY }, [path.win32.join(dumps, 'b.dmp')]: { size: 10, mtimeMs: NOW_MS - HOUR } });
  const wf = byEntry(await scanCaches(w.ctx), 'crash-dumps');
  assert.deepEqual(wf.paths, [path.win32.join(dumps, 'a.dmp')]);
  assert.equal(wf.sizeBytes, 4000);
  const rep = at('darwin', 'Library', 'Logs', 'DiagnosticReports');
  const m = mk('darwin', { [`${rep}/x.ips`]: { size: 800, mtimeMs: NOW_MS - 2 * DAY } });
  assert.deepEqual(byEntry(await scanCaches(m.ctx), 'crash-dumps').paths, [`${rep}/x.ips`]);
  const l = mk('linux', { '/var/crash/a.crash': { size: 900, mtimeMs: NOW_MS - 2 * DAY } });
  const lr = await scanCachesDetailed(l.ctx);
  assert.equal(byEntry(lr.findings, 'crash-dumps-system'), undefined);
  assert.deepEqual(lr.needsAdmin, ['Crash reports in /var/crash']);
  const la = mk('linux', { '/var/crash/a.crash': { size: 900, mtimeMs: NOW_MS - 2 * DAY } }, { isAdmin: true });
  const laf = byEntry((await scanCachesDetailed(la.ctx)).findings, 'crash-dumps-system');
  assert.deepEqual(laf.paths, ['/var/crash/a.crash']);
  assert.equal(laf.needsAdmin, true);
});

// ---------------------------------------------------------------- system-owned items (C3)

test('Windows Update cleanup: non-admin lists it under needsAdmin; admin offers Dism with no paths and no claimed size', async () => {
  const sys = 'C:\\Windows';
  const files = {
    [`${sys}\\WinSxS\\manifests\\a.manifest`]: 1 * MB,
    [`${sys}\\SoftwareDistribution\\Download\\pkg.cab`]: 300 * MB,
    [`${sys}\\Temp\\t.tmp`]: 5 * MB,
    [`${sys}\\ServiceProfiles\\NetworkService\\AppData\\Local\\Microsoft\\Windows\\DeliveryOptimization\\Cache\\c.bin`]: 70 * MB,
  };
  const lo = mk('win32', files);
  const r = await scanCachesDetailed(lo.ctx);
  assert.deepEqual(r.findings, []);
  assert.ok(r.needsAdmin.includes('Windows Update cleanup'));
  assert.ok(r.needsAdmin.includes('Windows Temp'));
  assert.ok(r.needsAdmin.includes('Windows Update download folder'));
  assert.ok(r.needsAdmin.includes('Delivery Optimization cache'));
  assert.deepEqual(await scanCaches(lo.ctx), []);

  const hi = mk('win32', files, { isAdmin: true });
  const a = await scanCachesDetailed(hi.ctx);
  assert.deepEqual(a.needsAdmin, []);
  const wu = byEntry(a.findings, 'windows-update-cleanup');
  assert.deepEqual(wu.paths, []);
  assert.equal(wu.sizeBytes, 0);
  assert.equal(wu.needsAdmin, true);
  assert.deepEqual(wu.actions, [{ type: 'native-clean', reversible: false, command: ['Dism', '/Online', '/Cleanup-Image', '/StartComponentCleanup'], timeoutMs: 30 * 60 * 1000 }]);
  assert.equal(wu.evidence.location, `${sys}\\WinSxS`);
  assert.ok(wu.reasons.some((x) => /after it runs/i.test(x)));
  // the three folders are information only: size shown, nothing to act on
  for (const id of ['windows-temp', 'windows-update-download', 'delivery-optimization']) {
    const f = byEntry(a.findings, id);
    assert.deepEqual(f.actions, [], id);
    assert.ok(f.sizeBytes > 0, id);
    assert.ok(f.reasons.some((x) => /Settings > System > Storage > Temporary files/.test(x)), id);
  }
  assert.equal(byEntry(a.findings, 'windows-update-download').sizeBytes, 300 * MB);
});

test('information-only macOS items: Xcode DerivedData and simulator caches have no action and say how to clear them', async () => {
  const { ctx } = mk('darwin', {
    [`${HOMES.darwin}/Library/Developer/Xcode/DerivedData/App-abc/Build/x.o`]: 80 * MB,
    [`${HOMES.darwin}/Library/Developer/CoreSimulator/Caches/dyld/y`]: 60 * MB,
  });
  const found = await scanCaches(ctx);
  const dd = byEntry(found, 'xcode-derived-data');
  const sim = byEntry(found, 'ios-simulator-caches');
  assert.deepEqual(dd.actions, []);
  assert.deepEqual(sim.actions, []);
  assert.equal(dd.sizeBytes, 80 * MB);
  assert.ok(dd.reasons.some((x) => /Xcode/.test(x)));
  assert.ok(sim.reasons.some((x) => /xcrun simctl delete unavailable/.test(x)));
  for (const f of found) assert.deepEqual(validate(f), []);
});

// ---------------------------------------------------------------- recycle bin (C6)

test('Recycle Bin: one empty-bin finding per drive whose root is in scope, check tier, no paths', async () => {
  const files = {
    'C:\\$Recycle.Bin\\S-1-5-21-1\\$R1': 4 * MB,
    'D:\\$Recycle.Bin\\S-1-5-21-1\\$R2': 9 * MB,
    'E:\\$Recycle.Bin\\S-1-5-21-1\\$R3': 1 * MB,
  };
  const { ctx } = mk('win32', files, { scope: ['C:\\', 'd:', 'E:\\Projects', '\\\\server\\share'] });
  const bins = (await scanCaches(ctx)).filter((f) => f.category === 'recycle bin');
  assert.deepEqual(bins.map((f) => f.actions[0].drive), ['C', 'D']);
  for (const b of bins) {
    assert.equal(b.tier, 'check');
    assert.deepEqual(b.paths, []);
    assert.equal(b.actions.length, 1);
    assert.equal(b.actions[0].type, 'empty-bin');
    assert.equal(b.actions[0].reversible, false);
    assert.ok(/^[A-Z]:\\\$Recycle\.Bin$/.test(b.evidence.location), b.evidence.location);
    assert.deepEqual(validate(b), []);
  }
  assert.equal(bins[0].sizeBytes, 4 * MB);
  assert.equal(bins[1].sizeBytes, 9 * MB);
  assert.notEqual(bins[0].id, bins[1].id);
  assert.ok(bins[1].title.includes('D:'));
});

test('Recycle Bin: a scope inside a drive, or naming no drive, offers no bin; an empty bin yields nothing', async () => {
  const files = { 'Z:\\$Recycle.Bin\\S-1\\$R1': 2 * MB, 'C:\\$Recycle.Bin\\S-1\\$R1': 3 * MB, 'D:\\$Recycle.Bin\\S-1\\$R1': 4 * MB };
  const bins = async (scope, env) => (await scanCaches(mk('win32', files, { scope, env }).ctx)).filter((f) => f.category === 'recycle bin');
  assert.deepEqual(await bins([], { SystemDrive: 'Z:' }), [], 'no fallback to the system drive');
  assert.deepEqual(await bins(['D:\\Projects']), [], 'a folder on D: must not offer to empty all of D:');
  assert.deepEqual(await bins([HOMES.win32]), [], 'the home folder does not hold the C: bin');
  assert.deepEqual(await bins(['\\\\server\\share']), []);
  assert.deepEqual((await bins(['D:\\'])).map((f) => f.actions[0].drive), ['D']);
  const b = mk('win32', { 'C:\\$Recycle.Bin\\S-1\\$R1': 0 }, { scope: ['C:\\'] });
  assert.deepEqual((await scanCaches(b.ctx)).filter((f) => f.category === 'recycle bin'), []);
});

test('Trash on macOS and Linux is one finding with no drive', async () => {
  const m = mk('darwin', { [`${HOMES.darwin}/.Trash/a.txt`]: 3 * MB });
  const mf = (await scanCaches(m.ctx)).find((f) => f.category === 'recycle bin');
  assert.deepEqual(mf.actions, [{ type: 'empty-bin', reversible: false }]);
  assert.equal(mf.sizeBytes, 3 * MB);
  assert.equal(mf.tier, 'check');
  const l = mk('linux', { [`${HOMES.linux}/.local/share/Trash/files/a.txt`]: 2 * MB, [`${HOMES.linux}/.local/share/Trash/info/a.txt.trashinfo`]: 100 });
  const lf = (await scanCaches(l.ctx)).find((f) => f.category === 'recycle bin');
  assert.deepEqual(lf.actions, [{ type: 'empty-bin', reversible: false }]);
  assert.equal(lf.sizeBytes, 2 * MB + 100);
});

test('Trash on macOS and Linux is offered only when the folders the action empties are inside scope', async () => {
  const mac = { [`${HOMES.darwin}/.Trash/a.txt`]: 3 * MB };
  const lin = { [`${HOMES.linux}/.local/share/Trash/files/a.txt`]: 2 * MB, [`${HOMES.linux}/.local/share/Trash/info/a.txt.trashinfo`]: 100 };
  const has = async (platform, files, scope) => (await scanCaches(mk(platform, files, { scope }).ctx)).some((f) => f.category === 'recycle bin');
  for (const [platform, files] of [['darwin', mac], ['linux', lin]]) {
    const home = HOMES[platform];
    assert.equal(await has(platform, files, [home]), true, `${platform} home in scope`);
    assert.equal(await has(platform, files, ['/']), true);
    assert.equal(await has(platform, files, [`${home}/Documents`]), false, `${platform} a sibling folder`);
    assert.equal(await has(platform, files, [`${home}/Projects/app`]), false);
    assert.equal(await has(platform, files, []), false);
  }
  assert.equal(await has('linux', lin, [`${HOMES.linux}/.local/share/Trash/files`]), false, 'the info folder is emptied too');
  assert.equal(await has('linux', lin, [`${HOMES.linux}/.local/share/Trash`]), true);
});

// ---------------------------------------------------------------- Linux ~/.cache (C7)

test('Linux ~/.cache: only children no other entry already covers, as a check-tier quarantine', async () => {
  const c = (...s) => `${HOMES.linux}/.cache/${s.join('/')}`;
  const files = {
    [c('pip', 'http', 'a')]: 5 * MB,
    [c('thumbnails', 'normal', 't.png')]: 1 * MB,
    [c('google-chrome', 'Default', 'Cache', 'd')]: 2 * MB,
    [c('mozilla', 'firefox', 'x.default', 'cache2', 'e')]: 3 * MB,
    [c('go-build', 'aa', 'b')]: 4 * MB,
    [c('someapp', 'blob')]: 7 * MB,
    [c('another.bin')]: 1000,
  };
  const { ctx } = mk('linux', files);
  const found = await scanCaches(ctx);
  const generic = byEntry(found, 'linux-user-cache');
  assert.deepEqual(generic.paths, [c('another.bin'), c('someapp')]);
  assert.equal(generic.sizeBytes, 7 * MB + 1000);
  assert.equal(generic.tier, 'check');
  assert.deepEqual(generic.actions, [{ type: 'quarantine', reversible: true }]);
  // nothing is counted twice
  assert.ok(byEntry(found, 'pip-cache') && byEntry(found, 'chrome-cache') && byEntry(found, 'firefox-cache') && byEntry(found, 'go-build-cache') && byEntry(found, 'thumbnail-cache'));
  const all = found.flatMap((f) => f.paths);
  assert.equal(new Set(all).size, all.length);
  const overlapping = all.filter((p) => all.some((q) => q !== p && p.startsWith(q + '/')));
  assert.deepEqual(overlapping, []);
});

test('XDG_CACHE_HOME moves the Linux cache root', async () => {
  const { ctx } = mk('linux', { '/data/xdg-cache/pip/a': 3 * MB, '/data/xdg-cache/app/b': 2 * MB, [`${HOMES.linux}/.cache/pip/a`]: 9 * MB }, { env: { XDG_CACHE_HOME: '/data/xdg-cache' } });
  const found = await scanCaches(ctx);
  assert.equal(byEntry(found, 'pip-cache').sizeBytes, 3 * MB);
  assert.deepEqual(byEntry(found, 'linux-user-cache').paths, ['/data/xdg-cache/app']);
});

// ---------------------------------------------------------------- tier/action rules, rollup compatibility

test('actions: native-clean when the entry has one, else quarantine for check and delete-permanent for safe; never two actions', async () => {
  const files = {
    [`${HOMES.linux}/.m2/repository/x/y.jar`]: 60 * MB,
    [`${HOMES.linux}/.android/avd/Pixel.avd/userdata.img`]: 70 * MB,
    [`${HOMES.linux}/.gradle/caches/modules/z`]: 60 * MB,
    [`${HOMES.linux}/.cargo/registry/cache/a.crate`]: 5 * MB,
    [`${HOMES.linux}/.cache/pip/q`]: 5 * MB,
  };
  const { ctx } = mk('linux', files);
  const found = await scanCaches(ctx);
  assert.deepEqual(byEntry(found, 'maven-repository').actions, [{ type: 'quarantine', reversible: true }]);
  assert.equal(byEntry(found, 'maven-repository').tier, 'check');
  assert.deepEqual(byEntry(found, 'android-avd').actions, [{ type: 'quarantine', reversible: true }]);
  assert.deepEqual(byEntry(found, 'gradle-cache').actions, [{ type: 'delete-permanent', reversible: false }]);
  assert.deepEqual(byEntry(found, 'cargo-registry').actions, [{ type: 'delete-permanent', reversible: false }]);
  assert.equal(byEntry(found, 'pip-cache').actions[0].type, 'native-clean');
  assert.deepEqual(byEntry(found, 'pip-cache').actions[0].command, ['pip', 'cache', 'purge']);
  for (const f of found) assert.ok(f.actions.length <= 1, f.title);
});

test('sizes add up over every matched path, and an over-budget walk marks the finding partial', async () => {
  const files = {
    [at('win32', 'AppData', 'Local', 'Microsoft', 'Edge', 'User Data', 'Default', 'Cache', 'a')]: 1000,
    [at('win32', 'AppData', 'Local', 'Microsoft', 'Edge', 'User Data', 'Profile 1', 'Cache', 'b')]: 2000,
    [at('win32', 'AppData', 'Local', 'Microsoft', 'Edge', 'User Data', 'Profile 1', 'Code Cache', 'js', 'c')]: 400,
    [at('win32', 'AppData', 'Local', 'Microsoft', 'Edge', 'User Data', 'Profile 1', 'History')]: 99999,
  };
  const { ctx } = mk('win32', files);
  const edge = byEntry(await scanCaches(ctx), 'edge-cache');
  assert.equal(edge.paths.length, 3);
  assert.equal(edge.sizeBytes, 3400);
  assert.ok(!edge.partial);
  const { ctx: cut } = mk('win32', files, { budgetMs: 0 });
  const partial = byEntry(await scanCaches(cut), 'edge-cache');
  assert.equal(partial.partial, true);
});

test('a path that cannot be read is skipped without stopping the scan; findings are unique and valid', async () => {
  const files = {
    [at('win32', 'AppData', 'Local', 'npm-cache', 'a')]: 2 * MB,
    [at('win32', 'AppData', 'Local', 'pip', 'Cache', 'b')]: 3 * MB,
  };
  const { ctx, logs } = mk('win32', files, { fs: { lstatDenied: [at('win32', 'AppData', 'Local', 'pip', 'Cache')] } });
  const found = await scanCaches(ctx);
  assert.deepEqual(found.map((f) => f.title), [byEntry(found, 'npm-cache').title]);
  assert.equal(new Set(found.map((f) => f.id)).size, found.length);
  assert.deepEqual(logs, []);
});

test('a malformed entry in the data file is skipped, not fatal', async () => {
  const { ctx, logs } = mk('win32', { [at('win32', 'AppData', 'Local', 'npm-cache', 'a')]: 2 * MB });
  const real = loadEntries();
  const found = await scanCaches(ctx, { entries: [{ id: 'broken', platforms: ['win32'] }, ...real] });
  assert.equal(found.length, 1);
  assert.ok(logs.some((m) => /broken/.test(m)));
});

// ---------------------------------------------------------------- pattern expansion

test('splitPattern expands ~, %VAR% and $XDG_CACHE_HOME with the platform path rules', () => {
  const win = { platform: 'win32', home: HOMES.win32, env: { LOCALAPPDATA: 'D:\\Data\\Local', TEMP: 'D:\\Tmp' } };
  assert.deepEqual(splitPattern('%LOCALAPPDATA%/Google/Chrome', win), { base: 'D:\\Data\\Local', segments: ['Google', 'Chrome'] });
  assert.deepEqual(splitPattern('%TEMP%', win), { base: 'D:\\Tmp', segments: [] });
  assert.equal(splitPattern('%APPDATA%/x', win).base, path.win32.join(HOMES.win32, 'AppData', 'Roaming'));
  assert.equal(splitPattern('%SystemRoot%/Temp', win).base, 'C:\\Windows');
  assert.equal(splitPattern('%SystemRoot%/Temp', { ...win, env: { SystemRoot: 'E:\\WIN' } }).base, 'E:\\WIN');
  assert.equal(splitPattern('%NOPE%/x', win), null);
  const lin = { platform: 'linux', home: HOMES.linux, env: {} };
  assert.deepEqual(splitPattern('$XDG_CACHE_HOME/pip', lin), { base: `${HOMES.linux}/.cache`, segments: ['pip'] });
  assert.equal(splitPattern('$XDG_CACHE_HOME/pip', { ...lin, env: { XDG_CACHE_HOME: 'relative' } }).base, `${HOMES.linux}/.cache`);
  assert.equal(splitPattern('$XDG_CACHE_HOME/pip', { ...lin, env: { XDG_CACHE_HOME: '/data/projects' } }).base, `${HOMES.linux}/.cache`);
  assert.equal(splitPattern('~/.npm', { ...lin, home: '' }), null);
  assert.equal(splitPattern('%LOCALAPPDATA%/x', { ...win, home: '' }).base, 'D:\\Data\\Local', 'a valid env base needs no home');
  assert.deepEqual(splitPattern('~/.npm', lin), { base: HOMES.linux, segments: ['.npm'] });
  assert.deepEqual(splitPattern('/var/crash', lin), { base: '/', segments: ['var', 'crash'] });
});

// ---------------------------------------------------------------- C12: act would never refuse what the scanner offers

test('invariant: for every entry and platform, a path-based or native-clean finding passes isProtected for all its paths (scope = the whole volume)', async () => {
  const entries = loadEntries();
  let checked = 0;
  for (const platform of PLATFORMS) {
    for (const entry of entries.filter((e) => e.platforms.includes(platform))) {
      const probe = { platform, home: HOMES[platform], env: {} };
      const P = pathFor(platform);
      const patterns = Array.isArray(entry.paths) ? entry.paths : entry.paths[platform] || [];
      const files = {};
      const oldMs = NOW_MS - 10 * DAY;
      for (const pat of patterns) {
        const sp = splitPattern(pat, probe);
        assert.ok(sp, `${entry.id}: ${pat}`);
        const p = P.join(sp.base, ...sp.segments.map((s) => s.replace(/\*/g, 'x1')));
        if (entry.contents) {
          files[P.join(p, 'old.bin')] = { size: 1000, mtimeMs: oldMs };
          files[P.join(p, 'kid', 'a.bin')] = { size: 1000, mtimeMs: oldMs };
        } else {
          files[P.join(p, 'f.bin')] = { size: 1000, mtimeMs: oldMs };
        }
      }
      if (entry.location && typeof entry.location === 'string') {
        const sp = splitPattern(entry.location, probe);
        files[P.join(sp.base, ...sp.segments, 'f.bin')] = 1000;
      }
      if (entry.emptyBin) {
        if (platform === 'win32') files['C:\\$Recycle.Bin\\S-1\\$R1'] = 1000;
        else if (platform === 'darwin') files[`${HOMES[platform]}/.Trash/f`] = 1000;
        else files[`${HOMES[platform]}/.local/share/Trash/files/f`] = 1000;
      }
      if (entry.excludeClaimed) files[`${HOMES[platform]}/.cache/some-other-app/blob`] = { size: 1000, mtimeMs: oldMs };
      const { ctx, logs } = mk(platform, files, { isAdmin: true });
      const { findings, needsAdmin } = await scanCachesDetailed(ctx);
      assert.deepEqual(needsAdmin, [], `${platform} ${entry.id}`);
      assert.deepEqual(logs, [], `${platform} ${entry.id}`);
      const mine = findings.filter((f) => f.evidence && f.evidence.entry === entry.id);
      assert.ok(mine.length >= 1, `${platform}: ${entry.id} produced no finding`);
      for (const f of mine) {
        assert.deepEqual(validate(f), [], `${platform} ${entry.id}`);
        const type = f.actions[0] && f.actions[0].type;
        if (type === 'native-clean' || type === 'quarantine' || type === 'delete-permanent') {
          for (const p of f.paths) {
            const r = isProtected(p, { platform, home: HOMES[platform], env: {}, scope: [VOLUME[platform]], finding: f, individuallyPicked: false, action: type });
            assert.equal(r.protected, false, `${platform} ${entry.id}: ${p} refused: ${r.reason}`);
            checked++;
          }
        } else {
          assert.ok(['empty-bin', undefined].includes(type), `${entry.id}: ${type}`);
        }
        if (entry.infoOnly) assert.deepEqual(f.actions, [], entry.id);
      }
    }
  }
  assert.ok(checked > 40, `only ${checked} paths checked`);
});

// ---------------------------------------------------------------- broad environment bases (I1)

const OLD = NOW_MS - 10 * DAY;
const oldFile = (p) => [p, { size: 1000, mtimeMs: OLD }];
const allPaths = (found) => found.flatMap((f) => f.paths);

test('a TEMP value that is the home folder, an ancestor, a volume root or an ordinary folder is ignored', async () => {
  const w = (...s) => path.win32.join(...s);
  const home = HOMES.win32;
  const files = Object.fromEntries([
    oldFile(w(home, 'Documents', 'thesis.docx')),
    oldFile(w(home, 'Projects', 'app', 'a.js')),
    oldFile('D:\\Backups\\b.bak'),
    oldFile('D:\\Projects\\p.txt'),
    oldFile(w(home, 'AppData', 'Local', 'Temp', 'real.tmp')),
  ]);
  const bad = [home, path.win32.dirname(home), 'D:\\', 'D:', 'D:\\Projects', 'C:\\Windows', '\\Temp', 'Temp', 'D:\\Temp\\..\\Projects', home + '\\Documents'];
  for (const TEMP of bad) {
    const { ctx } = mk('win32', files, { env: { TEMP }, scope: ['C:\\', 'D:\\'] });
    const found = await scanCaches(ctx);
    const t = byEntry(found, 'user-temp');
    assert.deepEqual(t && t.paths, [w(home, 'AppData', 'Local', 'Temp', 'real.tmp')], `TEMP=${TEMP}`);
    const listed = allPaths(found).join('\n');
    assert.ok(!/Documents|Projects|Backups/.test(listed), `TEMP=${TEMP}: ${listed}`);
  }
});

test('TEMP names a real temp folder: it is used, even on another drive or with a numbered subfolder', async () => {
  const files = Object.fromEntries([oldFile('D:\\Temp\\x.tmp'), oldFile(`${HOMES.win32}\\AppData\\Local\\Temp\\2\\y.tmp`)]);
  const d = mk('win32', files, { env: { TEMP: 'D:\\Temp' }, scope: ['C:\\', 'D:\\'] });
  assert.deepEqual(byEntry(await scanCaches(d.ctx), 'user-temp').paths, ['D:\\Temp\\x.tmp']);
  const n = mk('win32', files, { env: { TMP: `${HOMES.win32}\\AppData\\Local\\Temp\\2` } });
  assert.deepEqual(byEntry(await scanCaches(n.ctx), 'user-temp').paths, [`${HOMES.win32}\\AppData\\Local\\Temp\\2\\y.tmp`]);
});

test('TEMP = the Windows Temp folder: nothing under it is offered for deletion (act would refuse it)', async () => {
  const files = Object.fromEntries([oldFile('C:\\Windows\\Temp\\a.tmp'), oldFile('C:\\Windows\\Temp\\sub\\b.tmp')]);
  const { ctx } = mk('win32', files, { env: { TEMP: 'C:\\Windows\\Temp' }, isAdmin: true });
  const found = await scanCaches(ctx);
  assert.equal(byEntry(found, 'user-temp'), undefined);
  for (const f of found.filter((x) => x.actions.length > 0)) assert.ok(!f.paths.some((p) => /\\Windows\\/i.test(p)), f.title);
});

test('XDG_CACHE_HOME must look like a cache folder and not be home or above it', async () => {
  const files = {
    [`${HOMES.linux}/Documents/a.txt`]: { size: 5, mtimeMs: OLD },
    [`${HOMES.linux}/.cache/app/blob`]: { size: 7, mtimeMs: OLD },
    '/data/projects/proj/src.c': { size: 9, mtimeMs: OLD },
    '/data/cache/thing/blob': { size: 11, mtimeMs: OLD },
  };
  const generic = async (XDG_CACHE_HOME) => byEntry(await scanCaches(mk('linux', files, { env: { XDG_CACHE_HOME } }).ctx), 'linux-user-cache');
  for (const bad of [HOMES.linux, '/home', '/', '/data/projects', 'cache', '/home/alice/Documents']) {
    assert.deepEqual((await generic(bad)).paths, [`${HOMES.linux}/.cache/app`], `XDG_CACHE_HOME=${bad}`);
  }
  assert.deepEqual((await generic('/data/cache')).paths, ['/data/cache/thing']);
  assert.equal(await generic('/data/Caches'), undefined, 'a folder named like a cache is accepted as a base, and has nothing in it here');
});

test('an empty or relative home yields no home-based paths, and nothing throws', async () => {
  for (const home of ['', undefined, 'relative/home']) {
    const { ctx, logs } = mk('linux', { '/var/crash/a': { size: 5, mtimeMs: OLD } }, { isAdmin: true });
    const found = await scanCaches({ ...ctx, home });
    for (const p of allPaths(found)) assert.ok(p.startsWith('/'), `${JSON.stringify(home)}: ${p}`);
    assert.ok(!allPaths(found).some((p) => p.startsWith('relative')));
    assert.deepEqual(logs, []);
  }
  const w = mk('win32', {});
  assert.deepEqual(await scanCaches({ ...w.ctx, home: '' }), []);
});

// ---------------------------------------------------------------- scan-time protection check (R-b)

test('a finding never lists a path that act would refuse; refused paths are not counted', async () => {
  const home = HOMES.linux;
  const files = {
    [`${home}/.okcache/a.bin`]: 1000,
    [`${home}/Documents/cache/b.bin`]: 5000,
    [`${home}/.other/c.bin`]: 700,
    '/usr/lib/cache/d.bin': 9000,
  };
  const entry = (id, tier, paths, extra = {}) => ({ id, platforms: ['linux'], category: 'package cache', title: id, tier, reason: 'r', paths, ...extra });
  const entries = [
    entry('del', 'safe', ['~/.okcache', '~/Documents/cache']),
    entry('quar', 'check', ['~/Documents/cache']),
    entry('nat', 'safe', ['~/.other', '/usr/lib/cache'], { nativeClean: { command: ['tool', 'clean'], reversible: false } }),
    entry('info', 'safe', ['/usr/lib/cache'], { infoOnly: 'by hand' }),
  ];
  const { ctx, logs } = mk('linux', files);
  const found = await scanCaches(ctx, { entries });
  const by = (id) => found.find((f) => f.id === findingId('cache', id));
  assert.deepEqual(by('del').paths, [`${home}/.okcache`]);
  assert.equal(by('del').sizeBytes, 1000);
  assert.equal(by('quar'), undefined, 'every path refused: no finding');
  assert.deepEqual(by('nat').paths, [`${home}/.other`]);
  assert.equal(by('nat').sizeBytes, 700);
  assert.deepEqual(by('info').paths, ['/usr/lib/cache'], 'information-only findings carry no action, so nothing is refused');
  assert.equal(by('info').sizeBytes, 9000);
  assert.deepEqual(logs, []);
});

test('paths outside the run scope are not offered either', async () => {
  const files = { [`${HOMES.linux}/.npm/a`]: 1000, '/data/other/.npm/x': 5 };
  const { ctx } = mk('linux', files, { scope: ['/data/other'] });
  assert.equal(byEntry(await scanCaches(ctx), 'npm-cache'), undefined);
  const { ctx: c2 } = mk('linux', files, { scope: [HOMES.linux] });
  assert.equal(byEntry(await scanCaches(c2), 'npm-cache').sizeBytes, 1000);
});

test('information-only findings put the way to clear them first, where the report shows it', async () => {
  const { ctx } = mk('darwin', { [`${HOMES.darwin}/Library/Developer/Xcode/DerivedData/a/b`]: 5 * MB });
  const dd = byEntry(await scanCaches(ctx), 'xcode-derived-data');
  assert.match(dd.reasons[0], /^Clear it by hand: In Xcode/);
});

// ---------------------------------------------------------------- the in-memory fs behaves like a real one

test('mem-fs: case folds only for win32 and darwin, and volume roots resolve', async () => {
  const lin = memFs({ '/home/alice/.npm/a': 1 }, { platform: 'linux' });
  await assert.rejects(lin.promises.lstat('/home/alice/.NPM'), { code: 'ENOENT' });
  assert.ok((await lin.promises.lstat('/home/alice/.npm')).isDirectory());
  assert.deepEqual(await lin.promises.readdir('/'), ['home']);
  const win = memFs({ 'D:\\Backups\\b.bak': 1, 'D:\\Projects\\p': 2 }, { platform: 'win32' });
  assert.ok((await win.promises.lstat('d:\\backups')).isDirectory());
  for (const root of ['D:\\', 'D:', 'd:/']) assert.deepEqual((await win.promises.readdir(root)).sort(), ['Backups', 'Projects'], root);
  const mac = memFs({ '/Users/alice/.Trash/a': 1 }, { platform: 'darwin' });
  assert.ok((await mac.promises.lstat('/users/alice/.trash')).isDirectory());
});

// ---------------------------------------------------------------- hand-off to plan and act

test('findings from the scanner can be approved and acted on, in a temp home only', async (t) => {
  const env = { PC_CARE_HOME: tmpHome(t) };
  const work = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'pcc-cx-')));
  t.after(() => fs.rmSync(work, { recursive: true, force: true }));
  const home = path.join(work, 'h', 'home');
  const put = (rel, size) => {
    const p = path.join(home, ...rel);
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, Buffer.alloc(size, 1));
    return p;
  };
  put(['.gradle', 'caches', 'modules', 'a.bin'], 4000);
  put(['.m2', 'repository', 'x', 'y.jar'], 3000);
  const platform = process.platform;
  const noBin = { ...fs, promises: { ...fs.promises, lstat: async (p) => (/recycle\.bin/i.test(p) ? Promise.reject(Object.assign(new Error('x'), { code: 'ENOENT' })) : fs.promises.lstat(p)) } };
  const ctx = { platform, home, env, now: NOW, exec: fakeExec({}), fs: noBin, isAdmin: false, scope: [work], scanStartedAt: Date.now(), log() {} };
  const found = await scanCaches(ctx);
  const gradle = byEntry(found, 'gradle-cache');
  const maven = byEntry(found, 'maven-repository');
  assert.ok(gradle && maven, titles(found).join(', '));

  const run = startRun({ env, sessionId: 's1', skill: 'disk-cleanup', scope: [work], now: NOW });
  fs.writeFileSync(path.join(runDir(env, run.id), 'findings.json'), JSON.stringify({ findings: found }));
  const plan = approvePlan({ env, sessionId: 's1', selectors: ['tier:safe', maven.id], now: NOW });
  assert.deepEqual(plan.items.map((i) => i.findingId).sort(), [gradle.id, maven.id].sort());
  const r = await act({ env, sessionId: 's1', ctx: { ...ctx, volumeRoot: work } });
  assert.deepEqual(r.skipped, []);
  assert.deepEqual([...r.done].sort(), [gradle.id, maven.id].sort());
  assert.equal(fs.existsSync(path.join(home, '.gradle', 'caches')), false);
  assert.equal(fs.existsSync(path.join(home, '.gradle')), true, 'only the cache folder goes, not its parent');
  assert.equal(fs.existsSync(path.join(home, '.m2', 'repository')), false, 'the check-tier item was quarantined');
  assert.ok(r.heldBytes >= 3000);
});

test('small cache findings fold into a roll-up that keeps its action', () => {
  const mkf = (id) => ({ id, skill: 'disk-cleanup', kind: 'cache', category: 'package cache', title: id, paths: ['/x/' + id], sizeBytes: 10, tier: 'safe', reasons: [], actions: [{ type: 'delete-permanent', reversible: false }] });
  const rolled = rollUp([mkf('a'), mkf('b')]);
  assert.equal(rolled.length, 1);
  assert.equal(rolled[0].actions.length, 2);
});

// ---------------------------------------------------------------- scanSystem

const winSys = (o = {}) => {
  const files = {
    'C:\\hiberfil.sys': 12 * 2 ** 30,
    'C:\\pagefile.sys': 4 * 2 ** 30,
    'C:\\swapfile.sys': 256 * MB,
    'C:\\Windows\\WinSxS\\a': 1,
  };
  return mk('win32', files, o);
};

test('scanSystem win32, not admin: hands-off findings with empty actions; WinSxS and System Restore sizes go to needsAdmin', async () => {
  const { ctx } = winSys();
  const r = await scanSystem(ctx);
  assert.ok(r.findings.length >= 4);
  for (const f of r.findings) {
    assert.equal(f.tier, 'handsoff', f.title);
    assert.deepEqual(f.actions, [], f.title);
    assert.equal(f.skill, 'disk-cleanup');
    assert.deepEqual(validate(f), [], f.title);
    assert.ok(f.reasons.length >= 1);
  }
  const hib = r.findings.find((f) => /hiberfil/.test(f.title));
  assert.equal(hib.sizeBytes, 12 * 2 ** 30);
  assert.deepEqual(hib.paths, ['C:\\hiberfil.sys']);
  assert.ok(hib.reasons[0].includes('powercfg /hibernate off'));
  assert.equal(r.findings.find((f) => /pagefile/.test(f.title)).sizeBytes, 4 * 2 ** 30);
  assert.equal(r.findings.find((f) => /swapfile/.test(f.title)).sizeBytes, 256 * MB);
  const sxs = r.findings.find((f) => /WinSxS/.test(f.title));
  assert.equal(sxs.sizeBytes, 0);
  assert.ok(sxs.reasons.some((x) => /Dism \/Online \/Cleanup-Image \/StartComponentCleanup/.test(x)));
  assert.ok(r.needsAdmin.some((x) => /WinSxS/.test(x)));
  assert.ok(r.needsAdmin.some((x) => /System Restore/.test(x)));
  assert.equal(ctx.exec.calls.length, 0, 'no tool runs without admin');
});

const DISM_EN = `Deployment Image Servicing and Management tool
Version: 10.0.19041.844

Image Version: 10.0.19045.2006

[==========================100.0%==========================]

Component Store (WinSxS) information:

Windows Explorer Reported Size of Component Store : 8.12 GB

Actual Size of Component Store : 7.35 GB

    Shared with Windows : 5.64 GB
    Backups and Disabled Features : 1.58 GB
    Cache and Temporary Data : 128.00 MB

Date of Last Cleanup : 2026-01-01 10:20:30

Number of Reclaimable Packages : 3
Component Store Cleanup Recommended : Yes

The operation completed successfully.
`;
const DISM_DE = DISM_EN.replace('Windows Explorer Reported Size of Component Store', 'Von Windows Explorer gemeldete Gr\u00f6\u00dfe des Komponentenspeichers')
  .replace('Actual Size of Component Store', 'Tats\u00e4chliche Gr\u00f6\u00dfe des Komponentenspeichers')
  .replace('8.12 GB', '8,12 GB').replace('7.35 GB', '7,35 GB');
const VSS = `vssadmin 1.1 - Volume Shadow Copy Service administrative command-line tool
(C) Copyright 2001-2013 Microsoft Corp.

Shadow Copy Storage association
   For volume: (C:)\\\\?\\Volume{aaa}\\
   Shadow Copy Storage volume: (C:)\\\\?\\Volume{aaa}\\
   Used Shadow Copy Storage space: 2.5 GB (0%)
   Allocated Shadow Copy Storage space: 3.1 GB (0%)
   Maximum Shadow Copy Storage space: UNBOUNDED (100%)

Shadow Copy Storage association
   For volume: (D:)\\\\?\\Volume{bbb}\\
   Shadow Copy Storage volume: (D:)\\\\?\\Volume{bbb}\\
   Used Shadow Copy Storage space: 512 MB (0%)
   Allocated Shadow Copy Storage space: 1 GB (0%)
   Maximum Shadow Copy Storage space: 24.8 GB (10%)
`;

const adminExec = (dism, vss) => fakeExec((cmd, args, opts) => {
  if (cmd === 'powershell.exe' && /AnalyzeComponentStore/.test(opts.input || '')) return dism;
  if (cmd === 'vssadmin') return vss;
  return { code: 127, error: 'ENOENT' };
});

test('scanSystem win32, admin: WinSxS and System Restore sizes come from Dism and vssadmin output, in any language', async () => {
  for (const dism of [DISM_EN, DISM_DE]) {
    const ex = adminExec({ stdout: dism }, { stdout: VSS });
    const { ctx } = winSys({ isAdmin: true, exec: ex });
    const r = await scanSystem(ctx);
    assert.deepEqual(r.needsAdmin, []);
    const sxs = r.findings.find((f) => /WinSxS/.test(f.title));
    assert.equal(sxs.sizeBytes, Math.round(7.35 * 2 ** 30));
    assert.deepEqual(sxs.paths, ['C:\\Windows\\WinSxS']);
    const restore = r.findings.find((f) => /System Restore/.test(f.title));
    assert.equal(restore.sizeBytes, Math.round(2.5 * 2 ** 30) + 512 * MB);
    assert.deepEqual(restore.actions, []);
    assert.equal(restore.tier, 'handsoff');
    const dismCall = ex.calls.find((c) => c.cmd === 'powershell.exe');
    assert.match(dismCall.opts.input, /Dism \/Online \/Cleanup-Image \/AnalyzeComponentStore/);
    assert.ok(dismCall.opts.timeoutMs > 0);
    const vssCall = ex.calls.find((c) => c.cmd === 'vssadmin');
    assert.deepEqual(vssCall.args, ['list', 'shadowstorage']);
    assert.ok(vssCall.opts.timeoutMs > 0);
  }
});

test('scanSystem: a failing, timed-out or missing tool never throws and never invents a size', async () => {
  const cases = [
    adminExec({ code: 1, stderr: 'boom' }, { code: 1, stdout: 'No items found that satisfy the query.' }),
    adminExec({ timedOut: true, code: -1 }, { timedOut: true, code: -1 }),
    adminExec({ code: 0, stdout: 'garbage' }, { code: 0, stdout: 'garbage' }),
    fakeExec(() => { throw new Error('spawn exploded'); }),
  ];
  for (const ex of cases) {
    const { ctx } = winSys({ isAdmin: true, exec: ex });
    const r = await scanSystem(ctx);
    const sxs = r.findings.find((f) => /WinSxS/.test(f.title));
    assert.equal(sxs.sizeBytes, 0);
    assert.ok(sxs.reasons.some((x) => /could not be read|not available/i.test(x)));
    assert.equal(r.findings.find((f) => /System Restore/.test(f.title)), undefined);
    for (const f of r.findings) assert.equal(f.tier, 'handsoff');
  }
});

test('scanSystem: a system file whose size cannot be read is listed with size 0 and says so; an absent one is not listed', async () => {
  const { ctx } = mk('win32', { 'C:\\hiberfil.sys': 5, 'C:\\pagefile.sys': 7, 'C:\\Windows\\WinSxS\\a': 1 }, { fs: { lstatDenied: ['C:\\pagefile.sys'] } });
  const r = await scanSystem(ctx);
  const page = r.findings.find((f) => /pagefile/.test(f.title));
  assert.equal(page.sizeBytes, 0);
  assert.ok(page.reasons.some((x) => /could not be read/.test(x)));
  assert.equal(r.findings.find((f) => /hiberfil/.test(f.title)).sizeBytes, 5);
  assert.equal(r.findings.find((f) => /swapfile/.test(f.title)), undefined);
});

test('scanSystem darwin: local Time Machine snapshots are counted from tmutil output', async () => {
  const out = "Snapshots for volume group containing disk '/':\ncom.apple.TimeMachine.2026-06-14-101010.local\ncom.apple.TimeMachine.2026-06-15-081010.local\n";
  const ex = fakeExec({ 'tmutil listlocalsnapshots /': { stdout: out } });
  const { ctx } = mk('darwin', {}, { exec: ex });
  const r = await scanSystem(ctx);
  assert.equal(r.findings.length, 1);
  const f = r.findings[0];
  assert.equal(f.tier, 'handsoff');
  assert.deepEqual(f.actions, []);
  assert.ok(/2/.test(f.title));
  assert.ok(f.reasons.some((x) => /tmutil deletelocalsnapshots/.test(x)));
  assert.deepEqual(ex.calls[0].args, ['listlocalsnapshots', '/']);
  assert.ok(ex.calls[0].opts.timeoutMs > 0);
  // a missing tmutil, or no snapshots, lists nothing and does not throw
  for (const res of [{ code: 127, error: 'ENOENT' }, { stdout: 'Snapshots for disk /:\n' }, { timedOut: true, code: -1 }]) {
    const none = await scanSystem(mk('darwin', {}, { exec: fakeExec({ 'tmutil listlocalsnapshots /': res }) }).ctx);
    assert.deepEqual(none.findings, []);
  }
});

test('scanSystem linux: the swap file is listed by lstat', async () => {
  const { ctx } = mk('linux', { '/swapfile': 2 * 2 ** 30 });
  const r = await scanSystem(ctx);
  assert.equal(r.findings.length, 1);
  assert.equal(r.findings[0].sizeBytes, 2 * 2 ** 30);
  assert.deepEqual(r.findings[0].paths, ['/swapfile']);
  assert.equal(r.findings[0].tier, 'handsoff');
  assert.deepEqual(r.findings[0].actions, []);
  assert.deepEqual(r.needsAdmin, []);
  const none = await scanSystem(mk('linux', {}).ctx);
  assert.deepEqual(none.findings, []);
});

test('scanSystem findings have unique ids and never ask for an action, on every platform', async () => {
  const ex = adminExec({ stdout: DISM_EN }, { stdout: VSS });
  const lists = [
    (await scanSystem(winSys({ isAdmin: true, exec: ex }).ctx)).findings,
    (await scanSystem(mk('linux', { '/swapfile': 5, '/swap.img': 6 }).ctx)).findings,
  ];
  for (const list of lists) {
    assert.equal(new Set(list.map((f) => f.id)).size, list.length);
    for (const f of list) {
      assert.equal(f.tier, 'handsoff');
      assert.deepEqual(f.actions, []);
      assert.equal(f.needsAdmin, undefined);
    }
  }
});

test('Q0c: an unreadable cache folder is said once with a count and makes the scan partial; a missing one is silent', async () => {
  const temp = at('win32', 'AppData', 'Local', 'Temp');
  const dumps = at('win32', 'AppData', 'Local', 'CrashDumps');
  const files = { [path.win32.join(temp, 'f.tmp')]: { size: 9, mtimeMs: NOW_MS - 9 * DAY }, [path.win32.join(dumps, 'a.dmp')]: { size: 9, mtimeMs: NOW_MS - 9 * DAY } };
  const one = await scanCachesDetailed(mk('win32', files, { fs: { denied: [dumps] } }).ctx);
  assert.equal(one.partial, true);
  assert.deepEqual(one.notes, ['1 cache folder could not be read, so what is inside was not checked.']);
  const two = await scanCachesDetailed(mk('win32', files, { fs: { denied: [dumps, temp] } }).ctx);
  assert.deepEqual(two.notes, ['2 cache folders could not be read, so what is inside was not checked.']);
  const gone = await scanCachesDetailed(mk('win32', {}).ctx);
  assert.deepEqual([gone.partial, gone.notes], [false, []]);
});

test('the budget stops the listing of one folder with very many files; what was seen is still offered', async () => {
  const temp = at('win32', 'AppData', 'Local', 'Temp');
  const files = {};
  for (let i = 0; i < 200; i++) files[path.win32.join(temp, `f${String(i).padStart(3, '0')}.tmp`)] = { size: 1, mtimeMs: NOW_MS - 9 * DAY };
  const { ctx } = mk('win32', files, { budgetMs: 1000 });
  let now = 0;
  const base = ctx.fs.promises;
  ctx.clock = () => now;
  ctx.scanStartedAt = 0;
  ctx.fs = { promises: { ...base, lstat: async (p) => { now += 10; return base.lstat(p); } } };
  const r = byEntry(await scanCaches(ctx), 'user-temp');
  assert.equal(r.partial, true);
  assert.ok(r.paths.length > 0 && r.paths.length < 150, `${r.paths.length} paths`);
});
