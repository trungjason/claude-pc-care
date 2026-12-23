'use strict';
// Downloads, build output, duplicates, large files, Docker and the shared walk (Task 12).
// Folders are invented: in-memory for what only reads names, sizes and times, and fresh temp folders the test
// creates (never a real drive or home folder) for what reads file contents. Docker goes through fakeExec; no
// real deletion, docker or git is ever run.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { scanDownloads } = require('../lib/scan/disk/downloads');
const { scanBuildOutput } = require('../lib/scan/disk/build-output');
const { scanDuplicates } = require('../lib/scan/disk/duplicates');
const { scanLargeFiles, DEFAULT_MIN_BYTES } = require('../lib/scan/disk/large-files');
const { scanDocker, parseSize } = require('../lib/scan/disk/docker');
const { getTree, gitignoreDecision } = require('../lib/scan/disk/tree');
const { validate } = require('../lib/findings');
const { isProtected } = require('../lib/protect');
const { evaluateSelection } = require('../lib/plan');
const { fakeExec } = require('./helpers/fake-exec');
const { memFs } = require('./helpers/mem-fs');

const NOW = new Date('2026-06-15T12:00:00Z');
const DAY = 864e5;
const MB = 2 ** 20;
const ago = (days) => NOW.getTime() - days * DAY;
const HOMES = { win32: ['C:', '\\Users\\alice'].join(''), darwin: '/Users/alice', linux: '/home/alice' };

// Wraps ctx.fs.promises.opendir so a test can see which folders were listed.
const recordOpened = (opened) => (base) => ({ ...base, promises: { ...base.promises, opendir: async (p, ...r) => { opened.push(p); return base.promises.opendir(p, ...r); } } });

// The registry answers with no programs; every other query fails (none of them supplies an install folder).
const quietExec = () => fakeExec((cmd, args, opts) => {
  if (cmd === 'powershell.exe' && String(opts.input).includes('Uninstall')) return { stdout: JSON.stringify({ rows: [], errors: 0, missing: 0 }) };
  throw new Error('not answered in this test');
});

function mkMem(platform, { files = {}, fsOpts = {}, scope, env, wrap } = {}) {
  // macOS always has /Applications: the program list counts it missing as a failed query
  const base = memFs(files, { platform, ...fsOpts, dirs: [...(platform === 'darwin' ? ['/Applications'] : []), ...(fsOpts.dirs || [])] });
  const logs = [];
  const ctx = {
    platform,
    home: HOMES[platform],
    env: env || {},
    now: NOW,
    exec: quietExec(),
    fs: wrap ? wrap(base) : base,
    isAdmin: false,
    scope: scope || [platform === 'win32' ? 'C:\\' : '/'],
    budgetMs: undefined,
    scanStartedAt: Date.now(),
    log: (m) => logs.push(m),
  };
  return { ctx, logs };
}

// A copy of an fs whose lstat answers can be adjusted per path: birthtime, blocks, times.
function withStats(base, adjust) {
  return {
    ...base,
    promises: {
      ...base.promises,
      lstat: async (p, o) => {
        const st = await base.promises.lstat(p, o);
        const extra = adjust(p, st);
        return extra ? Object.assign(Object.create(Object.getPrototypeOf(st)), st, extra) : st;
      },
    },
  };
}

// ---------------------------------------------------------------- downloads

const DL = (name) => `${HOMES.win32}\\Downloads\\${name}`;
const win = (files, o = {}) => mkMem('win32', { files, ...o });

test('downloads: an installer 91 days old is flagged, one 89 days old is not (one finding per file, check-first, quarantine)', async () => {
  const { ctx } = win({ [DL('old-setup.exe')]: { size: 3 * MB, mtimeMs: ago(91) }, [DL('new-setup.exe')]: { size: 3 * MB, mtimeMs: ago(89) } });
  const found = await scanDownloads(ctx);
  assert.equal(found.length, 1);
  const f = found[0];
  assert.deepEqual(validate(f), []);
  assert.equal(f.kind, 'installer');
  assert.equal(f.tier, 'check');
  assert.equal(f.category, 'old installers');
  assert.deepEqual(f.paths, [DL('old-setup.exe')]);
  assert.equal(f.sizeBytes, 3 * MB);
  assert.deepEqual(f.actions, [{ type: 'quarantine', reversible: true }]);
  assert.match(f.title, /old-setup\.exe/);
  // what the scanner offers is what act accepts, by a tier pick too
  const o = { platform: 'win32', home: HOMES.win32, env: {}, scope: ['C:\\'], finding: f, individuallyPicked: false, action: 'quarantine' };
  assert.equal(isProtected(f.paths[0], o).protected, false);
  const ev = evaluateSelection(f, 'tier:check', new Map([[f.id, f]]));
  assert.equal(ev.ok && ev.allowed, true);
});

test('downloads: every listed extension counts (any case), others and empty files do not', async () => {
  const files = {};
  for (const e of ['exe', 'msi', 'msix', 'dmg', 'pkg', 'deb', 'rpm', 'AppImage', 'iso', 'zip']) files[DL(`a.${e}`)] = { size: 1000, mtimeMs: ago(200) };
  files[DL('c.ZIP')] = { size: 1000, mtimeMs: ago(200) };
  for (const e of ['txt', 'pdf', 'jpg', 'docx']) files[DL(`b.${e}`)] = { size: 1000, mtimeMs: ago(200) };
  files[DL('empty.exe')] = { size: 0, mtimeMs: ago(200) };
  const found = await scanDownloads(win(files).ctx);
  assert.equal(found.length, 11);
  assert.ok(found.every((f) => /\.(exe|msi|msix|dmg|pkg|deb|rpm|appimage|iso|zip)$/i.test(f.paths[0])));
  const zip = found.find((f) => /a\.zip/.test(f.paths[0]));
  assert.ok(zip.reasons.some((r) => /archive or disk image/i.test(r)));
});

test('downloads: age is the newest of modified and created time, so a fresh download with an old server date is not flagged', async () => {
  const files = { [DL('fresh.exe')]: { size: 1000, mtimeMs: ago(400) }, [DL('really-old.exe')]: { size: 1000, mtimeMs: ago(400) } };
  const wrap = (base) => withStats(base, (p) => ({ birthtimeMs: p.endsWith('fresh.exe') ? ago(2) : ago(400) }));
  const found = await scanDownloads(win(files, { wrap }).ctx);
  assert.deepEqual(found.map((f) => path.win32.basename(f.paths[0])), ['really-old.exe']);
});

test('downloads: online-only placeholders (size but no blocks), links and folders are skipped', async () => {
  const files = { [DL('cloud.exe')]: { size: 5000, mtimeMs: ago(400) }, [DL('local.exe')]: { size: 5000, mtimeMs: ago(400) }, [DL('dir.zip\\inner.txt')]: 5 };
  const wrap = (base) => withStats(base, (p) => ({ blocks: p.endsWith('cloud.exe') ? 0 : 16 }));
  const found = await scanDownloads(win(files, { wrap, fsOpts: { links: [DL('link.exe')] } }).ctx);
  assert.deepEqual(found.map((f) => path.win32.basename(f.paths[0])), ['local.exe']);
});

test('downloads: nothing outside the run scope, no Downloads folder, no home: no findings and no error', async () => {
  const files = { [DL('old.exe')]: { size: 100, mtimeMs: ago(400) } };
  assert.deepEqual(await scanDownloads(win(files, { scope: ['D:\\'] }).ctx), []);
  assert.deepEqual(await scanDownloads(win({}).ctx), []);
  const noHome = win(files);
  noHome.ctx.home = undefined;
  assert.deepEqual(await scanDownloads(noHome.ctx), []);
});

test('downloads: names are cleaned for display only', async () => {
  const name = 'x\u202e\u0007y.exe';
  const [f] = await scanDownloads(win({ [DL(name)]: { size: 100, mtimeMs: ago(400) } }).ctx);
  assert.equal(f.paths[0], DL(name));
  assert.doesNotMatch(f.title, /[\u202e\u0007]/);
});

// ---------------------------------------------------------------- real temp folders

// A home folder with a dev folder in it, in a fresh temp dir; removed when the test ends.
function tmpWorld(t) {
  const root = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'pcc-misc-')));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const home = path.join(root, 'home');
  fs.mkdirSync(path.join(home, 'dev'), { recursive: true });
  const ctx = {
    platform: process.platform,
    home,
    env: {},
    now: new Date(),
    exec: quietExec(),
    isAdmin: false,
    scope: [home],
    budgetMs: undefined,
    scanStartedAt: Date.now(),
    log: () => {},
  };
  return { root, home, ctx };
}

function setOld(p, days) {
  const t = (Date.now() - days * DAY) / 1000;
  fs.utimesSync(p, t, t);
}

function put(file, content = 'x', daysOld) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, content);
  if (daysOld !== undefined) setOld(file, daysOld);
  return file;
}

// Everything under dir, deepest first (so a folder's own time is set after what is in it).
function ageTree(dir, days) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    if (e.isDirectory()) ageTree(path.join(dir, e.name), days);
    else setOld(path.join(dir, e.name), days);
  }
  setOld(dir, days);
}

// ---------------------------------------------------------------- build output

test('build output: a node project whose sources are 400 days old gets its node_modules offered; one 10 days old does not', async (t) => {
  const { home, ctx } = tmpWorld(t);
  put(path.join(home, 'dev', 'old-app', 'package.json'), '{}');
  put(path.join(home, 'dev', 'old-app', 'package-lock.json'), '{}'); // R-g: node_modules is offered only with a lockfile
  put(path.join(home, 'dev', 'old-app', 'src', 'index.js'), 'a');
  put(path.join(home, 'dev', 'old-app', 'node_modules', 'dep', 'index.js'), 'b'.repeat(500));
  ageTree(path.join(home, 'dev', 'old-app'), 400);
  put(path.join(home, 'dev', 'new-app', 'package.json'), '{}');
  put(path.join(home, 'dev', 'new-app', 'package-lock.json'), '{}');
  put(path.join(home, 'dev', 'new-app', 'src', 'index.js'), 'a');
  put(path.join(home, 'dev', 'new-app', 'node_modules', 'dep', 'index.js'), 'b'.repeat(500));
  ageTree(path.join(home, 'dev', 'new-app'), 10);

  const found = await scanBuildOutput(ctx);
  assert.equal(found.length, 1);
  const f = found[0];
  assert.deepEqual(validate(f), []);
  assert.equal(f.kind, 'build-output');
  assert.equal(f.tier, 'check');
  assert.deepEqual(f.paths, [path.join(home, 'dev', 'old-app', 'node_modules')]);
  assert.ok(f.sizeBytes >= 500);
  assert.deepEqual(f.actions, [{ type: 'quarantine', reversible: true }]);
  assert.match(f.title, /old-app/);
  assert.ok(f.reasons.some((r) => /npm install/.test(r)));
  assert.ok(f.reasons.some((r) => /Moved to quarantine/.test(r)));
  // act accepts it
  const o = { platform: process.platform, home, env: {}, scope: [home], finding: f, individuallyPicked: false, action: 'quarantine' };
  assert.equal(isProtected(f.paths[0], o).protected, false);
});

test('build output: a recent change deep inside the project, or recent git activity, keeps it from being offered', async (t) => {
  const { home, ctx } = tmpWorld(t);
  const a = path.join(home, 'dev', 'deep-change');
  put(path.join(a, 'package.json'), '{}');
  put(path.join(a, 'package-lock.json'), '{}');
  put(path.join(a, 'src', 'a', 'b', 'late.js'), 'x');
  put(path.join(a, 'node_modules', 'd', 'i.js'), 'y');
  ageTree(a, 500);
  setOld(path.join(a, 'src', 'a', 'b', 'late.js'), 3); // one recent file far inside
  const b = path.join(home, 'dev', 'git-active');
  put(path.join(b, 'package.json'), '{}');
  put(path.join(b, 'package-lock.json'), '{}');
  put(path.join(b, 'node_modules', 'd', 'i.js'), 'y');
  put(path.join(b, '.git', 'HEAD'), 'ref: x');
  put(path.join(b, '.git', 'logs', 'HEAD'), 'log');
  ageTree(b, 500);
  setOld(path.join(b, '.git', 'logs', 'HEAD'), 2); // a commit two days ago
  const c = path.join(home, 'dev', 'git-idle');
  put(path.join(c, 'package.json'), '{}');
  put(path.join(c, 'package-lock.json'), '{}');
  put(path.join(c, 'node_modules', 'd', 'i.js'), 'y');
  put(path.join(c, '.git', 'HEAD'), 'ref: x');
  ageTree(c, 500);
  const found = await scanBuildOutput(ctx);
  assert.deepEqual(found.map((f) => f.paths[0]), [path.join(c, 'node_modules')]);
});

test('build output: output folders are those that are output by construction (L9)', async (t) => {
  const { home, ctx } = tmpWorld(t);
  const d = (n) => path.join(home, 'dev', n);
  // .NET: bin and obj beside a .csproj; bin with no .csproj is just a folder
  put(path.join(d('net'), 'app.csproj'), '<x/>');
  put(path.join(d('net'), 'bin', 'Debug', 'a.dll'), 'x');
  put(path.join(d('net'), 'obj', 'b.dll'), 'x');
  put(path.join(d('tools'), 'package.json'), '{}');
  put(path.join(d('tools'), 'bin', 'run.sh'), 'x'); // beside package.json: not output
  // Rust and Maven: target beside Cargo.toml or pom.xml; none beside a stray target folder
  put(path.join(d('rs'), 'Cargo.toml'), '[x]');
  put(path.join(d('rs'), 'target', 'debug', 'a.o'), 'x');
  put(path.join(d('mvn'), 'pom.xml'), '<x/>');
  put(path.join(d('mvn'), 'target', 'a.class'), 'x');
  put(path.join(d('plain'), 'pyproject.toml'), '[x]');
  put(path.join(d('plain'), 'target', 'keep.txt'), 'x'); // pyproject is not a target marker
  // Python: .venv holding pyvenv.cfg is output; venv without it is not
  put(path.join(d('py'), 'pyproject.toml'), '[x]');
  put(path.join(d('py'), '.venv', 'pyvenv.cfg'), 'home = x');
  put(path.join(d('py'), '.venv', 'lib', 'x.py'), 'x');
  put(path.join(d('py'), 'venv', 'notes.txt'), 'hand written');
  // Gradle
  put(path.join(d('gr'), 'build.gradle'), 'x');
  put(path.join(d('gr'), '.gradle', 'x.bin'), 'x');
  for (const n of ['net', 'tools', 'rs', 'mvn', 'plain', 'py', 'gr']) ageTree(d(n), 500);

  const found = await scanBuildOutput(ctx);
  const byProject = Object.fromEntries(found.map((f) => [path.basename(path.dirname(f.paths[0])), f.paths.map((p) => path.basename(p)).sort()]));
  assert.deepEqual(byProject, { net: ['bin', 'obj'], rs: ['target'], mvn: ['target'], py: ['.venv'], gr: ['.gradle'] });
  assert.equal(found.length, 5); // one finding per project
});

test('build output: build and dist only when a .gitignore lists them, in the project or a parent up to the repository root', async (t) => {
  const { home, ctx } = tmpWorld(t);
  const d = (...p) => path.join(home, 'dev', ...p);
  // listed in the project's own .gitignore
  put(d('own', 'package.json'), '{}');
  put(d('own', '.gitignore'), '# build output\nnode_modules\n/dist/\n');
  put(d('own', 'dist', 'bundle.js'), 'x');
  put(d('own', 'build', 'hand.txt'), 'x'); // not listed: may be hand-written
  // listed by the repository root's .gitignore (a monorepo package)
  put(d('mono', '.git', 'HEAD'), 'ref');
  put(d('mono', '.gitignore'), '**/build\n');
  put(d('mono', 'pkg', 'package.json'), '{}');
  put(d('mono', 'pkg', 'build', 'out.js'), 'x');
  // not listed at all, and listed then un-ignored
  put(d('none', 'package.json'), '{}');
  put(d('none', 'dist', 'a.js'), 'x');
  put(d('negated', 'package.json'), '{}');
  put(d('negated', '.gitignore'), 'dist\n!dist\n');
  put(d('negated', 'dist', 'a.js'), 'x');
  // a .gitignore beside no project marker lists nothing as output
  put(d('loose', '.gitignore'), 'dist\n');
  put(d('loose', 'dist', 'a.js'), 'x');
  for (const n of ['own', 'mono', 'none', 'negated', 'loose']) ageTree(d(n), 500);

  const found = await scanBuildOutput(ctx);
  assert.deepEqual(found.map((f) => f.paths[0]).sort(), [d('mono', 'pkg', 'build'), d('own', 'dist')].sort());
  const listed = found.find((f) => f.paths[0] === d('own', 'dist'));
  assert.ok(listed.reasons.some((r) => /\.gitignore/.test(r)));
});

test('gitignoreDecision: names, anchored paths, **/ and negation; the last matching line wins', () => {
  assert.equal(gitignoreDecision('dist\n', 'dist'), true);
  assert.equal(gitignoreDecision('dist/\n', 'dist'), true);
  assert.equal(gitignoreDecision('/dist\n', 'dist'), true);
  assert.equal(gitignoreDecision('**/dist\n', 'pkg/dist'), true);
  assert.equal(gitignoreDecision('dist\n', 'pkg/dist'), true); // no slash: any depth
  assert.equal(gitignoreDecision('/dist\n', 'pkg/dist'), null); // anchored to the file's own folder
  assert.equal(gitignoreDecision('pkg/dist\n', 'pkg/dist'), true);
  assert.equal(gitignoreDecision('dis*\n', 'dist'), true);
  assert.equal(gitignoreDecision('dist\n!dist\n', 'dist'), false);
  assert.equal(gitignoreDecision('!dist\ndist\n', 'dist'), true);
  assert.equal(gitignoreDecision('# dist\n\nbuild\n', 'dist'), null);
  assert.equal(gitignoreDecision('dist/*\n', 'dist'), null); // lists the contents, not the folder
  assert.equal(gitignoreDecision('[dD]ist\n', 'dist'), null); // a pattern we cannot read counts as not ignored
});

test('build output: it never opens an output folder while searching, and a project inside node_modules is not a project', async (t) => {
  const { home, ctx } = tmpWorld(t);
  const p = path.join(home, 'dev', 'app');
  put(path.join(p, 'package.json'), '{}');
  put(path.join(p, 'yarn.lock'), '');
  put(path.join(p, 'node_modules', 'dep', 'package.json'), '{}');
  put(path.join(p, 'node_modules', 'dep', 'node_modules', 'deeper', 'package.json'), '{}');
  ageTree(p, 500);
  const opened = [];
  ctx.fs = { ...fs, promises: { ...fs.promises, opendir: async (d, ...r) => { opened.push(d); return fs.promises.opendir(d, ...r); } } };
  const tree = await getTree(ctx);
  assert.deepEqual(tree.projects.map((x) => x.root), [p]);
  assert.deepEqual(tree.projects[0].outputs.map((o) => o.path), [path.join(p, 'node_modules')]);
  assert.ok(!opened.some((d) => d.includes('node_modules')), 'node_modules was opened');
});

test('build output: a project with an unreadable folder or a cut-short walk is never offered; after the budget ends nothing is', async () => {
  const old = (size) => ({ size, mtimeMs: ago(500) });
  const files = {
    'D:\\pcc-fake\\locked\\package.json': old(1), 'D:\\pcc-fake\\locked\\yarn.lock': old(1), 'D:\\pcc-fake\\open\\yarn.lock': old(1), 'D:\\pcc-fake\\locked\\node_modules\\a.js': old(100), 'D:\\pcc-fake\\locked\\src\\a.js': old(1),
    'D:\\pcc-fake\\open\\package.json': old(1), 'D:\\pcc-fake\\open\\node_modules\\a.js': old(100),
  };
  const opts = { files, scope: ['D:\\pcc-fake'], fsOpts: { dirMtimes: { 'D:\\pcc-fake\\locked': ago(500), 'D:\\pcc-fake\\open': ago(500) } } };
  const control = await scanBuildOutput(mkMem('win32', opts).ctx);
  assert.deepEqual(control.map((f) => f.paths[0]).sort(), ['D:\\pcc-fake\\locked\\node_modules', 'D:\\pcc-fake\\open\\node_modules']);
  assert.ok(control.every((f) => f.partial === undefined));
  const denied = await scanBuildOutput(mkMem('win32', { ...opts, fsOpts: { ...opts.fsOpts, denied: ['D:\\pcc-fake\\locked\\src'] } }).ctx);
  assert.deepEqual(denied.map((f) => f.paths[0]), ['D:\\pcc-fake\\open\\node_modules']);

  // The budget ends after the second folder is read (two checks per folder: this walk's and the lister's):
  // "open" was read in full, "locked" never was. Even "open" is not offered: its output can no longer be
  // measured, so the newest file in it is unknown (R-g).
  const cut = mkMem('win32', opts);
  let calls = 0;
  cut.ctx.budgetMs = 1;
  cut.ctx.scanStartedAt = 0;
  cut.ctx.clock = () => (++calls > 4 ? 1e9 : 0);
  const partial = await scanBuildOutput(cut.ctx);
  assert.deepEqual(partial, []);
});

test('build output: a project in a personal folder is offered, with the note that its id must be named', async () => {
  const doc = `${HOMES.win32}\\Documents\\code\\old`;
  const files = { [`${doc}\\package.json`]: { size: 1, mtimeMs: ago(500) }, [`${doc}\\package-lock.json`]: { size: 1, mtimeMs: ago(500) }, [`${doc}\\node_modules\\a.js`]: { size: 100, mtimeMs: ago(500) } };
  const { ctx } = mkMem('win32', { files, fsOpts: { dirMtimes: { [doc]: ago(500) } }, scope: [HOMES.win32] });
  const [f] = await scanBuildOutput(ctx);
  assert.ok(f);
  assert.ok(f.reasons.some((r) => /personal folder/i.test(r) && /name its id/i.test(r)));
  assert.equal(f.needsOwnId, true);
  const o = { platform: 'win32', home: HOMES.win32, env: {}, scope: [HOMES.win32], finding: f, action: 'quarantine' };
  assert.equal(isProtected(f.paths[0], { ...o, individuallyPicked: true }).protected, false);
  assert.equal(isProtected(f.paths[0], { ...o, individuallyPicked: false }).protected, true);
});

// ---------------------------------------------------------------- duplicates

// A file of `size` bytes: a short header (so it really holds data) and a sparse rest, with an optional changed byte.
function bigFile(file, size, { header = 'pc-care test header '.repeat(50), change } = {}) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, header);
  fs.truncateSync(file, size);
  if (change) {
    const fd = fs.openSync(file, 'r+');
    fs.writeSync(fd, Buffer.from([change.byte]), 0, 1, change.at);
    fs.closeSync(fd);
  }
  return file;
}

test('duplicates: two identical 51 MB files are one finding that lists only the older copy and names the one kept', async (t) => {
  const { home, ctx } = tmpWorld(t);
  const a = bigFile(path.join(home, 'dev', 'a', 'disk.img'), 51 * MB);
  const b = bigFile(path.join(home, 'dev', 'b', 'disk-copy.img'), 51 * MB);
  setOld(a, 100);
  setOld(b, 5); // newer: this one is kept
  const found = await scanDuplicates(ctx);
  assert.equal(found.length, 1);
  const f = found[0];
  assert.deepEqual(validate(f), []);
  assert.equal(f.kind, 'duplicate');
  assert.equal(f.tier, 'yours');
  assert.deepEqual(f.paths, [a]);
  assert.equal(f.sizeBytes, 51 * MB);
  assert.deepEqual(f.actions, [{ type: 'quarantine', reversible: true }]);
  assert.ok(f.reasons[0].includes(b), 'the kept copy is named in the reasons');
  assert.ok(!f.paths.includes(b), 'and never listed in paths');
  assert.match(f.evidence.sha256, /^[0-9a-f]{64}$/);
  assert.deepEqual(f.evidence.copies, [{ path: a, size: 51 * MB, mtimeMs: Number(fs.lstatSync(a, { bigint: true }).mtimeMs) }]);
  assert.deepEqual([f.evidence.kept, f.evidence.keptSize, f.evidence.keptMtimeMs], [b, 51 * MB, Number(fs.lstatSync(b, { bigint: true }).mtimeMs)]);
  const o = { platform: process.platform, home, env: {}, scope: [home], finding: f, individuallyPicked: false, action: 'quarantine' };
  assert.equal(isProtected(f.paths[0], o).protected, false);
});

test('duplicates: a pair under 50 MB is ignored, and a lower threshold can be asked for', async (t) => {
  const { home, ctx } = tmpWorld(t);
  bigFile(path.join(home, 'dev', 'a.img'), 49 * MB);
  bigFile(path.join(home, 'dev', 'b.img'), 49 * MB);
  assert.deepEqual(await scanDuplicates(ctx), []);
  const again = tmpWorld(t);
  bigFile(path.join(again.home, 'dev', 'a.img'), 3000);
  bigFile(path.join(again.home, 'dev', 'b.img'), 3000);
  assert.equal((await scanDuplicates(again.ctx, { minBytes: 1000 })).length, 1);
});

test('duplicates: same size and same start or end but different content is not a duplicate (full SHA-256 decides)', async (t) => {
  const { home, ctx } = tmpWorld(t);
  const size = 3 * MB; // big enough that the quick start-and-end sample does not cover the middle
  bigFile(path.join(home, 'dev', 'a.bin'), size);
  bigFile(path.join(home, 'dev', 'b.bin'), size, { change: { at: Math.floor(size / 2), byte: 7 } }); // a change in the middle
  bigFile(path.join(home, 'dev', 'c.bin'), size, { change: { at: size - 1, byte: 9 } }); // a change at the very end
  assert.deepEqual(await scanDuplicates(ctx, { minBytes: 1000 }), []);
  // three of the same: one finding, two extra copies, the newest kept
  const d = bigFile(path.join(home, 'dev', 'd.bin'), size);
  const e = bigFile(path.join(home, 'dev', 'e.bin'), size);
  const a = path.join(home, 'dev', 'a.bin');
  setOld(a, 30);
  setOld(d, 20);
  setOld(e, 1);
  const [f] = await scanDuplicates({ ...ctx }, { minBytes: 1000 }); // a new scan: the shared walk and hashes are per scan
  assert.deepEqual(f.paths, [a, d].sort());
  assert.equal(f.sizeBytes, 2 * size);
  assert.ok(f.reasons[0].includes(e));
});

test('duplicates: hard links to one file are not duplicates, and a linked copy is never offered (removing it frees nothing)', async (t) => {
  const { home, ctx } = tmpWorld(t);
  const a = bigFile(path.join(home, 'dev', 'a.bin'), 3000);
  try {
    fs.linkSync(a, path.join(home, 'dev', 'a-link.bin'));
  } catch {
    t.skip('cannot create hard links here');
    return;
  }
  assert.deepEqual(await scanDuplicates(ctx, { minBytes: 1000 }), []);
  // a separate identical copy: the two names of the linked file count once, and only the unlinked copy is listed
  const c = bigFile(path.join(home, 'dev', 'c.bin'), 3000);
  setOld(c, 90);
  setOld(a, 1);
  const found = await scanDuplicates({ ...ctx }, { minBytes: 1000 });
  assert.equal(found.length, 1);
  assert.deepEqual(found[0].paths, [c]);
});

test('duplicates: a file that cannot be read, changes while it is hashed, or is an online-only placeholder is dropped', async (t) => {
  const real = fs;
  // unreadable
  const locked = tmpWorld(t);
  bigFile(path.join(locked.home, 'dev', 'a.bin'), 3000);
  const b = bigFile(path.join(locked.home, 'dev', 'b.bin'), 3000);
  locked.ctx.fs = { ...real, promises: { ...real.promises, open: async (p, ...r) => { if (p === b) throw Object.assign(new Error('EACCES'), { code: 'EACCES' }); return real.promises.open(p, ...r); } } };
  assert.deepEqual(await scanDuplicates(locked.ctx, { minBytes: 1000 }), []);
  // changes while being hashed (its modified time moves between the two readings)
  const mover = tmpWorld(t);
  const x = bigFile(path.join(mover.home, 'dev', 'x.bin'), 3000);
  bigFile(path.join(mover.home, 'dev', 'y.bin'), 3000);
  let reads = 0;
  mover.ctx.fs = {
    ...real,
    promises: {
      ...real.promises,
      open: async (p, ...r) => {
        const fh = await real.promises.open(p, ...r);
        if (p === x) {
          const read = fh.read.bind(fh);
          fh.read = async (...args) => { if (++reads === 2) setOld(x, 1); return read(...args); };
        }
        return fh;
      },
    },
  };
  assert.deepEqual(await scanDuplicates(mover.ctx, { minBytes: 1000 }), []);
  assert.ok(reads >= 2, 'the change really happened mid-hash');
  // placeholder: size but no blocks
  const cloud = tmpWorld(t);
  bigFile(path.join(cloud.home, 'dev', 'a.bin'), 3000);
  const c2 = bigFile(path.join(cloud.home, 'dev', 'b.bin'), 3000);
  cloud.ctx.fs = withStats(real, (p) => (p === c2 ? { blocks: 0 } : null));
  assert.deepEqual(await scanDuplicates(cloud.ctx, { minBytes: 1000 }), []);
});

test('duplicates: the time budget is checked between chunks, so a big file does not run past it', async (t) => {
  const { home, ctx } = tmpWorld(t);
  bigFile(path.join(home, 'dev', 'a.bin'), 5 * MB, { header: 'h' });
  bigFile(path.join(home, 'dev', 'b.bin'), 5 * MB, { header: 'h' });
  let reads = 0;
  ctx.budgetMs = 1;
  ctx.scanStartedAt = 0;
  ctx.clock = () => (reads >= 1 ? 1e9 : 0);
  const real = fs;
  ctx.fs = {
    ...real,
    promises: {
      ...real.promises,
      open: async (p, ...r) => {
        const fh = await real.promises.open(p, ...r);
        const read = fh.read.bind(fh);
        fh.read = async (...args) => { reads++; return read(...args); };
        return fh;
      },
    },
  };
  const found = await scanDuplicates(ctx, { minBytes: 1 * MB });
  assert.ok(reads >= 1 && reads < 4, `hashing stopped early (${reads} reads)`);
  assert.deepEqual(found, []);
});

test('duplicates: a copy in a personal folder is offered with the note that its id must be named; outside the scope nothing is', async (t) => {
  const { home, ctx } = tmpWorld(t);
  const keep = bigFile(path.join(home, 'dev', 'keep.bin'), 3000);
  const doc = bigFile(path.join(home, 'Documents', 'copy.bin'), 3000);
  setOld(doc, 50);
  setOld(keep, 1);
  const [f] = await scanDuplicates(ctx, { minBytes: 1000 });
  assert.deepEqual(f.paths, [doc]);
  assert.ok(f.reasons.some((r) => /personal folder/i.test(r) && /name its id/i.test(r)));
  assert.equal(f.needsOwnId, true);
  // a scope holding only one of the two copies finds no pair
  const narrow = tmpWorld(t);
  narrow.ctx.scope = [path.join(narrow.home, 'dev')];
  bigFile(path.join(narrow.home, 'dev', 'a.bin'), 3000);
  bigFile(path.join(narrow.home, 'Documents', 'b.bin'), 3000);
  assert.deepEqual(await scanDuplicates(narrow.ctx, { minBytes: 1000 }), []);
});

// ---------------------------------------------------------------- large files

test('large files: a 1 GB file untouched for 400 days is a your-call finding; a byte less, or 100 days old, is not', async () => {
  assert.equal(DEFAULT_MIN_BYTES, 1024 ** 3);
  const files = {
    'D:\\vm\\old.bak': { size: 2 ** 30, mtimeMs: ago(400) },
    'D:\\vm\\almost.bak': { size: 2 ** 30 - 1, mtimeMs: ago(400) },
    'D:\\vm\\recent.bak': { size: 2 ** 31, mtimeMs: ago(100) },
  };
  const { ctx } = mkMem('win32', { files, scope: ['D:\\'] });
  const found = await scanLargeFiles(ctx);
  assert.equal(found.length, 1);
  const f = found[0];
  assert.deepEqual(validate(f), []);
  assert.equal(f.kind, 'large-file');
  assert.equal(f.tier, 'yours');
  assert.deepEqual(f.paths, ['D:\\vm\\old.bak']);
  assert.equal(f.sizeBytes, 2 ** 30);
  assert.deepEqual(f.actions, [{ type: 'quarantine', reversible: true }]);
  assert.match(f.title, /old\.bak/);
  const o = { platform: 'win32', home: HOMES.win32, env: {}, scope: ['D:\\'], finding: f, individuallyPicked: false, action: 'quarantine' };
  assert.equal(isProtected(f.paths[0], o).protected, false);
});

test('large files: age is the newest of modified and created time, and online-only placeholders are skipped', async () => {
  const files = {
    'D:\\v\\fresh-copy.iso': { size: 5001, mtimeMs: ago(900) }, // distinct sizes: same-size files would have to be compared first (R-c)
    'D:\\v\\cloud.iso': { size: 5002, mtimeMs: ago(900) },
    'D:\\v\\old.iso': { size: 5003, mtimeMs: ago(900) },
  };
  const wrap = (base) => withStats(base, (p) => ({ birthtimeMs: p.endsWith('fresh-copy.iso') ? ago(3) : ago(900), blocks: p.endsWith('cloud.iso') ? 0 : 16 }));
  const found = await scanLargeFiles(mkMem('win32', { files, scope: ['D:\\'], wrap }).ctx, { minBytes: 1000 });
  assert.deepEqual(found.map((f) => f.paths[0]), ['D:\\v\\old.iso']);
});

test('large files: nothing in program or system folders, and nothing already in another finding', async () => {
  let n = 5000;
  const big = (days = 900) => ({ size: n++, mtimeMs: ago(days) }); // distinct sizes: same-size files would have to be compared first (R-c)
  const files = {
    'C:\\Program Files\\App\\data.pak': big(),
    'C:\\Program Files (x86)\\App\\data.pak': big(),
    'C:\\Windows\\big.bin': big(),
    'C:\\ProgramData\\x\\big.bin': big(),
    [`${HOMES.win32}\\AppData\\Local\\x\\big.bin`]: big(),
    'C:\\$Recycle.Bin\\S-1\\big.bin': big(),
    'C:\\data\\node_modules\\x\\big.bin': big(),
    'C:\\data\\keep\\big.bin': big(),
    [`${HOMES.win32}\\Downloads\\windows.iso`]: big(),
    'C:\\data\\listed\\big.bin': big(),
  };
  const { ctx } = mkMem('win32', { files, scope: ['C:\\'] });
  const found = await scanLargeFiles(ctx, { minBytes: 1000, exclude: ['C:\\data\\listed\\big.bin'] });
  assert.deepEqual(found.map((f) => f.paths[0]), ['C:\\data\\keep\\big.bin']);
  // the old installer is the downloads scanner's
  assert.equal((await scanDownloads(ctx)).length, 1);
});

test('large files: files in duplicate groups are left out, kept copy included', async (t) => {
  const { home, ctx } = tmpWorld(t);
  bigFile(path.join(home, 'dev', 'a.bin'), 3000);
  bigFile(path.join(home, 'dev', 'b.bin'), 3000);
  const solo = bigFile(path.join(home, 'dev', 'solo.bin'), 4000);
  // every file looks two years old and created long ago
  const long = Date.now() - 800 * DAY;
  ctx.fs = withStats(fs, (p) => (p.startsWith(home) ? { mtimeMs: long, birthtimeMs: long } : null));
  const found = await scanLargeFiles(ctx, { minBytes: 1000 });
  assert.deepEqual(found.map((f) => f.paths[0]), [solo]);
  assert.equal((await scanDuplicates(ctx, { minBytes: 1000 })).length, 1);
});

test('large files: a big old file in a personal folder is offered, with the note that its id must be named', async () => {
  const f1 = `${HOMES.win32}\\Videos\\old.mkv`;
  const { ctx } = mkMem('win32', { files: { [f1]: { size: 5000, mtimeMs: ago(900) } }, scope: [HOMES.win32] });
  const [f] = await scanLargeFiles(ctx, { minBytes: 1000 });
  assert.deepEqual(f.paths, [f1]);
  assert.ok(f.reasons.some((r) => /personal folder/i.test(r) && /name its id/i.test(r)));
  assert.equal(f.needsOwnId, true);
});

// ---------------------------------------------------------------- the shared walk

test('shared walk: build output, duplicates and large files read the scope once per scan', async () => {
  const files = {
    'D:\\work\\app\\package.json': { size: 1, mtimeMs: ago(500) },
    'D:\\work\\app\\node_modules\\x.js': { size: 10, mtimeMs: ago(500) },
    'D:\\work\\big.iso': { size: 5000, mtimeMs: ago(900) },
  };
  const opened = [];
  const { ctx } = mkMem('win32', { files, scope: ['D:\\'], fsOpts: { dirMtimes: { 'D:\\work\\app': ago(500) } }, wrap: recordOpened(opened) });
  await scanBuildOutput(ctx);
  await scanDuplicates(ctx);
  await scanLargeFiles(ctx);
  const root = opened.filter((p) => /^d:\\?$/i.test(p));
  assert.equal(root.length, 1, `the scope root was listed ${root.length} times`);
  // asking again for what the walk already covers does not walk again
  const before = opened.length;
  await getTree(ctx, 50 * MB);
  assert.equal(opened.length, before);
});

test('shared walk: it never enters OS folders, Program Files, ProgramData, AppData, bins, quarantine, the data dir or .git', async () => {
  const mk = (p) => ({ [p]: { size: 5000, mtimeMs: ago(900) } });
  const files = {
    ...mk('C:\\Windows\\a.bin'), ...mk('C:\\Program Files\\a.bin'), ...mk('C:\\Program Files (x86)\\a.bin'), ...mk('C:\\ProgramData\\a.bin'),
    ...mk('C:\\$Recycle.Bin\\a.bin'), ...mk('C:\\System Volume Information\\a.bin'), ...mk('C:\\data\\.pc-care-quarantine\\a.bin'),
    ...mk('C:\\data\\proj\\.git\\a.bin'), ...mk(`${HOMES.win32}\\AppData\\Local\\a.bin`), ...mk(`${HOMES.win32}\\.pc-care\\quarantine\\a.bin`),
    ...mk('C:\\Recovery\\a.bin'), ...mk('C:\\data\\ok\\a.bin'),
  };
  const opened = [];
  const { ctx } = mkMem('win32', { files, scope: ['C:\\'], env: { SystemRoot: 'C:\\Windows' }, wrap: recordOpened(opened) });
  const tree = await getTree(ctx, 1000);
  assert.deepEqual(tree.files.map((f) => f.path), ['C:\\data\\ok\\a.bin']);
  for (const bad of ['windows', 'program files', 'program files (x86)', 'programdata', '$recycle.bin', 'system volume information', '.pc-care-quarantine', '.git', 'appdata', '.pc-care', 'recovery']) {
    assert.ok(!opened.some((p) => p.toLowerCase().split(/[\\/]/).includes(bad)), `${bad} was opened`);
  }
});

test('shared walk: POSIX system folders are skipped unless a scope entry lies inside them', async () => {
  const mk = (p) => ({ [p]: { size: 5000, mtimeMs: ago(900) } });
  const files = { ...mk('/proc/a.bin'), ...mk('/sys/a.bin'), ...mk('/dev/a.bin'), ...mk('/run/a.bin'), ...mk('/snap/a.bin'), ...mk('/mnt/data/a.bin'), ...mk('/media/u/a.bin'), ...mk('/usr/a.bin'), ...mk('/home/alice/docs/a.bin'), ...mk('/home/alice/.cache/a.bin') };
  const whole = await getTree(mkMem('linux', { files, scope: ['/'] }).ctx, 1000);
  assert.deepEqual(whole.files.map((f) => f.path), ['/home/alice/docs/a.bin']);
  const inside = await getTree(mkMem('linux', { files, scope: ['/mnt/data', '/media'] }).ctx, 1000);
  assert.deepEqual(inside.files.map((f) => f.path).sort(), ['/media/u/a.bin', '/mnt/data/a.bin']);
  const mac = { ...mk('/Volumes/Ext/a.bin'), ...mk('/Users/alice/Library/a.bin'), ...mk('/Users/alice/docs/a.bin'), ...mk('/System/a.bin') };
  const m = await getTree(mkMem('darwin', { files: mac, scope: ['/'] }).ctx, 1000);
  assert.deepEqual(m.files.map((f) => f.path), ['/Users/alice/docs/a.bin']);
  const ext = await getTree(mkMem('darwin', { files: mac, scope: ['/Volumes/Ext'] }).ctx, 1000);
  assert.deepEqual(ext.files.map((f) => f.path), ['/Volumes/Ext/a.bin']);
});

test('shared walk: overlapping scope entries are walked once, links are not followed, and an expired budget says partial', async () => {
  const files = { '/data/a/x.bin': { size: 5000, mtimeMs: ago(900) } };
  const opened = [];
  const { ctx } = mkMem('linux', { files, scope: ['/data', '/data/a', '/data'], fsOpts: { links: ['/data/link'] }, wrap: recordOpened(opened) });
  const tree = await getTree(ctx, 1000);
  assert.equal(opened.filter((p) => p === '/data').length, 1);
  assert.deepEqual(tree.files.map((f) => f.path), ['/data/a/x.bin']);
  assert.equal(tree.partial, false);
  const slow = mkMem('linux', { files, scope: ['/data'] });
  slow.ctx.budgetMs = 1;
  slow.ctx.scanStartedAt = 0;
  slow.ctx.clock = () => 1e9;
  assert.equal((await getTree(slow.ctx, 1000)).partial, true);
});

// ---------------------------------------------------------------- docker

const DF = [
  '{"Active":"1","Reclaimable":"1.2GB (60%)","Size":"2GB","TotalCount":"4","Type":"Images"}',
  '{"Active":"0","Reclaimable":"0B","Size":"0B","TotalCount":"0","Type":"Containers"}',
  '{"Active":"2","Reclaimable":"500MB (100%)","Size":"500MB","TotalCount":"2","Type":"Local Volumes"}',
  '{"Active":"0","Reclaimable":"350.5MB","Size":"350.5MB","TotalCount":"9","Type":"Build Cache"}',
].join('\n');

const CTX_KEY = 'docker context inspect --format {{.Endpoints.docker.Host}}';
const LOCAL = { stdout: 'unix:///var/run/docker.sock\n' };

function dockerCtx(platform, handlers) {
  const exec = fakeExec((cmd, args) => {
    const key = [cmd, ...args].join(' ');
    if (key in handlers) return typeof handlers[key] === 'function' ? handlers[key]() : handlers[key];
    if (key === CTX_KEY) return LOCAL; // the usual case: the engine is this machine's own
    throw new Error(`unexpected ${key}`);
  });
  const ctx = { platform, home: HOMES[platform], env: { SystemDrive: 'C:' }, now: NOW, exec, fs: memFs({}, { platform }), isAdmin: false, scope: [platform === 'win32' ? 'C:\\' : '/'], log: () => {} };
  return { ctx, exec };
}
const DF_KEY = 'docker system df --format {{json .}}';
const INFO_KEY = 'docker info --format {{.DockerRootDir}}';

test('docker (Linux): reclaimable images and build cache are two irreversible native-clean findings with their commands verbatim', async () => {
  const { ctx, exec } = dockerCtx('linux', { [DF_KEY]: { stdout: DF }, [INFO_KEY]: { stdout: '/var/lib/docker\n' } });
  const found = await scanDocker(ctx);
  assert.equal(found.length, 2);
  const [img, cache] = found;
  for (const f of found) {
    assert.deepEqual(validate(f), []);
    assert.equal(f.kind, 'docker');
    assert.equal(f.tier, 'check');
    assert.deepEqual(f.paths, []);
    assert.equal(f.actions.length, 1);
    assert.equal(f.actions[0].type, 'native-clean');
    assert.equal(f.actions[0].reversible, false);
    assert.equal(f.actions[0].timeoutMs, 600000);
    assert.equal(f.evidence.location, '/var/lib/docker');
  }
  assert.deepEqual(img.actions[0].command, ['docker', 'image', 'prune', '-a', '-f']);
  assert.deepEqual(cache.actions[0].command, ['docker', 'builder', 'prune', '-f']);
  assert.equal(img.sizeBytes, 1.2e9);
  assert.equal(cache.sizeBytes, 350.5e6);
  assert.ok(img.reasons.some((r) => /built yourself/i.test(r) && /nowhere else/i.test(r)), 'says locally built images go too');
  assert.ok(cache.reasons.every((r) => !/nowhere else/i.test(r)));
  // volumes and containers are never offered; only the two read-only commands ran
  assert.deepEqual(exec.calls.map((c) => c.key), [CTX_KEY, INFO_KEY, DF_KEY]);
  // act can run it by naming its id, and a tier pick does not take an irreversible action
  const byId = new Map(found.map((f) => [f.id, f]));
  assert.equal(evaluateSelection(img, img.id, byId).allowed, true);
  assert.equal(evaluateSelection(img, 'tier:check', byId).allowed, false);
});

test('docker (Windows and macOS): Docker Desktop keeps one disk file, so no bytes are claimed and the estimate is in the reasons', async () => {
  for (const platform of ['win32', 'darwin']) {
    const { ctx } = dockerCtx(platform, { [DF_KEY]: { stdout: DF } });
    const found = await scanDocker(ctx);
    assert.equal(found.length, 2, platform);
    for (const f of found) {
      assert.equal(f.sizeBytes, 0, platform);
      assert.ok(f.reasons.some((r) => /virtual disk file/i.test(r)), platform);
      assert.equal(f.evidence.location, platform === 'win32' ? 'C:\\' : '/');
    }
    assert.match(found[0].reasons[0], /1\.2GB/);
  }
});

test('docker: absent, stopped, timing out, throwing or printing junk gives no findings and no error', async () => {
  const cases = [
    { error: 'ENOENT', code: -1, stderr: 'not found' },
    { code: 1, stderr: 'Cannot connect to the Docker daemon at unix:///var/run/docker.sock' },
    { timedOut: true, code: -1 },
    { stdout: DF, truncated: true },
    { stdout: 'Cannot connect' },
    { stdout: '{"Type":"Images"' },
    { stdout: '[1,2,3]' },
    { stdout: '' },
    { stdout: '{"Type":"Images","Reclaimable":"1GB"}\nnot json' },
    { stdout: '{"Type":"Images","Reclaimable":"nonsense"}' },
  ];
  for (const platform of ['win32', 'darwin', 'linux']) {
    for (const r of cases) {
      assert.deepEqual(await scanDocker(dockerCtx(platform, { [DF_KEY]: r }).ctx), [], `${platform} ${JSON.stringify(r).slice(0, 50)}`);
    }
    assert.deepEqual(await scanDocker(dockerCtx(platform, { [DF_KEY]: () => { throw new Error('spawn failed'); } }).ctx), []);
    assert.deepEqual(await scanDocker(dockerCtx(platform, {}).ctx), []); // an unexpected call is a thrown error in the fake
  }
});

test('docker: nothing reclaimable gives no finding; the data root falls back to the system volume when it cannot be read', async () => {
  const none = '{"Reclaimable":"0B","Type":"Images"}\n{"Reclaimable":"0B (0%)","Type":"Build Cache"}';
  assert.deepEqual(await scanDocker(dockerCtx('linux', { [DF_KEY]: { stdout: none }, [INFO_KEY]: { stdout: '/x' } }).ctx), []);
  const one = '{"Reclaimable":"10MB","Type":"Images"}';
  for (const info of [{ code: 1, stderr: 'no' }, { stdout: 'relative/dir' }, { stdout: '/a\u0007b' }, { stdout: '' }]) {
    const [f] = await scanDocker(dockerCtx('linux', { [DF_KEY]: { stdout: one }, [INFO_KEY]: info }).ctx);
    assert.equal(f.evidence.location, '/', JSON.stringify(info));
  }
});

test('docker: sizes parse as Docker prints them (decimal units, optional percentage)', () => {
  assert.equal(parseSize('1.2GB (60%)'), 1.2e9);
  assert.equal(parseSize('0B'), 0);
  assert.equal(parseSize('12.5kB'), 12500);
  assert.equal(parseSize('3MiB'), 3 * MB);
  assert.equal(parseSize('350.5MB'), 350.5e6);
  assert.equal(parseSize('lots'), null);
  assert.equal(parseSize(undefined), null);
  assert.equal(parseSize('12 parsecs'), null);
});

// ================================================================ fix round 1 (rulings R-b to R-h)

const { scanCaches } = require('../lib/scan/disk/caches');

const BIG = (days = 900) => ({ size: 5000, mtimeMs: ago(days) });
const bigs = (...ps) => Object.fromEntries(ps.map((p) => [p, BIG()]));
const treeFiles = async (ctx) => (await getTree(ctx, 1000)).files.map((f) => f.path).sort();
const registryExec = (rows) => fakeExec((cmd, args, opts) => {
  if (cmd === 'powershell.exe' && String(opts.input).includes('Uninstall')) return { stdout: JSON.stringify({ rows, errors: 0, missing: 0 }) };
  throw new Error('unexpected call');
});
const regRow = (o) => ({ key: 'K', name: 'X', publisher: null, version: '1.0', installLocation: null, installDate: null, systemComponent: null, parentKeyName: null, releaseType: null, ...o });

// A project on the in-memory fs: sources, an optional lockfile and a node_modules, all `days` old.
function memProject(root, { lockfile = 'package-lock.json', nm = true, days = 500 } = {}) {
  const old = { size: 10, mtimeMs: ago(days) };
  const f = { [`${root}\\package.json`]: old, [`${root}\\src\\a.js`]: old };
  if (lockfile) f[`${root}\\${lockfile}`] = old;
  if (nm) f[`${root}\\node_modules\\dep\\i.js`] = { size: 100, mtimeMs: ago(days) };
  return f;
}
const PCC = 'D:\\pcc-fake';
const runBuild = (files, o = {}) => scanBuildOutput(mkMem('win32', { files, scope: [PCC], ...o }).ctx);
const rootsOf = (found) => found.map((f) => f.evidence.project).sort();

// ---------------------------------------------------------------- R-b: one copy never goes twice

const CACHE_ENTRY = { id: 'test-pkg-cache', platforms: ['win32', 'darwin', 'linux'], category: 'package cache', title: 'Test package cache', tier: 'safe', paths: ['~/pkgcache'], reason: 'Downloaded again when needed.' };

for (const newest of ['downloads', 'cache']) {
  test(`R-b (C2): a file in Downloads or in a cache folder takes no part in duplicates: for no content are all copies offered (newest copy in ${newest})`, async (t) => {
    const { home, ctx } = tmpWorld(t);
    const dl = bigFile(path.join(home, 'Downloads', 'setup-pack.zip'), 3000);
    const cache = bigFile(path.join(home, 'pkgcache', 'x', 'setup-pack.zip'), 3000);
    const dev = bigFile(path.join(home, 'dev', 'copy', 'setup-pack.zip'), 3000);
    const dev2 = bigFile(path.join(home, 'dev', 'copy2', 'setup-pack.zip'), 3000);
    setOld(dl, newest === 'downloads' ? 150 : 400);
    setOld(cache, newest === 'cache' ? 150 : 400);
    setOld(dev, 300);
    setOld(dev2, 200);
    // a stale project whose gitignored dist holds another copy: build output is offered whole, so it takes no part
    const proj = path.join(home, 'dev', 'stale');
    put(path.join(proj, 'package.json'), '{}');
    put(path.join(proj, '.gitignore'), 'dist/\n');
    const built = bigFile(path.join(proj, 'dist', 'setup-pack.zip'), 3000);
    ageTree(proj, 400);
    const long = Date.now() - 900 * DAY;
    ctx.fs = withStats(fs, (p) => (p.startsWith(home) ? { birthtimeMs: long } : null));
    const entries = [CACHE_ENTRY];
    const found = [
      ...(await scanDownloads(ctx)),
      ...(await scanBuildOutput(ctx)),
      ...(await scanCaches(ctx, { entries })),
      ...(await scanDuplicates(ctx, { minBytes: 1000, entries })),
      ...(await scanLargeFiles(ctx, { minBytes: 1000, entries })),
    ];
    const offered = found.flatMap((f) => f.paths);
    const covers = (p) => offered.some((o) => p === o || p.startsWith(o + path.sep));
    assert.ok(offered.some((p) => p === dl), 'the old installer is offered by the downloads scanner');
    assert.ok(offered.some((p) => p === cache || p === path.join(home, 'pkgcache')), 'the cache folder is offered by the cache scanner');
    assert.ok(offered.includes(path.join(proj, 'dist')), 'the build output is offered by the build scanner');
    assert.ok(![dl, cache, built, dev, dev2].every(covers), 'every copy of one file was offered');
    // the two copies outside both places are still a duplicate pair of their own (the older one is listed)
    const dups = found.filter((f) => f.kind === 'duplicate');
    assert.equal(dups.length, 1);
    assert.deepEqual(dups[0].paths, [dev]);
    assert.ok(dups[0].reasons[0].includes(dev2));
    assert.ok(!dups[0].paths.includes(dl) && !dups[0].paths.includes(cache));
  });
}

test('R-b: a lone copy next to a file another scanner offers is neither a duplicate nor a large old file', async (t) => {
  const { home, ctx } = tmpWorld(t);
  const dl = bigFile(path.join(home, 'Downloads', 'big-image.iso'), 3000);
  const dev = bigFile(path.join(home, 'dev', 'big-image.iso'), 3000);
  setOld(dl, 150);
  setOld(dev, 900); // old enough to be a large old file if nothing held it back
  const long = Date.now() - 900 * DAY;
  ctx.fs = withStats(fs, (p) => (p.startsWith(home) ? { birthtimeMs: long } : null));
  assert.deepEqual((await scanDownloads(ctx)).map((f) => f.paths[0]), [dl]);
  assert.deepEqual(await scanDuplicates(ctx, { minBytes: 1000 }), []);
  assert.deepEqual(await scanLargeFiles(ctx, { minBytes: 1000 }), []);
});

test('R-b: a folder a cache entry covers is left out of large files too', async (t) => {
  const { home, ctx } = tmpWorld(t);
  const inCache = bigFile(path.join(home, 'pkgcache', 'x', 'big.bin'), 3000);
  const solo = bigFile(path.join(home, 'dev', 'solo.bin'), 4000);
  const long = Date.now() - 900 * DAY;
  ctx.fs = withStats(fs, (p) => (p.startsWith(home) ? { mtimeMs: long, birthtimeMs: long } : null));
  assert.deepEqual((await scanLargeFiles(ctx, { minBytes: 1000, entries: [CACHE_ENTRY] })).map((f) => f.paths[0]), [solo]);
  assert.ok(fs.existsSync(inCache));
});

// ---------------------------------------------------------------- R-c: large files

test('R-c (C3): a file with several names is never offered as a large file', async (t) => {
  const { home, ctx } = tmpWorld(t);
  const a = bigFile(path.join(home, 'dev', 'a.bin'), 3000);
  try {
    fs.linkSync(a, path.join(home, 'dev', 'a-link.bin'));
  } catch {
    t.skip('cannot create hard links here');
    return;
  }
  const solo = bigFile(path.join(home, 'dev', 'solo.bin'), 4000);
  const long = Date.now() - 900 * DAY;
  ctx.fs = withStats(fs, (p) => (p.startsWith(home) ? { mtimeMs: long, birthtimeMs: long } : null));
  assert.deepEqual((await scanLargeFiles(ctx, { minBytes: 1000 })).map((f) => f.paths[0]), [solo]);
});

test('R-c (C3): same-size files that could not be compared (unreadable, or hashing cut short) are left out of large files, and the result says partial', async (t) => {
  const long = Date.now() - 900 * DAY;
  const aged = (home) => withStats(fs, (p) => (p.startsWith(home) ? { mtimeMs: long, birthtimeMs: long } : null));
  // a read error
  const w = tmpWorld(t);
  bigFile(path.join(w.home, 'dev', 'x.bin'), 3000);
  const y = bigFile(path.join(w.home, 'dev', 'y.bin'), 3000);
  const solo = bigFile(path.join(w.home, 'dev', 'solo.bin'), 4000);
  w.ctx.fs = aged(w.home);
  const open = w.ctx.fs.promises.open;
  w.ctx.fs.promises.open = async (p, ...r) => {
    if (p === y) throw Object.assign(new Error('EACCES'), { code: 'EACCES' });
    return open(p, ...r);
  };
  const found = await scanLargeFiles(w.ctx, { minBytes: 1000 });
  assert.deepEqual(found.map((f) => f.paths[0]), [solo]);
  assert.equal(found[0].partial, true);
  // the time budget ends during hashing
  const b = tmpWorld(t);
  bigFile(path.join(b.home, 'dev', 'x.bin'), 5 * MB, { header: 'h' });
  bigFile(path.join(b.home, 'dev', 'y.bin'), 5 * MB, { header: 'h' });
  const solo2 = bigFile(path.join(b.home, 'dev', 'solo.bin'), 6 * MB, { header: 's' });
  b.ctx.fs = aged(b.home);
  let reads = 0;
  const open2 = b.ctx.fs.promises.open;
  b.ctx.fs.promises.open = async (p, ...r) => {
    const fh = await open2(p, ...r);
    const read = fh.read.bind(fh);
    fh.read = async (...args) => { reads++; return read(...args); };
    return fh;
  };
  b.ctx.budgetMs = 1;
  b.ctx.scanStartedAt = 0;
  b.ctx.clock = () => (reads >= 1 ? 1e9 : 0);
  const cut = await scanLargeFiles(b.ctx, { minBytes: 1 * MB });
  assert.deepEqual(cut.map((f) => f.paths[0]), [solo2]);
  assert.equal(cut[0].partial, true);
});

// ---------------------------------------------------------------- R-f: what the shared walk never enters

test('R-f (I3): the walk skips games, apps, VM and repository folders, Windows.old, disk images, databases and application folders (Windows)', async () => {
  const files = {
    ...bigs('D:\\SteamLibrary\\steamapps\\common\\G\\data.pak', 'D:\\Games\\Steam\\steamapps\\common\\H\\x.pak', 'C:\\XboxGames\\X\\a.bin', 'C:\\Windows.old\\a.bin', 'C:\\$WinREAgent\\a.bin',
      'C:\\MSOCache\\a.bin', 'C:\\$WINDOWS.~BT\\a.bin', 'D:\\Docs\\$WINDOWS.~BT\\a.bin', 'D:\\Epic Games\\F\\a.bin', 'D:\\GOG Games\\G\\a.bin', 'D:\\Riot Games\\R\\a.bin', 'D:\\Docs\\Windows.old\\a.bin'),
    ...bigs(...['a.vmdk', 'a.vdi', 'a.vhd', 'a.vhdx', 'a.qcow2', 'Docker.raw', 'a.hdd', 'a.avhdx', 'a.ost', 'a.pst', 'a.mdf', 'a.ldf', 'a.ibd', 'a.sqlite', 'a.db', 'B.VMDK'].map((n) => `D:\\x\\${n}`)),
    ...bigs('D:\\Tools\\App\\app.exe', 'D:\\Tools\\App\\data\\big.pak', 'D:\\Tools\\Lib\\x.dll', 'D:\\Tools\\Lib\\y.bin', 'D:\\Tools\\Sub\\sub.so', 'D:\\Tools\\Sub\\z.bin', 'D:\\Tools\\Mac\\m.dylib', 'D:\\Tools\\Mac\\n.bin'),
    ...bigs('D:\\x\\keep.bin', 'D:\\data\\ok\\a.bin', 'D:\\data\\ok\\sub\\b.iso'),
  };
  const { ctx } = mkMem('win32', { files, scope: ['C:\\', 'D:\\'] });
  // data\big.pak is a folder below the binary, not beside it: walked (only direct neighbours belong to it)
  assert.deepEqual(await treeFiles(ctx), ['D:\\Tools\\App\\data\\big.pak', 'D:\\data\\ok\\a.bin', 'D:\\data\\ok\\sub\\b.iso', 'D:\\x\\keep.bin']);
});

test('R-f (I3): the walk skips bundles, repositories, ~/Applications and dot folders under the home folder (macOS)', async () => {
  const files = {
    ...bigs('/Applications/Foo.app/Contents/a.bin', '/Applications/Utilities/a.bin', '/Applications/Xcode.app/Contents/Developer/a.bin', '/Users/alice/Applications/X/a.bin', '/Users/alice/Pictures/Lib.photoslibrary/a.bin',
      '/Users/alice/Pictures/Old.photolibrary/a.bin', '/Users/alice/Music/Lib.musiclibrary/a.bin', '/Users/alice/Movies/Lib.tvlibrary/a.bin', '/Users/alice/Movies/p.fcpbundle/a.bin',
      '/Users/alice/Music/s.logicx/a.bin', '/Users/alice/proj/x.bundle/a.bin', '/Users/alice/proj/y.framework/a.bin', '/Users/alice/Foo.app/Contents/b.bin',
      '/Users/alice/.steam/a.bin', '/Users/alice/.var/app/a.bin', '/Users/alice/snap/a.bin'),
    ...bigs('/Users/alice/src/repo.git/HEAD', '/Users/alice/src/repo.git/objects/pack/p.pack', '/Users/alice/src/repo.git/refs/heads/main'), // a bare repository
    ...bigs('/Users/alice/src/wc/.svn/pristine/a.bin', '/Users/alice/src/wc/.hg/store/a.bin', '/Users/alice/src/wc/.bzr/a.bin'),
    ...bigs('/Users/alice/docs/ok.bin', '/Users/alice/docs/objects/keep.bin'),
  };
  const { ctx } = mkMem('darwin', { files, scope: ['/'] });
  assert.deepEqual(await treeFiles(ctx), ['/Users/alice/docs/objects/keep.bin', '/Users/alice/docs/ok.bin']);
});

test('R-f (I3): on Linux the walk skips /nix, /srv, /var, /opt and ~/snap, unless a scope entry lies inside', async () => {
  const files = { ...bigs('/nix/store/a.bin', '/srv/db/a.bin', '/var/data/a.bin', '/opt/x/a.bin', '/home/alice/.steam/x/a.bin', '/home/alice/snap/x/a.bin', '/home/alice/.var/app/x/a.bin'), ...bigs('/home/alice/ok.bin') };
  assert.deepEqual(await treeFiles(mkMem('linux', { files, scope: ['/'] }).ctx), ['/home/alice/ok.bin']);
  assert.deepEqual(await treeFiles(mkMem('linux', { files, scope: ['/srv/db'] }).ctx), ['/srv/db/a.bin']);
});

test('R-f (I3): the install folder of every installed program is never walked', async () => {
  const files = { ...bigs('D:\\Apps\\Baz Notes\\data.bin', 'D:\\Apps\\Baz Notes\\sub\\b.bin', 'D:\\Apps\\other\\b.bin') };
  const { ctx } = mkMem('win32', { files, scope: ['D:\\'] });
  ctx.exec = registryExec([regRow({ name: 'Baz Notes', installLocation: 'D:\\Apps\\Baz Notes' })]);
  assert.deepEqual(await treeFiles(ctx), ['D:\\Apps\\other\\b.bin']);
});

test('R-f (I3): disk images and databases are never duplicates or large-file findings, whatever the walk does', async (t) => {
  const { home, ctx } = tmpWorld(t);
  const long = Date.now() - 900 * DAY;
  const a = bigFile(path.join(home, 'dev', 'a.vmdk'), 3000);
  bigFile(path.join(home, 'dev', 'b.vmdk'), 3000);
  const c = bigFile(path.join(home, 'dev', 'c.sqlite'), 3000);
  bigFile(path.join(home, 'dev', 'd.sqlite'), 3000);
  ctx.fs = withStats(fs, (p) => (p.startsWith(home) ? { mtimeMs: long, birthtimeMs: long } : null));
  assert.deepEqual(await scanDuplicates(ctx, { minBytes: 1000 }), []);
  assert.deepEqual(await scanLargeFiles(ctx, { minBytes: 1000 }), []);
  assert.ok(a && c);
});

// ---------------------------------------------------------------- R-g: build output only when the project is idle and the output is plainly rebuildable

test('R-g (I4): node_modules needs a lockfile in the project, or in a parent up to the repository root', async () => {
  assert.deepEqual(await runBuild(memProject(`${PCC}\\nolock`, { lockfile: null })), []);
  for (const name of ['package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lock', 'bun.lockb']) {
    assert.equal((await runBuild(memProject(`${PCC}\\p`, { lockfile: name }))).length, 1, name);
  }
  const old = { size: 10, mtimeMs: ago(500) };
  const mono = { ...memProject(`${PCC}\\mono\\pkg`, { lockfile: null }), [`${PCC}\\mono\\yarn.lock`]: old, [`${PCC}\\mono\\.git\\HEAD`]: old };
  assert.deepEqual(rootsOf(await runBuild(mono)), [`${PCC}\\mono\\pkg`]);
  const loose = { ...memProject(`${PCC}\\loose\\pkg`, { lockfile: null }), [`${PCC}\\loose\\yarn.lock`]: old }; // no repository root: only the project itself counts
  assert.deepEqual(await runBuild(loose), []);
});

test('R-g (I4): nothing under resources/app, in a dot folder under the home folder, or in an install folder', async () => {
  assert.deepEqual(await runBuild(memProject(`${PCC}\\apps\\Foo\\resources\\app`)), []);
  assert.equal((await runBuild(memProject(`${PCC}\\apps\\Foo\\app`))).length, 1);
  // a dot folder directly under home (a scope entry may lie inside: the walk itself starts there)
  const posix = (files) => Object.fromEntries(Object.entries(files).map(([k, v]) => [k.replace(/\\/g, '/'), v]));
  assert.deepEqual(await scanBuildOutput(mkMem('linux', { files: posix(memProject('/home/alice/.vscode/extensions/ext')), scope: ['/home/alice/.vscode/extensions'] }).ctx), []);
  assert.equal((await scanBuildOutput(mkMem('linux', { files: posix(memProject('/home/alice/dev/p')), scope: ['/home/alice/dev'] }).ctx)).length, 1);
  // the install folder of an installed program
  const inst = mkMem('win32', { files: memProject(`${PCC}\\Apps\\Baz`), scope: [`${PCC}\\Apps\\Baz`] });
  inst.ctx.exec = registryExec([regRow({ name: 'Baz', installLocation: `${PCC}\\Apps\\Baz` })]);
  assert.deepEqual(await scanBuildOutput(inst.ctx), []);
  assert.equal((await scanBuildOutput(mkMem('win32', { files: memProject(`${PCC}\\Apps\\Baz`), scope: [`${PCC}\\Apps\\Baz`] }).ctx)).length, 1);
});

test('R-g (I4): a project built recently is in use: the output folder\'s own time, or the newest file in it, counts as activity', async () => {
  const p = `${PCC}\\built`;
  const base = () => memProject(p);
  assert.equal((await runBuild(base(), { fsOpts: { dirMtimes: { [p]: ago(500) } } })).length, 1); // control: all old
  const folderTime = await runBuild(base(), { fsOpts: { dirMtimes: { [p]: ago(500), [`${p}\\node_modules`]: ago(1) } } });
  assert.deepEqual(folderTime, []);
  const newFile = { ...base(), [`${p}\\node_modules\\dep\\fresh.js`]: { size: 5, mtimeMs: ago(2) } };
  const times = { [p]: ago(500), [`${p}\\node_modules`]: ago(500), [`${p}\\node_modules\\dep`]: ago(500) };
  assert.deepEqual(await runBuild(newFile, { fsOpts: { dirMtimes: times } }), []);
});

test('R-g (I4): nested projects share the newest activity of the whole nest (a sibling package changed yesterday)', async () => {
  const root = `${PCC}\\mono`;
  const fresh = { size: 5, mtimeMs: ago(1) };
  const files = { ...memProject(root), ...memProject(`${root}\\pkgA`), ...memProject(`${root}\\pkgB`), [`${root}\\pkgB\\src\\new.js`]: fresh };
  const times = { [root]: ago(500), [`${root}\\pkgA`]: ago(500), [`${root}\\pkgB`]: ago(500) };
  assert.deepEqual(await runBuild(files, { fsOpts: { dirMtimes: times } }), []);
  // control: with nothing recent, the whole nest is offered
  const idle = { ...memProject(root), ...memProject(`${root}\\pkgA`), ...memProject(`${root}\\pkgB`) };
  assert.deepEqual(rootsOf(await runBuild(idle, { fsOpts: { dirMtimes: times } })), [root, `${root}\\pkgA`, `${root}\\pkgB`].sort());
});

test('R-g/R-h: a change three levels down reaches the outermost project (every enclosing project hears of it)', async () => {
  const root = `${PCC}\\top`;
  const mid = `${root}\\mid`;
  const leaf = `${mid}\\leaf`;
  const files = { ...memProject(root), ...memProject(mid, { nm: false }), ...memProject(leaf, { nm: false }), [`${leaf}\\src\\new.js`]: { size: 5, mtimeMs: ago(1) } };
  const times = { [root]: ago(500), [mid]: ago(500), [leaf]: ago(500) };
  assert.deepEqual(await runBuild(files, { fsOpts: { dirMtimes: times } }), []);
});

test('R-h: a project whose walk is cut short by the time budget is never offered, whichever check ends it', async () => {
  const p = `${PCC}\\p`;
  const run = async (expireAfter) => {
    const { ctx } = mkMem('win32', { files: memProject(p), scope: [p] });
    let calls = 0;
    ctx.budgetMs = 1;
    ctx.scanStartedAt = 0;
    ctx.clock = () => (++calls > expireAfter ? 1e9 : 0);
    return { found: await scanBuildOutput(ctx), tree: await getTree(ctx) };
  };
  assert.equal((await run(1e9)).found.length, 1); // control: the budget never ends
  const atTop = await run(2); // ends before the project's src folder is read (the loop's own check)
  assert.deepEqual(atTop.found, []);
  assert.equal(atTop.tree.partial, true);
  assert.deepEqual(atTop.tree.projects.map((x) => x.incomplete), [true]);
  const inWalk = await run(3); // ends inside the walk of src
  assert.deepEqual(inWalk.found, []);
  assert.equal(inWalk.tree.partial, true);
  assert.deepEqual(inWalk.tree.projects.map((x) => x.incomplete), [true]);
});

test('R-h: a build-output folder act would refuse (inside Program Files) is never offered', async () => {
  const pf = 'C:\\Program Files\\MyDev';
  const files = memProject(`${pf}\\proj`);
  const { ctx } = mkMem('win32', { files, scope: [pf] });
  assert.deepEqual(await scanBuildOutput(ctx), []);
  assert.equal((await getTree(ctx)).projects.length, 1, 'the project itself was found: only the guard keeps it out');
});

test('R-h: duplicates never list a copy with several names (nlink), and never count two names of one file as two files (inode), each on its own', async (t) => {
  const long = Date.now() - 900 * DAY;
  // nlink alone: two separate files, the older one reports another name elsewhere
  const n = tmpWorld(t);
  const old = bigFile(path.join(n.home, 'dev', 'old.bin'), 3000);
  const fresh = bigFile(path.join(n.home, 'dev', 'fresh.bin'), 3000);
  setOld(old, 30);
  setOld(fresh, 1);
  n.ctx.fs = withStats(fs, (p) => (p === old ? { nlink: 2 } : null));
  assert.deepEqual(await scanDuplicates(n.ctx, { minBytes: 1000 }), []);
  assert.ok(fs.existsSync(fresh));
  // inode alone: two names of one file, both claiming a single link
  const i = tmpWorld(t);
  const a = bigFile(path.join(i.home, 'dev', 'a.bin'), 3000);
  try {
    fs.linkSync(a, path.join(i.home, 'dev', 'b.bin'));
  } catch {
    t.skip('cannot create hard links here');
    return;
  }
  if (String(fs.lstatSync(a, { bigint: true }).ino) === '0') {
    t.skip('this file system reports no inode numbers');
    return;
  }
  i.ctx.fs = withStats(fs, (p) => (p.startsWith(i.home) ? { nlink: 1, mtimeMs: long } : null));
  assert.deepEqual(await scanDuplicates(i.ctx, { minBytes: 1000 }), []);
});

// ---------------------------------------------------------------- minors: docker

test('docker (minor): no findings unless the endpoint is a local socket or pipe', async () => {
  const handlers = (host) => ({ [CTX_KEY]: host, [DF_KEY]: { stdout: DF }, [INFO_KEY]: { stdout: '/var/lib/docker\n' } });
  assert.equal((await scanDocker(dockerCtx('linux', handlers(LOCAL)).ctx)).length, 2);
  assert.equal((await scanDocker(dockerCtx('win32', handlers({ stdout: 'npipe:////./pipe/dockerDesktopLinuxEngine\n' })).ctx)).length, 2);
  for (const host of [{ stdout: 'ssh://deploy@build-host\n' }, { stdout: 'tcp://10.0.0.5:2375\n' }, { stdout: 'tcp://127.0.0.1:2375\n' }, { stdout: '\n' }, { code: 1, stderr: 'unknown command' }, { stdout: 'unix://relative' }]) {
    const { ctx, exec } = dockerCtx('linux', handlers(host));
    assert.deepEqual(await scanDocker(ctx), [], JSON.stringify(host));
    assert.ok(!exec.calls.some((c) => c.key === DF_KEY), 'nothing is asked of a remote engine');
  }
  // DOCKER_HOST decides before any context is read
  for (const [value, expected] of [['tcp://10.0.0.5:2376', 0], ['ssh://u@h', 0], ['unix:///var/run/docker.sock', 2], ['npipe:////./pipe/docker_engine', 2]]) {
    const { ctx } = dockerCtx('linux', { [DF_KEY]: { stdout: DF }, [INFO_KEY]: { stdout: '/var/lib/docker\n' } });
    ctx.env = { DOCKER_HOST: value };
    assert.equal((await scanDocker(ctx)).length, expected, value);
  }
});

test('docker (minor): on Linux the build-cache figure is called an upper limit', async () => {
  const { ctx } = dockerCtx('linux', { [CTX_KEY]: LOCAL, [DF_KEY]: { stdout: DF }, [INFO_KEY]: { stdout: '/var/lib/docker\n' } });
  const [img, cache] = await scanDocker(ctx);
  assert.ok(cache.reasons.some((r) => /upper limit/i.test(r) && /not in use/i.test(r)));
  assert.ok(!img.reasons.some((r) => /upper limit/i.test(r)));
});

// ---------------------------------------------------------------- fix round 1: gaps found on verification

test('R-f: a binary at a drive root or in Downloads holds back only the files directly beside it, never what is below', async () => {
  const files = bigs('D:\\tool.exe', 'D:\\beside.bin', 'D:\\data\\a.bin', 'D:\\data\\deep\\b.iso',
    `${HOMES.win32}\\Downloads\\setup.exe`, `${HOMES.win32}\\Downloads\\beside.bin`, `${HOMES.win32}\\Downloads\\films\\c.bin`);
  const { ctx } = mkMem('win32', { files, scope: ['D:\\', HOMES.win32] });
  assert.deepEqual(await treeFiles(ctx), [`${HOMES.win32}\\Downloads\\films\\c.bin`, 'D:\\data\\a.bin', 'D:\\data\\deep\\b.iso']);
});

test('R-c (C3): a same-size file that changes while it is compared is left out of large files, and so is its twin', async (t) => {
  const { home, ctx } = tmpWorld(t);
  const x = bigFile(path.join(home, 'dev', 'x.bin'), 3000);
  const y = bigFile(path.join(home, 'dev', 'y.bin'), 3000);
  const other = bigFile(path.join(home, 'dev', 'other.bin'), 3000, { header: 'different' });
  const solo = bigFile(path.join(home, 'dev', 'solo.bin'), 4000);
  for (const p of [x, y, other, solo]) setOld(p, 900);
  const long = Date.now() - 900 * DAY;
  ctx.fs = withStats(fs, (p) => (p.startsWith(home) ? { birthtimeMs: long } : null));
  const open = ctx.fs.promises.open;
  ctx.fs.promises.open = async (p, ...r) => {
    if (p === y) setOld(y, 800); // still old enough to be a large old file, but no longer what was measured
    return open(p, ...r);
  };
  const found = await scanLargeFiles(ctx, { minBytes: 1000 });
  assert.deepEqual(found.map((f) => f.paths[0]), [solo]);
  assert.equal(found[0].partial, true);
});

test('R-g (I4): an output folder that cannot be measured completely cannot be shown to be idle: nothing of its nest is offered', async () => {
  const p = `${PCC}\\p`;
  const files = { ...memProject(p), [`${p}\\node_modules\\locked\\x.js`]: { size: 5, mtimeMs: ago(1) }, ...memProject(`${PCC}\\other`) };
  const times = { [p]: ago(500), [`${p}\\node_modules`]: ago(500), [`${p}\\node_modules\\dep`]: ago(500), [`${p}\\node_modules\\locked`]: ago(500) };
  const found = await runBuild(files, { fsOpts: { dirMtimes: times, denied: [`${p}\\node_modules\\locked`] } });
  assert.deepEqual(rootsOf(found), [`${PCC}\\other`]);
});

test('docker (minor): DOCKER_CONTEXT is confirmed as local too, whatever DOCKER_HOST says', async () => {
  const named = (name) => `docker context inspect ${name} --format {{.Endpoints.docker.Host}}`;
  const run = async (env, endpoint) => {
    const { ctx, exec } = dockerCtx('linux', { [CTX_KEY]: LOCAL, [named('prod')]: { stdout: endpoint }, [DF_KEY]: { stdout: DF }, [INFO_KEY]: { stdout: '/var/lib/docker\n' } });
    ctx.env = env;
    return { found: await scanDocker(ctx), keys: exec.calls.map((c) => c.key) };
  };
  for (const env of [{ DOCKER_CONTEXT: 'prod' }, { DOCKER_CONTEXT: 'prod', DOCKER_HOST: 'unix:///var/run/docker.sock' }]) {
    const remote = await run(env, 'ssh://deploy@build-host\n');
    assert.deepEqual(remote.found, [], JSON.stringify(env));
    assert.ok(!remote.keys.includes(DF_KEY));
    assert.equal((await run(env, 'unix:///run/user/1000/docker.sock\n')).found.length, 2);
  }
  // a name that could be read as an option is never passed to docker
  const odd = await run({ DOCKER_CONTEXT: '--help' }, '');
  assert.deepEqual(odd, { found: [], keys: [] });
});

// ================================================================ fix round 2 (rulings R2-a, R2-c to R2-f)

const { scanBuildOutputDetailed } = require('../lib/scan/disk/build-output');
const { scanDuplicatesDetailed } = require('../lib/scan/disk/duplicates');
const { scanLargeFilesDetailed } = require('../lib/scan/disk/large-files');
const { collectSizes } = require('../lib/scan/disk/common');

// Every file in the temp world looks created long ago; modified times are set with setOld / ageTree.
const oldBirth = (home) => withStats(fs, (p) => (p.startsWith(home) ? { birthtimeMs: Date.now() - 900 * DAY } : null));
const paths = (found) => found.map((f) => f.paths[0]).sort();
const offeredAll = (found) => found.flatMap((f) => f.paths);
const inside = (offered, p) => offered.some((o) => p === o || p.startsWith(o + path.sep));

test('R2-a (F1): a copy in a cache folder under a dot folder (never walked) keeps the other copy out of large files', async (t) => {
  const { home, ctx } = tmpWorld(t);
  const cached = bigFile(path.join(home, '.gradle', 'caches', 'm', 'lib.jar'), 5000);
  const other = bigFile(path.join(home, 'old', 'lib.jar'), 5000);
  const solo = bigFile(path.join(home, 'old', 'solo.bin'), 6000);
  for (const p of [cached, other, solo]) setOld(p, 900);
  ctx.fs = oldBirth(home);
  const caches = await scanCaches(ctx);
  assert.ok(inside(offeredAll(caches), cached), 'the cache folder is offered');
  const large = await scanLargeFiles(ctx, { minBytes: 1000 });
  assert.deepEqual(paths(large), [solo]);
});

test('R2-a (F1): a copy in offered build output keeps the source out of large files; a download beside a program counts too', async (t) => {
  const { home, ctx } = tmpWorld(t);
  const proj = path.join(home, 'dev', 'stale');
  put(path.join(proj, 'package.json'), '{}');
  put(path.join(proj, '.gitignore'), 'dist/\n');
  const built = bigFile(path.join(proj, 'dist', 'model.bin'), 5000);
  const source = bigFile(path.join(proj, 'public', 'model.bin'), 5000);
  ageTree(proj, 900);
  put(path.join(home, 'Downloads', 'setup.exe'), 'x'); // makes Downloads an application folder: the walk skips its files
  const dl = bigFile(path.join(home, 'Downloads', 'image.iso'), 7000);
  const dlTwin = bigFile(path.join(home, 'dev', 'keep', 'image.iso'), 7000);
  const solo = bigFile(path.join(home, 'dev', 'keep', 'solo.bin'), 6000);
  for (const p of [dl, dlTwin, solo]) setOld(p, 900);
  ctx.fs = oldBirth(home);
  const build = await scanBuildOutput(ctx);
  assert.ok(inside(offeredAll(build), built), 'the build output is offered');
  const downloads = await scanDownloads(ctx);
  assert.ok(inside(offeredAll(downloads), dl), 'the download is offered');
  const large = await scanLargeFiles(ctx, { minBytes: 1000 });
  assert.deepEqual(paths(large), [solo]);
  const all = offeredAll([...build, ...downloads, ...large, ...(await scanDuplicates(ctx, { minBytes: 1000 }))]);
  assert.ok(![built, source].every((p) => inside(all, p)));
  assert.ok(![dl, dlTwin].every((p) => inside(all, p)));
});

const R2_HOME = HOMES.win32;
const R2_OLD = { size: 5000, mtimeMs: ago(900) };
const R2_ENTRY = { ...CACHE_ENTRY, platforms: ['win32'] };

// an unreadable part of an offered folder does not hold candidates back (R2-a2): the user cannot read it, so it is not
// a copy they rely on; the finding and the result say what could not be ruled out
const UNREAD = /could not be read.*copy there cannot be ruled out/i;
// a dot folder under home: the shared walk never enters it, so only the size check sees it
const DOT_ENTRY = { ...R2_ENTRY, paths: ['~/.pkgcache'] };
const locked = { denied: [`${R2_HOME}\\.pkgcache\\locked`] };
const cacheWorld = (extra = {}) => ({
  [`${R2_HOME}\\.pkgcache\\locked\\a.bin`]: { size: 1, mtimeMs: ago(900) },
  [`${R2_HOME}\\.pkgcache\\open\\twin.bin`]: { size: 7000, mtimeMs: ago(900) },
  'D:\\v\\old.bin': R2_OLD,
  'D:\\v\\twin.bin': { size: 7000, mtimeMs: ago(900) },
  ...extra,
});

test('R2-a2: an unreadable cache subfolder keeps the candidate, with an extra reason and a note; a size match in the readable part still drops it', async () => {
  const scope = ['D:\\', R2_HOME];
  const clean = await scanLargeFilesDetailed(mkMem('win32', { files: cacheWorld(), scope }).ctx, { minBytes: 1000, entries: [DOT_ENTRY] });
  assert.deepEqual(paths(clean.findings), ['D:\\v\\old.bin']);
  assert.equal(clean.partial, false);
  assert.deepEqual(clean.notes, []);
  assert.ok(!clean.findings[0].reasons.some((r) => UNREAD.test(r)));
  const { ctx, logs } = mkMem('win32', { files: cacheWorld(), scope, fsOpts: locked });
  const r = await scanLargeFilesDetailed(ctx, { minBytes: 1000, entries: [DOT_ENTRY] });
  assert.deepEqual(paths(r.findings), ['D:\\v\\old.bin']); // twin.bin has the size of a file in the readable part
  assert.equal(r.findings[0].reasons.filter((x) => UNREAD.test(x)).length, 1);
  assert.deepEqual(validate(r.findings[0]), []);
  assert.equal(r.partial, true);
  assert.ok(r.notes.some((n) => UNREAD.test(n)), r.notes.join('|'));
  assert.ok(logs.some((l) => UNREAD.test(l)));
  // a folder outside the scope, or one that needs admin rights we do not have, is not offered: nothing to say about it
  for (const o of [{ scope: ['D:\\'], entry: DOT_ENTRY }, { scope, entry: { ...DOT_ENTRY, needsAdmin: true } }]) {
    const w = mkMem('win32', { files: { ...cacheWorld(), 'D:\\v\\twin.bin': { size: 6000, mtimeMs: ago(900) } }, scope: o.scope, fsOpts: locked });
    const quiet = await scanLargeFilesDetailed(w.ctx, { minBytes: 1000, entries: [o.entry] });
    assert.ok(quiet.findings.length > 0);
    assert.ok(!quiet.findings.some((x) => x.reasons.some((t) => UNREAD.test(t))));
    assert.deepEqual(quiet.notes, []);
  }
  const elevated = mkMem('win32', { files: cacheWorld(), scope, fsOpts: locked });
  elevated.ctx.isAdmin = true;
  const [e] = await scanLargeFiles(elevated.ctx, { minBytes: 1000, entries: [{ ...DOT_ENTRY, needsAdmin: true }] });
  assert.ok(e.reasons.some((t) => UNREAD.test(t)));
});

test('R2-a2: a time budget that ends while the cache folders are measured still holds every candidate back', async () => {
  for (const fsOpts of [{}, locked]) {
    let listed = 0;
    const wrap = (base) => ({ ...base, promises: { ...base.promises, opendir: async (d, ...r) => { if (/pkgcache$/i.test(d)) listed++; return base.promises.opendir(d, ...r); } } });
    const { ctx } = mkMem('win32', { files: cacheWorld(), scope: ['D:\\', R2_HOME], fsOpts, wrap });
    Object.assign(ctx, { budgetMs: 1, scanStartedAt: 0, clock: () => (listed > 0 ? 1e9 : 0) }); // only the size walk lists it
    const r = await scanLargeFilesDetailed(ctx, { minBytes: 1000, entries: [DOT_ENTRY] });
    assert.equal((await getTree(ctx, 1000)).partial, false, 'the walk itself finished');
    assert.deepEqual(r.findings, []);
    assert.equal(r.partial, true);
    assert.ok(r.notes.some((n) => /held back.*time budget/i.test(n)), r.notes.join('|'));
  }
});

test('R2-a: a file inside a covered folder that needs admin rights is still not a large file; no candidates, no size walk', async () => {
  const files = { [`${R2_HOME}\\pkgcache\\a.bin`]: R2_OLD, 'D:\\v\\old.bin': { size: 6000, mtimeMs: ago(900) } };
  const admin = mkMem('win32', { files, scope: ['D:\\', R2_HOME] });
  assert.deepEqual(paths(await scanLargeFiles(admin.ctx, { minBytes: 1000, entries: [{ ...R2_ENTRY, needsAdmin: true }] })), ['D:\\v\\old.bin']);
  const opened = [];
  const none = mkMem('win32', { files: { [`${R2_HOME}\\pkgcache\\a.bin`]: R2_OLD }, scope: ['D:\\', R2_HOME], wrap: recordOpened(opened) });
  assert.deepEqual(await scanLargeFiles(none.ctx, { minBytes: 10000, entries: [R2_ENTRY] }), []);
  assert.equal(opened.filter((p) => /pkgcache/i.test(p)).length, 1, 'read once by the walk, not again to be measured');
});

test('R2-a: collectSizes gives the sizes of the files under a list of paths, and says when time ran out and what was unreadable', async () => {
  const files = { 'D:\\a\\x': 11, 'D:\\a\\sub\\y': 22, 'D:\\f': 33, 'D:\\b\\locked\\z': 44 };
  const run = async (list, fsOpts, over) => {
    const { ctx } = mkMem('win32', { files, fsOpts });
    if (over) Object.assign(ctx, { budgetMs: 1, scanStartedAt: 0, clock: () => 1e9 });
    const { sizes, ...rest } = await collectSizes(ctx, list);
    return { sizes: [...sizes].sort(), ...rest };
  };
  assert.deepEqual(await run(['D:\\a', 'D:\\f', 'D:\\gone']), { sizes: [11, 22, 33], complete: true, timedOut: false, unreadable: 0 });
  assert.deepEqual(await run(['D:\\b'], { denied: ['D:\\b\\locked'] }), { sizes: [], complete: false, timedOut: false, unreadable: 1 });
  assert.deepEqual(await run(['D:\\a'], {}, true), { sizes: [], complete: false, timedOut: true, unreadable: 0 });
  assert.deepEqual(await run(['D:\\f'], { lstatDenied: ['D:\\f'] }), { sizes: [], complete: false, timedOut: false, unreadable: 1 });
});

for (const platform of ['win32', 'darwin', 'linux']) {
  const root = platform === 'win32' ? 'D:\\w' : `${HOMES[platform]}/w`;
  const at = (rel) => (platform === 'win32' ? `${root}\\${rel.replace(/\//g, '\\')}` : `${root}/${rel}`);
  const world = (files, o = {}) => mkMem(platform, { files, scope: [root], ...o }).ctx;

  test(`R2-c (F3, ${platform}): bare repositories and game folders are never walked, whatever the case of their names`, async () => {
    const files = bigs(at('src/repo.git/HEAD'), at('src/repo.git/objects/pack/p.pack'), at('src/repo.git/refs/heads/main'),
      at('GOG Games/a.bin'), at('SteamLibrary/a.bin'), at('Epic Games/a.bin'), at('Riot Games/a.bin'), at('XboxGames/a.bin'), at('x/Foo.APP/a.bin'), at('keep/ok.bin'));
    assert.deepEqual(await treeFiles(world(files)), [at('keep/ok.bin')]);
  });

  test(`R2-c/R3-a (${platform}): Cargo.toml marks a project, names are matched as the platform compares them, and Resources/App is in use`, async () => {
    const old = { size: 10, mtimeMs: ago(500) };
    const files = {
      [at('rs/Cargo.toml')]: old, [at('rs/target/debug/a')]: old,
      [at('js/Package.json')]: old, [at('js/Yarn.lock')]: old, [at('js/Node_Modules/d/i.js')]: old,
      [at('plain/package.json')]: old, [at('plain/yarn.lock')]: old, [at('plain/node_modules/d/i.js')]: old,
      [at('app/Resources/App/package.json')]: old, [at('app/Resources/App/yarn.lock')]: old, [at('app/Resources/App/node_modules/d/i.js')]: old,
    };
    const dirMtimes = {};
    for (const d of ['rs', 'rs/target', 'rs/target/debug', 'js', 'js/Node_Modules', 'js/Node_Modules/d', 'plain', 'plain/node_modules', 'plain/node_modules/d']) dirMtimes[at(d)] = ago(500);
    const found = await scanBuildOutput(world(files, { fsOpts: { dirMtimes } }));
    assert.deepEqual(found.map((f) => f.evidence.project).sort(), platform === 'linux' ? [at('plain'), at('rs')] : [at('js'), at('plain'), at('rs')]);
  });
}

// R2-d: an output folder that is seen but not offered still says whether its nest is in use
function nest(extra) {
  const root = `${PCC}\\m`;
  const files = { ...memProject(root), ...memProject(`${root}\\pkgB`, { lockfile: null, nm: false }), ...extra(root) };
  const dirMtimes = {};
  for (const p of Object.keys(files)) {
    let d = p;
    while ((d = path.win32.dirname(d)).length > PCC.length) dirMtimes[d] = ago(500);
  }
  return { root, files, dirMtimes };
}

test('R2-d (F4): a node_modules without a lockfile, or beside no project file, still counts as activity of its nest', async () => {
  for (const rel of ['pkgB\\node_modules\\d\\i.js', 'tools\\node_modules\\d\\i.js']) {
    const idle = nest((root) => ({ [`${root}\\${rel}`]: { size: 5, mtimeMs: ago(900) } }));
    assert.deepEqual(rootsOf(await runBuild(idle.files, { fsOpts: { dirMtimes: idle.dirMtimes } })), [idle.root], rel);
    const fresh = nest((root) => ({ [`${root}\\${rel}`]: { size: 5, mtimeMs: ago(1) } }));
    assert.deepEqual(await runBuild(fresh.files, { fsOpts: { dirMtimes: fresh.dirMtimes } }), [], rel);
    // its own folder time alone counts too
    const touched = nest((root) => ({ [`${root}\\${rel}`]: { size: 5, mtimeMs: ago(900) } }));
    const folder = `${touched.root}\\${rel.split('\\').slice(0, 2).join('\\')}`;
    assert.deepEqual(await runBuild(touched.files, { fsOpts: { dirMtimes: { ...touched.dirMtimes, [folder]: ago(1) } } }), [], rel);
  }
});

test('R2-d: the output of an excluded project in the nest counts too, and one that cannot be measured blocks the nest', async () => {
  const electron = (days) => nest((root) => ({
    [`${root}\\resources\\app\\package.json`]: { size: 1, mtimeMs: ago(900) },
    [`${root}\\resources\\app\\yarn.lock`]: { size: 1, mtimeMs: ago(900) },
    [`${root}\\resources\\app\\node_modules\\d\\i.js`]: { size: 5, mtimeMs: ago(days) },
  }));
  const idle = electron(900);
  assert.deepEqual(rootsOf(await runBuild(idle.files, { fsOpts: { dirMtimes: idle.dirMtimes } })), [idle.root]);
  const fresh = electron(1);
  assert.deepEqual(await runBuild(fresh.files, { fsOpts: { dirMtimes: fresh.dirMtimes } }), []);
  const locked = nest((root) => ({ [`${root}\\pkgB\\node_modules\\locked\\i.js`]: { size: 5, mtimeMs: ago(900) } }));
  const r = await scanBuildOutputDetailed(mkMem('win32', { files: locked.files, scope: [PCC], fsOpts: { dirMtimes: locked.dirMtimes, denied: [`${locked.root}\\pkgB\\node_modules\\locked`] } }).ctx);
  assert.deepEqual(r.findings, []);
  assert.equal(r.partial, true);
  assert.ok(r.notes.some((n) => /could not be measured/.test(n)), r.notes.join('|'));
});

// R2-e: without the install folders nothing can be told apart from installed software
const failing = (answer) => fakeExec((cmd, args, opts) => {
  if (String(opts.input).includes('Uninstall')) return answer;
  throw new Error('not answered in this test');
});

test('R2-e (F5): when the registry query fails, build output, duplicates and large files offer nothing and say why', async () => {
  const files = { ...bigs('D:\\Apps\\Foo\\data\\big.pak', 'D:\\Apps\\Foo\\data\\big2.pak'), ...memProject('D:\\Apps\\Foo\\web') };
  for (const answer of [{ code: 1 }, { stdout: JSON.stringify({ rows: [], errors: 2, missing: 0 }) }]) {
    for (const scan of [scanBuildOutputDetailed, scanDuplicatesDetailed, scanLargeFilesDetailed]) {
      const { ctx, logs } = mkMem('win32', { files, scope: ['D:\\'] });
      ctx.exec = failing(answer);
      const r = await scan(ctx, { minBytes: 1000 });
      assert.deepEqual(r.findings, [], scan.name);
      assert.equal(r.partial, true);
      assert.ok(r.notes.some((n) => /registry/.test(n)), `${scan.name}: ${r.notes.join('|')}`);
      assert.ok(logs.some((l) => /registry/.test(l)));
    }
  }
  // the Store, services and running queries supply no install folder: their failure does not stop these scans
  assert.equal((await scanBuildOutput(mkMem('win32', { files, scope: ['D:\\'] }).ctx)).length, 1);
});

test('R2-e: a macOS applications folder that cannot be read stops them too', async () => {
  const files = { '/Users/alice/docs/old.bin': R2_OLD };
  const { ctx } = mkMem('darwin', { files, fsOpts: { denied: ['/Applications'] }, scope: ['/Users/alice'] });
  const r = await scanLargeFilesDetailed(ctx, { minBytes: 1000 });
  assert.deepEqual(r.findings, []);
  assert.ok(r.notes.some((n) => /applications/.test(n)));
  assert.equal((await scanLargeFiles(mkMem('darwin', { files, scope: ['/Users/alice'] }).ctx, { minBytes: 1000 })).length, 1);
});

// R2-f: what was not checked is said, also when there is nothing to show
test('R2-f (F6): a budget that ends while output is being measured is reported', async () => {
  const p = `${PCC}\\p`;
  let over = false;
  const wrap = (base) => ({ ...base, promises: { ...base.promises, opendir: async (d, ...r) => { if (/node_modules/.test(d)) over = true; return base.promises.opendir(d, ...r); } } });
  const { ctx, logs } = mkMem('win32', { files: memProject(p), scope: [PCC], wrap });
  Object.assign(ctx, { budgetMs: 1, scanStartedAt: 0, clock: () => (over ? 1e9 : 0) });
  const r = await scanBuildOutputDetailed(ctx);
  assert.equal((await getTree(ctx)).partial, false, 'the walk itself finished');
  assert.deepEqual(r.findings, []);
  assert.equal(r.partial, true);
  assert.ok(r.notes.some((n) => /could not be measured/.test(n)), r.notes.join('|'));
  assert.ok(logs.some((l) => /could not be measured/.test(l)));
  const clean = await scanBuildOutputDetailed(mkMem('win32', { files: memProject(p), scope: [PCC] }).ctx);
  assert.deepEqual([clean.findings.length, clean.partial, clean.notes], [1, false, []]);
});

test('R2-f: an unreadable folder, a budget that ends in the walk or in hashing, and an unreadable file are all noted', async (t) => {
  const files = { 'D:\\x\\locked\\a.bin': R2_OLD, ...memProject(`${PCC}\\p`) };
  for (const scan of [scanBuildOutputDetailed, scanDuplicatesDetailed, scanLargeFilesDetailed]) {
    const denied = await scan(mkMem('win32', { files, scope: ['D:\\'], fsOpts: { denied: ['D:\\x\\locked'] } }).ctx, { minBytes: 1000 });
    assert.equal(denied.partial, true, scan.name);
    assert.ok(denied.notes.some((n) => /1 folder.*could not be read/.test(n)), `${scan.name}: ${denied.notes.join('|')}`);
    const { ctx } = mkMem('win32', { files, scope: ['D:\\'] });
    Object.assign(ctx, { budgetMs: 1, scanStartedAt: 0, clock: () => 1e9 });
    const cut = await scan(ctx, { minBytes: 1000 });
    assert.equal(cut.partial, true, scan.name);
    assert.ok(cut.notes.some((n) => /time budget/.test(n)), `${scan.name}: ${cut.notes.join('|')}`);
  }
  const w = tmpWorld(t);
  bigFile(path.join(w.home, 'dev', 'x.bin'), 3000);
  const y = bigFile(path.join(w.home, 'dev', 'y.bin'), 3000);
  const open = fs.promises.open;
  w.ctx.fs = { ...fs, promises: { ...fs.promises, open: async (q, ...r) => { if (q === y) throw new Error('EACCES'); return open(q, ...r); } } };
  const d = await scanDuplicatesDetailed(w.ctx, { minBytes: 1000 });
  assert.deepEqual(d.findings, []);
  assert.equal(d.partial, true);
  assert.ok(d.notes.some((n) => /2 file.*compared/.test(n)), d.notes.join('|'));
  // hashing cut short by the budget
  let reads = 0;
  const b = tmpWorld(t);
  bigFile(path.join(b.home, 'dev', 'x.bin'), 3000);
  bigFile(path.join(b.home, 'dev', 'y.bin'), 3000);
  b.ctx.fs = { ...fs, promises: { ...fs.promises, open: async (q, ...r) => { reads++; return open(q, ...r); } } };
  Object.assign(b.ctx, { budgetMs: 1, scanStartedAt: 0, clock: () => (reads ? 1e9 : 0) });
  const h = await scanDuplicatesDetailed(b.ctx, { minBytes: 1000 });
  assert.equal(h.partial, true);
  assert.ok(h.notes.some((n) => /time budget/.test(n)), h.notes.join('|'));
});

// ================================================================ fix round 3 (rulings R3-a, R3-b, G4)

const { loadEntries } = require('../lib/scan/disk/caches');

// every folder is as old as the files, unless a test says otherwise
function agedDirs(files) {
  const out = {};
  for (const p of Object.keys(files)) {
    let d = p;
    while (d.lastIndexOf('/') > 0) { d = d.slice(0, d.lastIndexOf('/')); out[d] = ago(900); }
  }
  return out;
}
const L = '/home/alice/w';
const O = { size: 10, mtimeMs: ago(900) };
const NEW = { size: 10, mtimeMs: ago(1) };
const lin = (files, platform = 'linux') => mkMem(platform, { files, scope: [platform === 'linux' ? L : '/Users/alice/w'], fsOpts: { dirMtimes: agedDirs(files) } }).ctx;
const projectsOf = (found) => found.map((f) => f.evidence.project).sort();

test('R3-a (G1): on linux a folder is build output only under its exact name: Target, Bin and Obj are the user\'s own', async () => {
  const files = {
    [`${L}/mvn/pom.xml`]: O, [`${L}/mvn/Target/plans.txt`]: O,
    [`${L}/net/App.csproj`]: O, [`${L}/net/Bin/deploy.sh`]: O, [`${L}/net/OBJ/x`]: O,
    [`${L}/rs/Cargo.toml`]: O, [`${L}/rs/Target/notes.txt`]: O,
    [`${L}/gr/build.gradle`]: O, [`${L}/gr/.Gradle/x`]: O,
  };
  assert.deepEqual(await scanBuildOutput(lin(files)), []);
  // on macOS names are compared without case, so these are the output folders
  const mac = Object.fromEntries(Object.entries(files).map(([k, v]) => [k.replace('/home/', '/Users/'), v]));
  assert.equal((await scanBuildOutput(lin(mac, 'darwin'))).length, 4);
  // the exact names are still offered on linux
  const exact = { [`${L}/mvn/pom.xml`]: O, [`${L}/mvn/target/a`]: O, [`${L}/net/App.csproj`]: O, [`${L}/net/bin/a`]: O };
  assert.deepEqual(projectsOf(await scanBuildOutput(lin(exact))), [`${L}/mvn`, `${L}/net`]);
});

test('R3-a (G1): a differently cased folder is ordinary content: its changes count as activity of the project', async () => {
  const base = { [`${L}/p/package.json`]: O, [`${L}/p/yarn.lock`]: O, [`${L}/p/node_modules/d/i.js`]: O, [`${L}/p/pom.xml`]: O };
  assert.equal((await scanBuildOutput(lin({ ...base }))).length, 1);
  for (const rel of ['Target/a.txt', 'Node_Modules/d/i.js', 'Steamapps/a.txt', 'Foo.APP/a.txt', 'sub/Node_Modules/d/i.js']) {
    const files = { ...base, [`${L}/p/${rel}`]: NEW };
    assert.deepEqual(await scanBuildOutput(lin(files)), [], rel);
  }
  // a bare repository spelt with other capitals is not walked, and still counts
  const bare = { ...base, [`${L}/p/r/Head`]: O, [`${L}/p/r/Objects/x`]: NEW, [`${L}/p/r/Refs/y`]: O };
  assert.deepEqual(await scanBuildOutput(lin(bare)), []);
});

test('R3-a (G1): folding case never adds an offer: a lockfile or marker counts for offering only under its own spelling on linux', async () => {
  const lock = { [`${L}/p/package.json`]: O, [`${L}/p/Yarn.lock`]: O, [`${L}/p/node_modules/d/i.js`]: O };
  assert.deepEqual(await scanBuildOutput(lin(lock)), []);
  const marker = { [`${L}/p/Package.json`]: O, [`${L}/p/yarn.lock`]: O, [`${L}/p/node_modules/d/i.js`]: O, [`${L}/q/POM.XML`]: O, [`${L}/q/target/a`]: O, [`${L}/s/A.CSPROJ`]: O, [`${L}/s/bin/a`]: O };
  assert.deepEqual(await scanBuildOutput(lin(marker)), []);
  // it still makes a nest: a sibling package changed yesterday protects the other
  const nest = {
    [`${L}/m/Package.json`]: O,
    [`${L}/m/a/package.json`]: O, [`${L}/m/a/yarn.lock`]: O, [`${L}/m/a/node_modules/d/i.js`]: O,
    [`${L}/m/b/package.json`]: O, [`${L}/m/b/new.js`]: NEW,
  };
  assert.deepEqual(await scanBuildOutput(lin(nest)), []);
});

// R3-b: the recycle bin finding empties for good, so a copy there holds the other one back
const BIN = loadEntries().filter((e) => e.emptyBin);
const binFiles = {
  'C:\\$Recycle.Bin\\S-1-5-21-1\\$R1.bin': { size: 7000, mtimeMs: ago(900) },
  'C:\\$Recycle.Bin\\S-1-5-21-2\\$R2.bin': { size: 6000, mtimeMs: ago(900) },
  'C:\\data\\twin.bin': { size: 7000, mtimeMs: ago(900) },
  'C:\\data\\solo.bin': { size: 6000, mtimeMs: ago(900) },
};
const binOpts = { minBytes: 1000, entries: BIN };

test('R3-b (G2): a copy in the recycle bin of a drive in scope keeps the other copy out of large files; unreadable bins are passed over in silence', async () => {
  assert.equal(BIN.length, 1);
  const all = mkMem('win32', { files: binFiles, env: { SystemDrive: 'C:' } });
  const bins = (await scanCaches(all.ctx, { entries: BIN })).filter((f) => f.actions[0].type === 'empty-bin');
  assert.equal(bins.length, 1, 'the bin is offered');
  assert.deepEqual(await scanLargeFiles(all.ctx, binOpts), []);
  const other = 'C:\\$Recycle.Bin\\S-1-5-21-2';
  for (const fsOpts of [{ denied: [other] }, { lstatDenied: [`${other}\\$R2.bin`] }]) {
    const { ctx } = mkMem('win32', { files: binFiles, env: { SystemDrive: 'C:' }, fsOpts });
    const r = await scanLargeFilesDetailed(ctx, binOpts);
    assert.deepEqual(paths(r.findings), ['C:\\data\\solo.bin']);
    assert.deepEqual(r.notes, []);
    assert.equal(r.partial, false);
    assert.equal(r.findings[0].reasons.length, 3 + (r.findings[0].reasons.some((x) => /personal folder/.test(x)) ? 1 : 0));
  }
  // a scope that does not reach the bin does not look into it
  const narrow = mkMem('win32', { files: binFiles, scope: ['C:\\data'] });
  assert.deepEqual(paths(await scanLargeFiles(narrow.ctx, binOpts)), ['C:\\data\\solo.bin', 'C:\\data\\twin.bin']);
});

test('R3-b (G2): the Linux Trash is checked the same way, and a budget that ends while a bin is measured holds everything back', async () => {
  const t = '/home/alice/.local/share/Trash';
  const files = { [`${t}/files/a.bin`]: { size: 7000, mtimeMs: ago(900) }, [`${t}/files/locked/z`]: O, '/home/alice/d/twin.bin': { size: 7000, mtimeMs: ago(900) }, '/home/alice/d/solo.bin': { size: 6000, mtimeMs: ago(900) } };
  const { ctx } = mkMem('linux', { files, scope: ['/home/alice'], fsOpts: { denied: [`${t}/files/locked`] } });
  const r = await scanLargeFilesDetailed(ctx, binOpts);
  assert.deepEqual(paths(r.findings), ['/home/alice/d/solo.bin']);
  assert.deepEqual(r.notes, []);
  let listed = false;
  const wrap = (base) => ({ ...base, promises: { ...base.promises, opendir: async (d, ...x) => { if (/recycle/i.test(d)) listed = true; return base.promises.opendir(d, ...x); } } });
  const cut = mkMem('win32', { files: binFiles, env: { SystemDrive: 'C:' }, wrap });
  Object.assign(cut.ctx, { budgetMs: 1, scanStartedAt: 0, clock: () => (listed ? 1e9 : 0) });
  const held = await scanLargeFilesDetailed(cut.ctx, binOpts);
  assert.deepEqual(held.findings, []);
  assert.ok(held.notes.some((n) => /held back.*time budget/i.test(n)), held.notes.join('|'));
});

test('G4: collectSizes counts a file it cannot stat as unreadable', async () => {
  const files = { 'D:\\a\\x': 11, 'D:\\a\\y': 22 };
  const { ctx } = mkMem('win32', { files, fsOpts: { lstatDenied: ['D:\\a\\y'] } });
  const { sizes, ...rest } = await collectSizes(ctx, ['D:\\a']);
  assert.deepEqual([...sizes], [11]);
  assert.deepEqual(rest, { complete: false, timedOut: false, unreadable: 1 });
});
