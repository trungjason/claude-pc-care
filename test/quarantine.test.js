'use strict';
// Volumes, quarantine, restore, list, purge (spec 6.3) and their CLI. Real temp dirs, same volume.
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { volumeOf, volumeRootOf } = require('../lib/volume');
const q = require('../lib/quarantine');
const { paths } = require('../lib/home');
const { isProtected } = require('../lib/protect');
const { main } = require('../bin/pc-care');
const { tmpHome } = require('./helpers/tmp');

const NOW = new Date('2026-06-15T12:00:00Z');
const DAY = 86400000;
const RUN1 = '20260101-000000-aaaa';
const RUN2 = '20260102-000000-bbbb';
const sha = (buf) => crypto.createHash('sha256').update(buf).digest('hex');
const esc = (s) => s.replace(/[\\^$.*+?()[\]{}|]/g, '\\$&');

// `work` is a fresh dir standing in for a volume root, so the quarantine lands inside the temp dir
// (ctx.volumeRoot is the test hook for that); PC_CARE_HOME is a separate temp dir.
function setup(t, extra) {
  const env = { PC_CARE_HOME: tmpHome(t) };
  const work = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'pcc-q-')));
  t.after(() => fs.rmSync(work, { recursive: true, force: true }));
  const ctx = { env, platform: process.platform, home: path.join(work, 'h', 'home'), now: NOW, fs, volumeRoot: work, ...extra };
  return { env, work, ctx };
}

function capture(env) {
  const out = [];
  const err = [];
  return { out, err, io: { stdin: null, stdout: { write: (s) => out.push(String(s)) }, stderr: { write: (s) => err.push(String(s)) }, env } };
}

function tree(dir) {
  const out = {};
  const walk = (d, rel) => {
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      const r = rel ? `${rel}/${e.name}` : e.name;
      if (e.isDirectory()) {
        out[r + '/'] = null;
        walk(path.join(d, e.name), r);
      } else out[r] = fs.readFileSync(path.join(d, e.name)).toString('hex');
    }
  };
  walk(dir, '');
  return out;
}

const mkFolder = (dir) => {
  fs.mkdirSync(path.join(dir, 'sub', 'deeper'), { recursive: true });
  fs.mkdirSync(path.join(dir, 'empty'));
  fs.writeFileSync(path.join(dir, 'a.bin'), Buffer.from([0, 1, 2, 250, 251, 252]));
  fs.writeFileSync(path.join(dir, 'sub', 'b.txt'), 'hello');
  fs.writeFileSync(path.join(dir, 'sub', 'deeper', 'c.txt'), 'x'.repeat(1000));
};

const denied = () => {
  throw Object.assign(new Error('denied'), { code: 'EACCES' });
};

// ---- volumes ----

test('volumeOf: win32 is the upper-cased drive root, also for UNC and \\\\?\\ paths', () => {
  assert.equal(volumeOf('d:\\a\\b', { platform: 'win32' }), 'D:\\');
  assert.equal(volumeOf('D:/a/b', { platform: 'win32' }), 'D:\\');
  assert.equal(volumeOf('\\\\?\\d:\\a\\b', { platform: 'win32' }), 'D:\\');
  assert.equal(volumeOf('\\\\srv\\share\\x', { platform: 'win32' }), '\\\\SRV\\SHARE\\');
  assert.equal(volumeRootOf('d:\\a\\b', { platform: 'win32' }), 'd:\\');
});

test('volumeOf: POSIX is the device id, found through the nearest existing ancestor', (t) => {
  if (process.platform === 'win32') return t.skip('POSIX only');
  const { work } = setup(t);
  assert.equal(volumeOf(path.join(work, 'missing', 'x'), { platform: process.platform }), String(fs.statSync(work).dev));
  assert.equal(typeof volumeRootOf(work, { platform: process.platform }), 'string');
});

// ---- quarantineRoot ----

test('quarantineRoot: candidates are the volume root folder, then the data dir quarantine on the same volume', () => {
  const same = q.quarantineCandidates('D:\\stuff\\x', { platform: 'win32', env: { PC_CARE_HOME: 'D:\\pcdata' } });
  assert.deepEqual(same, ['D:\\.pc-care-quarantine', 'D:\\pcdata\\quarantine']);
  const other = q.quarantineCandidates('E:\\stuff\\x', { platform: 'win32', env: { PC_CARE_HOME: 'D:\\pcdata' } });
  assert.deepEqual(other, ['E:\\.pc-care-quarantine']);
});

test('quarantineRoot: creates the root, records it once in the index', (t) => {
  const { env, work, ctx } = setup(t);
  const src = path.join(work, 'f.txt');
  fs.writeFileSync(src, 'x');
  const root = q.quarantineRoot(src, ctx);
  assert.equal(root, path.join(work, '.pc-care-quarantine'));
  assert.ok(fs.statSync(root).isDirectory());
  assert.equal(q.quarantineRoot(src, ctx), root);
  const idx = JSON.parse(fs.readFileSync(paths(env).quarantineIndex, 'utf8'));
  assert.deepEqual(idx.roots, [root]);
});

test('quarantineRoot: falls back to the data dir quarantine when the volume root is not writable', (t) => {
  const { env, work, ctx } = setup(t);
  const src = path.join(work, 'f.txt');
  fs.writeFileSync(src, 'x');
  const blocked = { ...fs, mkdirSync: (p, o) => (String(p).includes('.pc-care-quarantine') ? denied() : fs.mkdirSync(p, o)) };
  assert.equal(q.quarantineRoot(src, { ...ctx, fs: blocked }), path.join(env.PC_CARE_HOME, 'quarantine'));
});

test('quarantineRoot: null when no candidate is writable; quarantineItem then throws E_NO_QUARANTINE and leaves the file', (t) => {
  const { work, ctx } = setup(t);
  const src = path.join(work, 'f.txt');
  fs.writeFileSync(src, 'x');
  const c = { ...ctx, fs: { ...fs, accessSync: denied } };
  assert.equal(q.quarantineRoot(src, c), null);
  assert.throws(() => q.quarantineItem({ src, runId: RUN1, findingId: 'f1', ctx: c }), { code: 'E_NO_QUARANTINE' });
  assert.equal(fs.readFileSync(src, 'utf8'), 'x');
});

test('quarantineRoot: a candidate that is a link is not used', (t) => {
  const { env, work, ctx } = setup(t);
  const target = path.join(work, 'elsewhere');
  fs.mkdirSync(target);
  try {
    fs.symlinkSync(target, path.join(work, '.pc-care-quarantine'), 'junction');
  } catch {
    return t.skip('cannot create links here');
  }
  const src = path.join(work, 'f.txt');
  fs.writeFileSync(src, 'x');
  assert.equal(q.quarantineRoot(src, ctx), path.join(env.PC_CARE_HOME, 'quarantine'));
});

// ---- quarantine + restore ----

test('round trip: a file and a folder come back byte-identical; manifest and results are right', (t) => {
  const { work, ctx } = setup(t);
  const file = path.join(work, 'doc.bin');
  const content = crypto.randomBytes(5000);
  fs.writeFileSync(file, content);
  const dir = path.join(work, 'proj');
  mkFolder(dir);
  const before = tree(dir);

  const rf = q.quarantineItem({ src: file, runId: RUN1, findingId: 'f1', ctx });
  const rd = q.quarantineItem({ src: dir, runId: RUN1, findingId: 'f2', ctx });
  assert.equal(fs.existsSync(file), false);
  assert.equal(fs.existsSync(dir), false);
  assert.equal(rf.sizeBytes, 5000);
  assert.equal(rf.sha256, sha(content));
  assert.equal(rd.sizeBytes, 6 + 5 + 1000);
  assert.equal(rd.sha256, undefined, 'folders get no hash');
  const root = path.join(work, '.pc-care-quarantine');
  assert.equal(rf.stored, path.join(root, RUN1, 'f1', 'doc.bin'));
  assert.equal(rd.stored, path.join(root, RUN1, 'f2', 'proj'));

  const manifest = JSON.parse(fs.readFileSync(path.join(root, RUN1, 'manifest.json'), 'utf8'));
  assert.equal(manifest.length, 2);
  assert.deepEqual(Object.keys(manifest[0]).sort(), ['ctimeMs', 'findingId', 'movedAt', 'original', 'sha256', 'sizeBytes', 'stored']);
  assert.equal(manifest[0].original, file);
  assert.equal(manifest[0].movedAt, NOW.toISOString());
  assert.equal(manifest[1].sha256, undefined);

  const res = q.restore({ runId: RUN1, ctx });
  assert.deepEqual(res.restored.sort(), [dir, file].sort());
  assert.deepEqual(res.renamed, []);
  assert.deepEqual(res.failed, []);
  assert.ok(content.equals(fs.readFileSync(file)));
  assert.deepEqual(tree(dir), before);
  assert.deepEqual(q.listQuarantine(ctx), [], 'a fully restored batch is gone');
});

test('round trip: spaces and Unicode in names', (t) => {
  const { work, ctx } = setup(t);
  const dir = path.join(work, 'ảnh cũ');
  fs.mkdirSync(dir);
  const file = path.join(dir, ' báo cáo.txt');
  fs.writeFileSync(file, 'nội dung');
  q.quarantineItem({ src: dir, runId: RUN1, findingId: 'u1', ctx });
  assert.equal(fs.existsSync(dir), false);
  assert.equal(q.restore({ runId: RUN1, ctx }).failed.length, 0);
  assert.equal(fs.readFileSync(file, 'utf8'), 'nội dung');
});

test('round trip: a 280-character path (Windows long paths)', { skip: process.platform !== 'win32' }, (t) => {
  const { work, ctx } = setup(t);
  let dir = work;
  while (dir.length < 250) dir = path.join(dir, 'd'.repeat(40));
  const file = path.join(dir, 'f'.repeat(280 - dir.length - 1));
  assert.equal(file.length, 280);
  const ext = (p) => '\\\\?\\' + p;
  fs.mkdirSync(ext(dir), { recursive: true });
  fs.writeFileSync(ext(file), 'long');
  const r = q.quarantineItem({ src: file, runId: RUN1, findingId: 'l1', ctx });
  assert.equal(fs.existsSync(ext(file)), false);
  assert.equal(fs.readFileSync(ext(r.stored), 'utf8'), 'long');
  assert.deepEqual(q.restore({ runId: RUN1, ctx }).failed, []);
  assert.equal(fs.readFileSync(ext(file), 'utf8'), 'long');
});

test('restore: an existing original is never overwritten; the item goes to <original>.restored-<n>', (t) => {
  const { work, ctx } = setup(t);
  const file = path.join(work, 'a.txt');
  fs.writeFileSync(file, 'old');
  q.quarantineItem({ src: file, runId: RUN1, findingId: 'f1', ctx });
  fs.writeFileSync(file, 'new');
  fs.writeFileSync(file + '.restored-1', 'squatter');
  const res = q.restore({ runId: RUN1, ctx });
  assert.deepEqual(res.restored, []);
  assert.deepEqual(res.renamed, [{ from: file, to: file + '.restored-2' }]);
  assert.equal(fs.readFileSync(file, 'utf8'), 'new');
  assert.equal(fs.readFileSync(file + '.restored-1', 'utf8'), 'squatter');
  assert.equal(fs.readFileSync(file + '.restored-2', 'utf8'), 'old');
});

test('restore: when only the original exists the item becomes .restored-1', (t) => {
  const { work, ctx } = setup(t);
  const file = path.join(work, 'a.txt');
  fs.writeFileSync(file, 'old');
  q.quarantineItem({ src: file, runId: RUN1, findingId: 'f1', ctx });
  fs.writeFileSync(file, 'new');
  assert.deepEqual(q.restore({ runId: RUN1, ctx }).renamed, [{ from: file, to: file + '.restored-1' }]);
});

test('restore: recreates a missing parent folder', (t) => {
  const { work, ctx } = setup(t);
  const dir = path.join(work, 'gone', 'deep');
  fs.mkdirSync(dir, { recursive: true });
  const file = path.join(dir, 'a.txt');
  fs.writeFileSync(file, 'x');
  q.quarantineItem({ src: file, runId: RUN1, findingId: 'f1', ctx });
  fs.rmSync(path.join(work, 'gone'), { recursive: true });
  assert.deepEqual(q.restore({ runId: RUN1, ctx }).restored, [file]);
  assert.equal(fs.readFileSync(file, 'utf8'), 'x');
});

test('restore by finding ids restores only those; the rest stays quarantined and listed', (t) => {
  const { work, ctx } = setup(t);
  const a = path.join(work, 'a.txt');
  const b = path.join(work, 'b.txt');
  fs.writeFileSync(a, 'aaa');
  fs.writeFileSync(b, 'bbbbb');
  q.quarantineItem({ src: a, runId: RUN1, findingId: 'fa', ctx });
  q.quarantineItem({ src: b, runId: RUN1, findingId: 'fb', ctx });
  const res = q.restore({ runId: RUN1, ids: ['fa', 'nope'], ctx });
  assert.deepEqual(res.restored, [a]);
  assert.deepEqual(res.failed, [{ id: 'nope', reason: 'not in quarantine' }]);
  assert.equal(fs.existsSync(b), false);
  const list = q.listQuarantine(ctx);
  assert.equal(list.length, 1);
  assert.equal(list[0].sizeBytes, 5);
  assert.equal(q.restore({ runId: RUN1, ids: ['fa'], ctx }).failed.length, 1, 'already restored is not restored twice');
  assert.deepEqual(q.restore({ runId: RUN1, ctx }).restored, [b]);
});

test('restore: a missing stored copy is a failure, not a throw; other items still restore', (t) => {
  const { work, ctx } = setup(t);
  const a = path.join(work, 'a.txt');
  const b = path.join(work, 'b.txt');
  fs.writeFileSync(a, 'a');
  fs.writeFileSync(b, 'b');
  const ra = q.quarantineItem({ src: a, runId: RUN1, findingId: 'fa', ctx });
  q.quarantineItem({ src: b, runId: RUN1, findingId: 'fb', ctx });
  fs.rmSync(ra.stored);
  const res = q.restore({ runId: RUN1, ctx });
  assert.deepEqual(res.restored, [b]);
  assert.equal(res.failed.length, 1);
  assert.equal(res.failed[0].id, 'fa');
  assert.match(res.failed[0].reason, /missing/);
});

test('restore: a manifest entry pointing outside its batch is refused', (t) => {
  const { work, ctx } = setup(t);
  const a = path.join(work, 'a.txt');
  fs.writeFileSync(a, 'a');
  q.quarantineItem({ src: a, runId: RUN1, findingId: 'fa', ctx });
  const victim = path.join(work, 'victim.txt');
  fs.writeFileSync(victim, 'v');
  const mf = path.join(work, '.pc-care-quarantine', RUN1, 'manifest.json');
  const m = JSON.parse(fs.readFileSync(mf, 'utf8'));
  m[0].stored = victim;
  m[0].original = path.join(work, 'stolen.txt');
  fs.writeFileSync(mf, JSON.stringify(m));
  const res = q.restore({ runId: RUN1, ctx });
  assert.deepEqual(res.restored, []);
  assert.match(res.failed[0].reason, /outside/);
  assert.equal(fs.readFileSync(victim, 'utf8'), 'v');
  assert.equal(fs.existsSync(path.join(work, 'stolen.txt')), false);
});

test('two paths with the same name in one finding do not collide', (t) => {
  const { work, ctx } = setup(t);
  fs.mkdirSync(path.join(work, 'x'));
  fs.mkdirSync(path.join(work, 'y'));
  fs.writeFileSync(path.join(work, 'x', 'same.txt'), 'x');
  fs.writeFileSync(path.join(work, 'y', 'same.txt'), 'y');
  const r1 = q.quarantineItem({ src: path.join(work, 'x', 'same.txt'), runId: RUN1, findingId: 'f1', ctx });
  const r2 = q.quarantineItem({ src: path.join(work, 'y', 'same.txt'), runId: RUN1, findingId: 'f1', ctx });
  assert.notEqual(r1.stored, r2.stored);
  assert.equal(q.restore({ runId: RUN1, ctx }).restored.length, 2);
  assert.equal(fs.readFileSync(path.join(work, 'x', 'same.txt'), 'utf8'), 'x');
  assert.equal(fs.readFileSync(path.join(work, 'y', 'same.txt'), 'utf8'), 'y');
});

test('a trailing separator is stripped before acting', (t) => {
  const { work, ctx } = setup(t);
  const dir = path.join(work, 'proj');
  mkFolder(dir);
  const r = q.quarantineItem({ src: dir + path.sep, runId: RUN1, findingId: 'f1', ctx });
  assert.equal(path.basename(r.stored), 'proj');
  assert.equal(fs.existsSync(dir), false);
  assert.equal(JSON.parse(fs.readFileSync(path.join(work, '.pc-care-quarantine', RUN1, 'manifest.json'), 'utf8'))[0].original, dir);
});

test('files over 100 MB get no hash; sizeBytes is still recorded', (t) => {
  const { work, ctx } = setup(t);
  const big = path.join(work, 'big.bin');
  fs.writeFileSync(big, '');
  fs.truncateSync(big, 100 * 2 ** 20 + 1);
  const r = q.quarantineItem({ src: big, runId: RUN1, findingId: 'f1', ctx });
  assert.equal(r.sizeBytes, 100 * 2 ** 20 + 1);
  assert.equal(r.sha256, undefined);
  assert.equal(q.HASH_MAX_BYTES, 100 * 2 ** 20);
});

test('E_CROSS_VOLUME when rename reports EXDEV; the file stays and nothing is recorded', (t) => {
  const { work, ctx } = setup(t);
  const src = path.join(work, 'f.txt');
  fs.writeFileSync(src, 'x');
  const exdev = { ...fs, renameSync: (a, b) => { if (a === src) throw Object.assign(new Error('cross-device'), { code: 'EXDEV' }); return fs.renameSync(a, b); } };
  assert.throws(() => q.quarantineItem({ src, runId: RUN1, findingId: 'f1', ctx: { ...ctx, fs: exdev } }), { code: 'E_CROSS_VOLUME' });
  assert.equal(fs.readFileSync(src, 'utf8'), 'x');
  assert.deepEqual(q.listQuarantine(ctx), []);
});

test('a failed manifest write rolls the move back', (t) => {
  const { work, ctx } = setup(t);
  const src = path.join(work, 'f.txt');
  fs.writeFileSync(src, 'x');
  const bad = { ...fs, renameSync: (a, b) => { if (String(b).endsWith('manifest.json')) throw new Error('disk full'); return fs.renameSync(a, b); } };
  assert.throws(() => q.quarantineItem({ src, runId: RUN1, findingId: 'f1', ctx: { ...ctx, fs: bad } }), /disk full/);
  assert.equal(fs.readFileSync(src, 'utf8'), 'x');
});

// the process ends at the rename of the item: `after` says whether that still happened
const crashAt = (after) => ({
  ...fs,
  renameSync: (a, b) => {
    if (String(b).endsWith('manifest.json')) return fs.renameSync(a, b);
    if (after) fs.renameSync(a, b);
    throw Object.assign(new Error('power cut'), { code: 'POWER' });
  },
  rmdirSync: () => {},
});

test('A7: the record is there before the move, so a crash right after it loses nothing', (t) => {
  const { work, ctx } = setup(t);
  const src = path.join(work, 'f.txt');
  fs.writeFileSync(src, 'x');
  const mf = path.join(work, '.pc-care-quarantine', RUN1, 'manifest.json');
  let seen;
  const peek = { ...fs, renameSync: (a, b) => { if (a === src) seen = JSON.parse(fs.readFileSync(mf, 'utf8')); return fs.renameSync(a, b); } };
  q.quarantineItem({ src, runId: RUN1, findingId: 'f1', ctx: { ...ctx, fs: peek } });
  assert.deepEqual([seen.length, seen[0].original, seen[0].moving], [1, src, true]);
  assert.equal('moving' in JSON.parse(fs.readFileSync(mf, 'utf8'))[0], false);
  // as a crash leaves it: moved, the record still marked
  fs.writeFileSync(mf, JSON.stringify(seen));
  assert.deepEqual(q.listQuarantine(ctx).map((b) => [b.runId, b.sizeBytes]), [[RUN1, 1]]);
  assert.deepEqual(q.restore({ runId: RUN1, ctx }).restored, [src]);
  assert.equal(fs.readFileSync(src, 'utf8'), 'x');
});

test('A7: a record whose move never happened is not an item, and does not hide the others', (t) => {
  const { work, ctx } = setup(t);
  const [a, b] = ['a.txt', 'b.txt'].map((n) => path.join(work, n));
  for (const f of [a, b]) fs.writeFileSync(f, 'xy');
  q.quarantineItem({ src: a, runId: RUN1, findingId: 'fa', ctx });
  const batch = path.join(work, '.pc-care-quarantine', RUN1);
  const mf = path.join(batch, 'manifest.json');
  const entries = JSON.parse(fs.readFileSync(mf, 'utf8'));
  fs.writeFileSync(mf, JSON.stringify([...entries, { ...entries[0], findingId: 'fb', original: b, stored: path.join(batch, 'fb', 'b.txt'), moving: true }]));
  assert.equal(q.listQuarantine(ctx)[0].sizeBytes, 2);
  assert.deepEqual(q.quarantinedOf({ runId: RUN1, findingId: 'fb', ctx }), []);
  const r = q.restore({ runId: RUN1, ctx });
  assert.deepEqual([r.restored, r.failed], [[a], []]);
  assert.equal(fs.readFileSync(b, 'utf8'), 'xy');
  assert.deepEqual(q.listQuarantine(ctx), []);
  assert.equal(fs.existsSync(batch), false);
});

test('R3: a record left by a crash before the move goes when the same item is moved later', (t) => {
  const { work, ctx } = setup(t);
  const src = path.join(work, 'f.txt');
  fs.writeFileSync(src, 'xy');
  const batch = path.join(work, '.pc-care-quarantine', RUN1);
  fs.mkdirSync(batch, { recursive: true });
  const stale = { findingId: 'f1', original: src, stored: path.join(batch, 'f1', 'f.txt'), sizeBytes: 2, movedAt: NOW.toISOString(), moving: true };
  fs.writeFileSync(path.join(batch, 'manifest.json'), JSON.stringify([stale]));
  q.quarantineItem({ src, runId: RUN1, findingId: 'f1', ctx });
  assert.equal(JSON.parse(fs.readFileSync(path.join(batch, 'manifest.json'), 'utf8')).length, 1);
  assert.equal(q.listQuarantine(ctx)[0].sizeBytes, 2);
  const r = q.restore({ runId: RUN1, ctx });
  assert.deepEqual([r.restored, r.failed], [[src], []]);
});

test('A7: a failed move takes its record back and keeps the earlier ones', (t) => {
  const { work, ctx } = setup(t);
  const [a, b] = ['a.txt', 'b.txt'].map((n) => path.join(work, n));
  for (const f of [a, b]) fs.writeFileSync(f, 'xy');
  q.quarantineItem({ src: a, runId: RUN1, findingId: 'fa', ctx });
  assert.throws(() => q.quarantineItem({ src: b, runId: RUN1, findingId: 'fb', ctx: { ...ctx, fs: crashAt(false) } }), { code: 'POWER' });
  const mf = path.join(work, '.pc-care-quarantine', RUN1, 'manifest.json');
  assert.deepEqual(JSON.parse(fs.readFileSync(mf, 'utf8')).map((e) => e.findingId), ['fa']);
  assert.equal(fs.readFileSync(b, 'utf8'), 'xy');
});

test('A7: purge deletes the manifest last, so what is left after a failure can still be put back', (t) => {
  const { work, ctx } = setup(t);
  const src = path.join(work, 'f.txt');
  fs.writeFileSync(src, 'x');
  q.quarantineItem({ src, runId: RUN1, findingId: 'zz', ctx });
  const stuck = { ...fs, unlinkSync: (p) => { if (String(p).endsWith('f.txt')) throw Object.assign(new Error('busy'), { code: 'EBUSY' }); return fs.unlinkSync(p); } };
  assert.deepEqual(q.purge({ runId: RUN1, ctx: { ...ctx, fs: stuck } }).failed, [{ runId: RUN1, reason: 'EBUSY' }]);
  assert.deepEqual(q.restore({ runId: RUN1, ctx }).restored, [src]);
});

test('quarantineItem validates ids, refuses a missing source and the quarantine itself', (t) => {
  const { work, ctx } = setup(t);
  const src = path.join(work, 'f.txt');
  fs.writeFileSync(src, 'x');
  assert.throws(() => q.quarantineItem({ src, runId: '../x', findingId: 'f1', ctx }), /run id/);
  for (const bad of ['', '..', 'a/b', 'a\\b', '.', 5]) {
    assert.throws(() => q.quarantineItem({ src, runId: RUN1, findingId: bad, ctx }), /finding id/, String(bad));
  }
  assert.throws(() => q.quarantineItem({ src: path.join(work, 'nope'), runId: RUN1, findingId: 'f1', ctx }), { code: 'ENOENT' });
  const r = q.quarantineItem({ src, runId: RUN1, findingId: 'f1', ctx });
  assert.throws(() => q.quarantineItem({ src: r.stored, runId: RUN1, findingId: 'f2', ctx }), { code: 'E_IN_QUARANTINE' });
  assert.throws(() => q.quarantineItem({ src: path.join(work, '.pc-care-quarantine'), runId: RUN1, findingId: 'f2', ctx }), { code: 'E_IN_QUARANTINE' });
});

test('every quarantine root used is protected from act (the index feeds lib/protect)', (t) => {
  const { env, work, ctx } = setup(t);
  const src = path.join(work, 'f.txt');
  fs.writeFileSync(src, 'x');
  const r = q.quarantineItem({ src, runId: RUN1, findingId: 'f1', ctx });
  const o = { platform: process.platform, home: path.join(work, 'h', 'home'), env, scope: [work] };
  assert.equal(isProtected(r.stored, o).protected, true);
});

// ---- list / listOld ----

function quarantineAt(ctx, work, runId, name, daysAgo, body = 'x') {
  const src = path.join(work, name);
  fs.writeFileSync(src, body);
  q.quarantineItem({ src, runId, findingId: 'f1', ctx: { ...ctx, now: new Date(NOW.getTime() - daysAgo * DAY) } });
}

test('listQuarantine reports each batch; listOld finds 31 days old but not 29', (t) => {
  const { work, ctx } = setup(t);
  quarantineAt(ctx, work, RUN1, 'old.txt', 31, 'oooo');
  quarantineAt(ctx, work, RUN2, 'new.txt', 29, 'nn');
  const list = q.listQuarantine(ctx);
  assert.deepEqual(list.map((b) => [b.runId, b.sizeBytes, b.root]), [
    [RUN1, 4, path.join(work, '.pc-care-quarantine')],
    [RUN2, 2, path.join(work, '.pc-care-quarantine')],
  ]);
  assert.equal(list[0].movedAt, new Date(NOW.getTime() - 31 * DAY).toISOString());
  assert.deepEqual(q.listOld(ctx).map((b) => b.runId), [RUN1]);
  assert.deepEqual(q.listOld(ctx, 28).map((b) => b.runId), [RUN1, RUN2]);
  assert.deepEqual(q.listOld(ctx, 40), []);
});

test('listQuarantine with no index or an unreadable one is empty, never a throw', (t) => {
  const { env, ctx } = setup(t);
  assert.deepEqual(q.listQuarantine(ctx), []);
  fs.mkdirSync(path.dirname(paths(env).quarantineIndex), { recursive: true });
  fs.writeFileSync(paths(env).quarantineIndex, '{bad');
  assert.deepEqual(q.listQuarantine(ctx), []);
});

// ---- purge ----

test('purge --run removes only that run and returns the freed bytes', (t) => {
  const { work, ctx } = setup(t);
  quarantineAt(ctx, work, RUN1, 'a.txt', 1, 'aaaa');
  quarantineAt(ctx, work, RUN2, 'b.txt', 1, 'bb');
  const res = q.purge({ runId: RUN1, ctx });
  assert.equal(res.freedBytes, 4);
  assert.deepEqual(q.listQuarantine(ctx).map((b) => b.runId), [RUN2]);
  assert.equal(fs.existsSync(path.join(work, '.pc-care-quarantine', RUN1)), false);
  assert.equal(fs.readFileSync(path.join(work, '.pc-care-quarantine', RUN2, 'f1', 'b.txt'), 'utf8'), 'bb');
});

test('purge older-than removes only old batches', (t) => {
  const { work, ctx } = setup(t);
  quarantineAt(ctx, work, RUN1, 'a.txt', 31, 'aaaa');
  quarantineAt(ctx, work, RUN2, 'b.txt', 29, 'bb');
  assert.equal(q.purge({ olderThanDays: 30, ctx }).freedBytes, 4);
  assert.deepEqual(q.listQuarantine(ctx).map((b) => b.runId), [RUN2]);
});

test('purge needs exactly one selector', (t) => {
  const { ctx } = setup(t);
  assert.throws(() => q.purge({ ctx }), /exactly one/);
  assert.throws(() => q.purge({ runId: RUN1, olderThanDays: 30, ctx }), /exactly one/);
  assert.throws(() => q.purge({ olderThanDays: -1, ctx }), /olderThanDays/);
  assert.throws(() => q.purge({ runId: 'nope', ctx }), /run id/);
});

test('purge never follows a link out of the quarantine', (t) => {
  const { work, ctx } = setup(t);
  const outside = path.join(work, 'outside');
  fs.mkdirSync(outside);
  fs.writeFileSync(path.join(outside, 'keep.txt'), 'keep');
  const dir = path.join(work, 'proj');
  fs.mkdirSync(dir);
  fs.writeFileSync(path.join(dir, 'a.txt'), 'aaa');
  try {
    fs.symlinkSync(outside, path.join(dir, 'link'), 'junction');
    fs.symlinkSync(path.join(outside, 'keep.txt'), path.join(dir, 'flink'), 'file');
  } catch {
    return t.skip('cannot create links here');
  }
  q.quarantineItem({ src: dir, runId: RUN1, findingId: 'f1', ctx });
  q.purge({ runId: RUN1, ctx });
  assert.equal(fs.readFileSync(path.join(outside, 'keep.txt'), 'utf8'), 'keep');
  assert.equal(fs.existsSync(path.join(work, '.pc-care-quarantine', RUN1)), false);
});

test('purge refuses a batch folder that is itself a link, and roots that are not quarantine roots', (t) => {
  const { env, work, ctx } = setup(t);
  quarantineAt(ctx, work, RUN2, 'b.txt', 1, 'bb');
  const root = path.join(work, '.pc-care-quarantine');
  const victim = path.join(work, 'victim');
  fs.mkdirSync(victim);
  fs.writeFileSync(path.join(victim, 'v.txt'), 'v');
  try {
    fs.symlinkSync(victim, path.join(root, RUN1), 'junction');
  } catch {
    return t.skip('cannot create links here');
  }
  q.purge({ runId: RUN1, ctx });
  assert.equal(fs.readFileSync(path.join(victim, 'v.txt'), 'utf8'), 'v');
  // a tampered index naming an arbitrary folder is ignored
  fs.writeFileSync(paths(env).quarantineIndex, JSON.stringify({ roots: [work] }));
  fs.mkdirSync(path.join(work, RUN1));
  fs.writeFileSync(path.join(work, RUN1, 'precious.txt'), 'p');
  assert.deepEqual(q.listQuarantine(ctx), []);
  assert.equal(q.purge({ runId: RUN1, ctx }).freedBytes, 0);
  assert.equal(fs.readFileSync(path.join(work, RUN1, 'precious.txt'), 'utf8'), 'p');
});

// ---- CLI ----

test('CLI: quarantine list prints one line per batch', async (t) => {
  const { env, work, ctx } = setup(t);
  const c0 = capture(env);
  assert.equal(await main(['quarantine', 'list'], c0.io), 0);
  assert.match(c0.out.join(''), /empty/i);
  quarantineAt(ctx, work, RUN1, 'a.txt', 31, 'a'.repeat(2048));
  const c = capture(env);
  assert.equal(await main(['quarantine', 'list'], c.io), 0);
  const moved = new Date(NOW.getTime() - 31 * DAY).toISOString().slice(0, 10);
  assert.equal(c.out.join(''), `${RUN1}  2.0 KB  ${path.join(work, '.pc-care-quarantine')}  moved ${moved}\n`);
});

test('CLI: quarantine purge --run / --older-than 30d', async (t) => {
  const { env, work, ctx } = setup(t);
  quarantineAt(ctx, work, RUN1, 'a.txt', 31, 'aaaa');
  quarantineAt(ctx, work, RUN2, 'b.txt', 1, 'bb');
  const c1 = capture(env);
  assert.equal(await main(['quarantine', 'purge', '--run', RUN2], c1.io), 0);
  assert.match(c1.out.join(''), /freed 2 B/);
  const c2 = capture(env);
  assert.equal(await main(['quarantine', 'purge', '--older-than', '30d'], c2.io), 0);
  assert.match(c2.out.join(''), /freed 4 B/);
  assert.deepEqual(q.listQuarantine(ctx), []);
});

test('CLI: quarantine purge argument errors exit 1 and delete nothing', async (t) => {
  const { env, work, ctx } = setup(t);
  quarantineAt(ctx, work, RUN1, 'a.txt', 31, 'aaaa');
  const bad = [
    ['quarantine', 'purge'],
    ['quarantine', 'purge', '--run'],
    ['quarantine', 'purge', '--run', RUN1, '--older-than', '30d'],
    ['quarantine', 'purge', '--older-than', '30'],
    ['quarantine', 'purge', '--older-than', '0d'],
    ['quarantine', 'purge', '--older-than', 'xd'],
    ['quarantine', 'purge', '--run', RUN2],
    ['quarantine', 'purge', '--run', 'bogus'],
    ['quarantine'],
    ['quarantine', 'nope'],
  ];
  for (const argv of bad) {
    const c = capture(env);
    assert.equal(await main(argv, c.io), 1, argv.join(' '));
    assert.ok(c.err.join('').length > 0, argv.join(' '));
  }
  assert.equal(q.listQuarantine(ctx).length, 1);
});

test('CLI: restore <run-id> [ids] prints restored / renamed / failed', async (t) => {
  const { env, work, ctx } = setup(t);
  const a = path.join(work, 'a.txt');
  const b = path.join(work, 'b.txt');
  fs.writeFileSync(a, 'a');
  fs.writeFileSync(b, 'b');
  q.quarantineItem({ src: a, runId: RUN1, findingId: 'fa', ctx });
  q.quarantineItem({ src: b, runId: RUN1, findingId: 'fb', ctx });
  fs.writeFileSync(b, 'again');
  const c = capture(env);
  assert.equal(await main(['restore', RUN1, 'fa', 'fb', 'zz'], c.io), 1, 'a failure makes the exit code 1');
  const out = c.out.join('');
  assert.match(out, new RegExp(`restored ${esc(a)}\\n`));
  assert.match(out, new RegExp(`renamed ${esc(b)} -> ${esc(b)}\\.restored-1\\n`));
  assert.match(out, /failed zz: not in quarantine\n/);
  const c2 = capture(env);
  assert.equal(await main(['restore', RUN2], c2.io), 1);
  assert.match(c2.err.join(''), /nothing quarantined/i);
  assert.equal(await main(['restore'], capture(env).io), 1);
  assert.equal(await main(['restore', '../x'], capture(env).io), 1);
});

test('CLI: run start lists old quarantine batches after the started line', async (t) => {
  const { env, work, ctx } = setup(t);
  quarantineAt(ctx, work, RUN1, 'a.txt', 31, 'a'.repeat(1024));
  const c = capture(env);
  assert.equal(await main(['run', 'start', '--session', 's1', '--skill', 'disk-cleanup', '--scope', work], c.io), 0);
  const lines = c.out.join('').split('\n');
  assert.match(lines[0], /^run \d{8}-\d{6}-[0-9a-f]{4} started$/);
  const moved = new Date(NOW.getTime() - 31 * DAY).toISOString().slice(0, 10);
  assert.equal(lines[1], `Old quarantine: ${RUN1} 1.0 KB (moved ${moved}) — offer to empty it`);
  assert.equal(lines[2], '');
});

test('usage mentions quarantine and restore', async () => {
  const c = capture({});
  await main([], c.io);
  assert.match(c.err.join(''), /quarantine list\|purge/);
  assert.match(c.err.join(''), /restore <run-id>/);
});

test('B4: batches that hold something of a security check say so in both lists, until it is put back', async (t) => {
  const { env, work, ctx } = setup(t);
  const file = path.join(work, 'x9svc.exe');
  fs.writeFileSync(file, 'x');
  const old = { ...ctx, now: new Date(NOW.getTime() - 31 * DAY) };
  q.quarantineItem({ src: file, runId: RUN1, findingId: 'f1', ctx: old, security: true });
  quarantineAt(ctx, work, RUN2, 'plain.txt', 31, 'a');
  const lines = async (...args) => {
    const c = capture(env);
    assert.equal(await main(args, c.io), 0);
    return Object.fromEntries([RUN1, RUN2].map((id) => [id, c.out.join('').split('\n').find((l) => l.includes(id)) || '']));
  };
  const listed = await lines('quarantine', 'list');
  assert.match(listed[RUN1], /\(from a security check\)$/);
  assert.doesNotMatch(listed[RUN2], /security/);
  const started = await lines('run', 'start', '--session', 's1', '--skill', 'disk-cleanup', '--scope', work);
  assert.match(started[RUN1], /^Old quarantine: .*\(from a security check\).*cannot be undone/);
  assert.doesNotMatch(started[RUN2], /security|undone/);
});
