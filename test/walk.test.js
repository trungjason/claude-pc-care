'use strict';
// Read-only directory walker with a time budget (Task 9). Real temp trees; fs stubs for failures.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { sizeOf, walk } = require('../lib/scan/walk');

function tmpTree(t) {
  const dir = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'pcc-walk-')));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function put(root, rel, size, mtimeSec) {
  const p = path.join(root, ...rel.split('/'));
  fs.mkdirSync(path.dirname(p), { recursive: true });
  fs.writeFileSync(p, Buffer.alloc(size, 1));
  if (mtimeSec !== undefined) fs.utimesSync(p, mtimeSec, mtimeSec);
  return p;
}

// ctx.fs whose opendir throws `code` for any path matching `pred`.
function failingFs(pred, code) {
  return {
    ...fs,
    promises: {
      ...fs.promises,
      opendir: async (p, ...rest) => {
        if (pred(p)) throw Object.assign(new Error(`${code}: stub`), { code });
        return fs.promises.opendir(p, ...rest);
      },
    },
  };
}

// A link to a directory; junctions need no privilege on win32. Returns false if it can't be made.
function tryDirLink(target, linkPath) {
  try {
    fs.symlinkSync(target, linkPath, process.platform === 'win32' ? 'junction' : 'dir');
    return true;
  } catch {
    return false;
  }
}

test('sizeOf sizes a 3-level tree exactly', async (t) => {
  const root = tmpTree(t);
  put(root, 'a.bin', 10, 1_000_000);
  put(root, 'd1/b.bin', 20, 3_000_000);
  put(root, 'd1/d2/c.bin', 30, 2_000_000);
  fs.mkdirSync(path.join(root, 'd1', 'd2', 'empty'));
  const r = await sizeOf(root, { fs, budgetMs: 60000, scanStartedAt: Date.now() });
  assert.deepEqual(r, { bytes: 60, files: 3, newestMtimeMs: 3_000_000_000, skippedDirs: 0, partial: false });
});

test('sizeOf works without budget fields (undefined and Infinity mean no budget)', async (t) => {
  const root = tmpTree(t);
  put(root, 'x/y.bin', 7);
  assert.equal((await sizeOf(root, {})).bytes, 7);
  const r = await sizeOf(root, { budgetMs: Infinity, scanStartedAt: 0 });
  assert.equal(r.bytes, 7);
  assert.equal(r.partial, false);
});

test('an unreadable directory is skipped and counted, never thrown (stubbed EPERM)', async (t) => {
  const root = tmpTree(t);
  put(root, 'ok/a.bin', 5);
  put(root, 'locked/secret.bin', 99);
  const ctx = { fs: failingFs((p) => path.basename(p) === 'locked', 'EPERM') };
  const r = await sizeOf(root, ctx);
  assert.equal(r.skippedDirs, 1);
  assert.equal(r.bytes, 5);
  assert.equal(r.files, 1);
  assert.equal(r.partial, false);
});

test('every listed error code counts as a skipped dir', async (t) => {
  const root = tmpTree(t);
  put(root, 'd/a.bin', 5);
  for (const code of ['EACCES', 'EPERM', 'ENOENT', 'EBUSY']) {
    const r = await sizeOf(root, { fs: failingFs((p) => path.basename(p) === 'd', code) });
    assert.equal(r.skippedDirs, 1, code);
    assert.equal(r.bytes, 0, code);
  }
});

test('a chmod 000 directory is skipped on POSIX', { skip: process.platform === 'win32' || (process.getuid && process.getuid() === 0) }, async (t) => {
  const root = tmpTree(t);
  put(root, 'ok/a.bin', 5);
  put(root, 'locked/secret.bin', 99);
  const locked = path.join(root, 'locked');
  fs.chmodSync(locked, 0o000);
  let r;
  try {
    r = await sizeOf(root, { fs });
  } finally {
    fs.chmodSync(locked, 0o755); // before the tree is removed: that hook runs first
  }
  assert.equal(r.skippedDirs, 1);
  assert.equal(r.bytes, 5);
});

test('budget 0 returns immediately with partial: true', async (t) => {
  const root = tmpTree(t);
  put(root, 'a.bin', 10);
  put(root, 'd/b.bin', 10);
  const r = await sizeOf(root, { fs, budgetMs: 0, scanStartedAt: Date.now() });
  assert.equal(r.partial, true);
  assert.equal(r.bytes, 0);
  assert.equal(r.files, 0);
  const w = await walk(root, { fs, budgetMs: 0, scanStartedAt: Date.now() }, () => assert.fail('must not visit'));
  assert.equal(w.partial, true);
});

test('budget runs out mid-scan on the injected clock', async (t) => {
  const root = tmpTree(t);
  for (let i = 0; i < 5; i++) put(root, `d${i}/f.bin`, 10);
  let now = 1000;
  // Each directory read costs 10 ms of fake time; the budget allows roughly two reads.
  const base = fs.promises.opendir;
  const ctx = {
    fs: { ...fs, promises: { ...fs.promises, opendir: async (...a) => { now += 10; return base(...a); } } },
    clock: () => now,
    scanStartedAt: 1000,
    budgetMs: 25,
  };
  const r = await sizeOf(root, ctx);
  assert.equal(r.partial, true);
  assert.equal(r.files, 2); // reads: root (t=1010), then two dirs (1020, 1030); at 1030 elapsed 30 >= 25
});

test('a generous budget finishes with partial: false', async (t) => {
  const root = tmpTree(t);
  put(root, 'd/a.bin', 3);
  let now = 5;
  const r = await sizeOf(root, { fs, clock: () => now, scanStartedAt: 5, budgetMs: 1000 });
  assert.equal(r.partial, false);
  assert.equal(r.bytes, 3);
});

test('a symlink/junction loop does not hang and is not counted', async (t) => {
  const root = tmpTree(t);
  put(root, 'real/a.bin', 12);
  if (!tryDirLink(root, path.join(root, 'real', 'loop'))) return t.skip('cannot create directory links here');
  if (!tryDirLink(path.join(root, 'real'), path.join(root, 'alias'))) return t.skip('cannot create directory links here');
  const r = await sizeOf(root, { fs, budgetMs: 30000, scanStartedAt: Date.now() });
  assert.equal(r.bytes, 12);
  assert.equal(r.files, 1);
  assert.equal(r.partial, false);
  const seen = [];
  await walk(root, { fs }, (e) => { seen.push([e.name, e.isLink, e.isDir]); });
  assert.ok(seen.some(([n, link, dir]) => n === 'loop' && link && !dir));
  assert.ok(seen.some(([n, link, dir]) => n === 'alias' && link && !dir));
});

test('a symlinked file counts as 0 bytes and 0 files', async (t) => {
  const root = tmpTree(t);
  const f = put(root, 'big.bin', 500);
  try {
    fs.symlinkSync(f, path.join(root, 'link.bin'), 'file');
  } catch {
    return t.skip('cannot create file symlinks here');
  }
  const r = await sizeOf(root, { fs });
  assert.equal(r.bytes, 500);
  assert.equal(r.files, 1);
});

test('maxDepth: the root\'s direct children are depth 1', async (t) => {
  const root = tmpTree(t);
  put(root, 'top.bin', 1);
  put(root, 'a/mid.bin', 10);
  put(root, 'a/b/deep.bin', 100);
  assert.equal((await sizeOf(root, { fs }, { maxDepth: 1 })).bytes, 1);
  assert.equal((await sizeOf(root, { fs }, { maxDepth: 2 })).bytes, 11);
  assert.equal((await sizeOf(root, { fs }, { maxDepth: 3 })).bytes, 111);
  assert.equal((await sizeOf(root, { fs })).bytes, 111);
  assert.equal((await sizeOf(root, { fs }, { maxDepth: 0 })).bytes, 0);
});

test('sizeOf skip(entry) prunes files and directories', async (t) => {
  const root = tmpTree(t);
  put(root, 'keep.bin', 1);
  put(root, 'node_modules/x.bin', 1000);
  put(root, 'src/y.log', 50);
  put(root, 'src/z.bin', 5);
  const r = await sizeOf(root, { fs }, { skip: (e) => e.name === 'node_modules' || e.name.endsWith('.log') });
  assert.equal(r.bytes, 6);
  assert.equal(r.files, 2);
  assert.equal(r.skippedDirs, 0);
});

test('a root that is a file: sizeOf returns its size, walk visits it once', async (t) => {
  const root = tmpTree(t);
  const f = put(root, 'one.bin', 42, 5_000);
  const r = await sizeOf(f, { fs });
  assert.deepEqual(r, { bytes: 42, files: 1, newestMtimeMs: 5_000_000, skippedDirs: 0, partial: false });
  const seen = [];
  const w = await walk(f, { fs }, (e) => { seen.push(e); });
  assert.equal(seen.length, 1);
  assert.equal(seen[0].path, f);
  assert.equal(seen[0].isFile, true);
  assert.equal(seen[0].size, 42);
  assert.deepEqual(w, { partial: false, skippedDirs: 0, skippedFiles: 0 });
});

test('a missing root counts as one skipped dir and does not throw', async (t) => {
  const root = tmpTree(t);
  const gone = path.join(root, 'nope');
  assert.deepEqual(await sizeOf(gone, { fs }), { bytes: 0, files: 0, newestMtimeMs: 0, skippedDirs: 1, partial: false });
  assert.deepEqual(await walk(gone, { fs }, () => {}), { partial: false, skippedDirs: 1, skippedFiles: 0 });
});

test('walk visits entries with the documented shape; returning skip does not descend', async (t) => {
  const root = tmpTree(t);
  put(root, 'f.bin', 3, 7_000);
  put(root, 'skipme/inner.bin', 9);
  put(root, 'enter/inner2.bin', 4);
  const seen = new Map();
  const w = await walk(root, { fs }, (e) => {
    seen.set(e.name, e);
    if (e.name === 'skipme') return 'skip';
  });
  assert.deepEqual(w, { partial: false, skippedDirs: 0, skippedFiles: 0 });
  assert.deepEqual([...seen.keys()].sort(), ['enter', 'f.bin', 'inner2.bin', 'skipme']);
  const f = seen.get('f.bin');
  assert.deepEqual(Object.keys(f).sort(), ['isDir', 'isFile', 'isLink', 'mtimeMs', 'name', 'path', 'size']);
  assert.equal(f.path, path.join(root, 'f.bin'));
  assert.equal(f.size, 3);
  assert.equal(f.mtimeMs, 7_000_000);
  assert.deepEqual([f.isFile, f.isDir, f.isLink], [true, false, false]);
  const d = seen.get('enter');
  assert.deepEqual([d.isFile, d.isDir, d.isLink], [false, true, false]);
});

test('walk awaits an async visitor', async (t) => {
  const root = tmpTree(t);
  put(root, 'a.bin', 1);
  put(root, 'b.bin', 1);
  let n = 0;
  await walk(root, { fs }, async () => { await new Promise((r) => setImmediate(r)); n++; });
  assert.equal(n, 2);
});

test('never opens file contents', async (t) => {
  const root = tmpTree(t);
  put(root, 'a/b.bin', 3);
  const touched = [];
  const guarded = {
    ...fs,
    promises: { ...fs.promises, open: async () => { touched.push('open'); throw new Error('no'); }, readFile: async () => { touched.push('readFile'); throw new Error('no'); } },
    openSync: () => { touched.push('openSync'); throw new Error('no'); },
    readFileSync: () => { touched.push('readFileSync'); throw new Error('no'); },
  };
  const r = await sizeOf(root, { fs: guarded });
  assert.equal(r.bytes, 3);
  assert.deepEqual(touched, []);
});

// opendir wrapper that records every handle it hands out.
function trackingFs(handles) {
  return {
    ...fs,
    promises: {
      ...fs.promises,
      opendir: async (...a) => {
        const h = await fs.promises.opendir(...a);
        handles.push(h);
        return h;
      },
    },
  };
}

async function assertAllClosed(handles) {
  assert.ok(handles.length > 0);
  for (const h of handles) await assert.rejects(h.close(), { code: 'ERR_DIR_CLOSED' });
}

test('a throwing sync visitor inside a directory rejects walk and closes the handle', async (t) => {
  const root = tmpTree(t);
  put(root, 'd/a.bin', 1);
  put(root, 'd/b.bin', 1);
  const handles = [];
  await assert.rejects(
    walk(root, { fs: trackingFs(handles) }, (e) => { if (e.name === 'a.bin' || e.name === 'b.bin') throw new Error('visitor boom'); }),
    { message: 'visitor boom' },
  );
  await assertAllClosed(handles);
});

test('a rejecting async visitor inside a directory rejects walk and closes the handle', async (t) => {
  const root = tmpTree(t);
  put(root, 'd/a.bin', 1);
  const handles = [];
  await assert.rejects(
    walk(root, { fs: trackingFs(handles) }, async (e) => {
      await new Promise((r) => setImmediate(r));
      if (e.name === 'a.bin') throw new Error('async boom');
    }),
    { message: 'async boom' },
  );
  await assertAllClosed(handles);
});

test('a throwing skip predicate inside a directory rejects sizeOf and closes the handle', async (t) => {
  const root = tmpTree(t);
  put(root, 'd/a.bin', 1);
  const handles = [];
  await assert.rejects(
    sizeOf(root, { fs: trackingFs(handles) }, { skip: (e) => { if (e.name === 'a.bin') throw new Error('skip boom'); return false; } }),
    { message: 'skip boom' },
  );
  await assertAllClosed(handles);
});

test('maxDepth: an expired budget is not partial when nothing was cut', async (t) => {
  const root = tmpTree(t);
  put(root, 'top.bin', 1);
  put(root, 'd/inner.bin', 10); // beyond maxDepth 1, never read, and not "cut" by the budget
  let now = 1000;
  const base = fs.promises.opendir;
  const ctx = {
    fs: { ...fs, promises: { ...fs.promises, opendir: async (...a) => { now += 10; return base(...a); } } },
    clock: () => now,
    scanStartedAt: 1000,
    budgetMs: 5,
  };
  const r = await sizeOf(root, ctx, { maxDepth: 1 });
  assert.equal(r.bytes, 1);
  assert.equal(r.partial, false);
  // maxDepth 0 reads nothing at all, so even a zero budget cuts nothing
  assert.equal((await sizeOf(root, { fs, budgetMs: 0, scanStartedAt: Date.now() }, { maxDepth: 0 })).partial, false);
});

test('a very deep tree is sized correctly (virtual fs, 1500 levels, smoke check)', async () => {
  const DEPTH = 1500;
  const norm = (p) => p.replace(/\\/g, '/');
  const levelOf = (p) => (norm(p).length - '/root'.length) / 2; // dirs are /root/d/d/...
  const stubFs = {
    promises: {
      lstat: async (p) => {
        const isDir = !norm(p).endsWith('/leaf');
        return { size: isDir ? 0 : 8, mtimeMs: 1, isDirectory: () => isDir, isFile: () => !isDir, isSymbolicLink: () => false };
      },
      opendir: async (p) => {
        const lvl = levelOf(p);
        const name = lvl >= DEPTH ? 'leaf' : 'd';
        const dirent = { name, isDirectory: () => name !== 'leaf', isFile: () => name === 'leaf', isSymbolicLink: () => false };
        return { async *[Symbol.asyncIterator]() { yield dirent; } };
      },
    },
  };
  const r = await sizeOf('/root', { fs: stubFs });
  assert.equal(r.bytes, 8);
  assert.equal(r.files, 1);
  assert.equal(r.partial, false);
});

test('a file that cannot be stat-ed is counted as skippedFiles; one that vanished is not', async (t) => {
  const root = tmpTree(t);
  put(root, 'a.bin', 1);
  put(root, 'locked.bin', 2);
  put(root, 'gone.bin', 3);
  const stub = {
    ...fs,
    promises: {
      ...fs.promises,
      lstat: async (p, ...rest) => {
        const code = path.basename(p) === 'locked.bin' ? 'EPERM' : path.basename(p) === 'gone.bin' ? 'ENOENT' : null;
        if (code) throw Object.assign(new Error(code), { code });
        return fs.promises.lstat(p, ...rest);
      },
    },
  };
  const seen = [];
  const r = await walk(root, { fs: stub }, (e) => { seen.push(e.name); });
  assert.deepEqual(seen, ['a.bin']);
  assert.deepEqual(r, { partial: false, skippedDirs: 0, skippedFiles: 1 });
});

test('the budget also stops the walk inside one large folder', async (t) => {
  const root = tmpTree(t);
  for (let i = 0; i < 600; i++) put(root, `f${i}.bin`, 1);
  let now = 0;
  const base = fs.promises.lstat;
  const ctx = {
    fs: { ...fs, promises: { ...fs.promises, lstat: async (...a) => { now += 10; return base(...a); } } },
    clock: () => now,
    scanStartedAt: 0,
    budgetMs: 55,
  };
  const r = await sizeOf(root, ctx);
  assert.equal(r.partial, true);
  assert.ok(r.files > 0 && r.files < 300, `${r.files} files`);
});
