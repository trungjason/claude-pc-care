'use strict';
// Quarantine: move items aside on the same volume (spec 6.3), restore them, list and purge.
// Nothing is ever purged automatically; purge is always an explicit call.
//
// Layout:   <root>/<run-id>/<finding-id>/<name>   and   <root>/<run-id>/manifest.json
// Roots:    <volume root>/.pc-care-quarantine, else <data dir>/quarantine when home is on that volume.
// Index:    paths(env).quarantineIndex = { roots: [...] }; every root used is recorded there.
// ctx:      { env, platform, home, now, fs } (fs and now default to the real ones).
//           ctx.volumeRoot overrides the volume root folder (tests use it to stay inside a temp dir).
const nodeFs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { execFileSync } = require('child_process');
const { home: dataHome, paths } = require('./home');
const { volumeOf, volumeRootOf } = require('./volume');
const { normalizeTarget } = require('./protect');
const { checkRunId, runDir } = require('./runs');
const { pathRefusal } = require('./signature');

const HASH_MAX_BYTES = 100 * 2 ** 20;
const QUARANTINE_DIR = '.pc-care-quarantine';
const MANIFEST = 'manifest.json';
const PUT_BACK = 'put-back.json';
const SEALED = '.quarantined';
const DAY_MS = 24 * 60 * 60 * 1000;

const fsOf = (ctx) => ctx.fs || nodeFs;
const platformOf = (ctx) => ctx.platform || process.platform;
const pathFor = (ctx) => (platformOf(ctx) === 'win32' ? path.win32 : path.posix);
const nowOf = (ctx) => ctx.now || new Date();
const folds = (ctx) => platformOf(ctx) === 'win32' || platformOf(ctx) === 'darwin';
const keyOf = (ctx, p) => (folds(ctx) ? p.toLowerCase() : p);

function coded(code, message) {
  return Object.assign(new Error(message), { code });
}

function checkFindingId(id) {
  if (typeof id !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(id)) throw new Error('invalid finding id');
}

const isRunId = (s) => {
  try {
    checkRunId(s);
    return true;
  } catch {
    return false;
  }
};

// child is strictly inside parent (never equal to it).
function within(P, parent, child) {
  const rel = P.relative(parent, child);
  return rel !== '' && rel !== '..' && !rel.startsWith('..' + P.sep) && !P.isAbsolute(rel);
}

const exists = (fs, p) => {
  try {
    fs.lstatSync(p);
    return true;
  } catch {
    return false;
  }
};

// Write to a temp file, then rename over the target, so a reader never sees half a file.
function writeAtomic(fs, dst, data) {
  fs.mkdirSync(path.dirname(dst), { recursive: true });
  const tmp = `${dst}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, data, { mode: 0o600 });
  fs.renameSync(tmp, dst);
}

// ---- index of roots ----

// A root pc-care itself creates: a `.pc-care-quarantine` folder, or <data dir>/quarantine.
function isKnownRoot(root, ctx) {
  const P = pathFor(ctx);
  if (typeof root !== 'string' || !P.isAbsolute(root)) return false;
  if (keyOf(ctx, P.basename(root)) === QUARANTINE_DIR) return true;
  return keyOf(ctx, P.resolve(root)) === keyOf(ctx, P.resolve(P.join(dataHome(ctx.env), 'quarantine')));
}

// The raw index, or null when missing/unreadable.
function readIndex(ctx) {
  try {
    const idx = JSON.parse(fsOf(ctx).readFileSync(paths(ctx.env).quarantineIndex, 'utf8'));
    return idx && Array.isArray(idx.roots) ? idx : null;
  } catch {
    return null;
  }
}

// Recorded roots that are quarantine roots, deduplicated.
function indexRoots(ctx) {
  const idx = readIndex(ctx);
  const seen = new Set();
  const out = [];
  for (const r of idx ? idx.roots : []) {
    if (!isKnownRoot(r, ctx) || seen.has(keyOf(ctx, r))) continue;
    seen.add(keyOf(ctx, r));
    out.push(r);
  }
  return out;
}

function recordRoot(root, ctx) {
  const fs = fsOf(ctx);
  const file = paths(ctx.env).quarantineIndex;
  const idx = readIndex(ctx);
  if (idx && idx.roots.some((r) => typeof r === 'string' && keyOf(ctx, r) === keyOf(ctx, root))) return;
  if (!idx && exists(fs, file)) fs.copyFileSync(file, file + '.bad'); // keep an unreadable index, do not lose its roots
  writeAtomic(fs, file, JSON.stringify({ roots: [...(idx ? idx.roots : []), root] }, null, 2));
}

// ---- roots ----

function quarantineCandidates(p, ctx) {
  const P = pathFor(ctx);
  const o = { platform: platformOf(ctx), fs: fsOf(ctx) };
  const parent = P.dirname(P.resolve(p)); // a rename stays on the volume of the entry's folder
  const out = [P.join(ctx.volumeRoot || volumeRootOf(parent, o), QUARANTINE_DIR)];
  const data = P.join(dataHome(ctx.env), 'quarantine');
  const vol = volumeOf(parent, o);
  if (vol && volumeOf(data, o) === vol) out.push(data);
  return out;
}

function hideOnWindows(root, ctx) {
  if (platformOf(ctx) !== 'win32' || process.platform !== 'win32') return;
  try {
    execFileSync('attrib', ['+h', root], { timeout: 60000, windowsHide: true, stdio: 'ignore' });
  } catch {
    // best effort
  }
}

// A real folder (not a link) we can create and write to.
function usable(root, ctx) {
  const fs = fsOf(ctx);
  try {
    const existed = exists(fs, root);
    fs.mkdirSync(root, { recursive: true });
    if (!fs.lstatSync(root).isDirectory()) return false;
    fs.accessSync(root, nodeFs.constants.W_OK);
    recordRoot(root, ctx);
    if (!existed) hideOnWindows(root, ctx);
    return true;
  } catch {
    return false;
  }
}

function quarantineRoot(p, ctx) {
  for (const root of quarantineCandidates(p, ctx)) if (usable(root, ctx)) return root;
  return null;
}

// ---- sizes and hashes ----

// Bytes in a tree, counting files and links by lstat (links are never followed).
function sizeOf(fs, P, p) {
  const st = fs.lstatSync(p);
  if (!st.isDirectory()) return st.size;
  let total = 0;
  for (const name of fs.readdirSync(p)) total += sizeOf(fs, P, P.join(p, name));
  return total;
}

// Streamed, so a big file is never held in memory.
function sha256File(fs, file) {
  const hash = crypto.createHash('sha256');
  const buf = Buffer.allocUnsafe(1 << 20);
  const fd = fs.openSync(file, 'r');
  try {
    for (;;) {
      const n = fs.readSync(fd, buf, 0, buf.length, null);
      if (n === 0) break;
      hash.update(buf.subarray(0, n));
    }
  } finally {
    fs.closeSync(fd);
  }
  return hash.digest('hex');
}

// ---- manifest ----

// null when there is none; throws when it exists but cannot be read (never overwrite it then).
function readManifest(fs, file) {
  let raw;
  try {
    raw = fs.readFileSync(file, 'utf8');
  } catch (e) {
    if (e.code === 'ENOENT') return null;
    throw e;
  }
  const m = JSON.parse(raw);
  if (!Array.isArray(m)) throw new Error('manifest is not a list');
  return m;
}

// Did the move of this record happen? The mark is still there when the process ended around the move.
const isMoved = (fs, e) => !e.moving || exists(fs, e.stored);

const writeManifest = (fs, file, entries) => writeAtomic(fs, file, JSON.stringify(entries, null, 2));

// ---- quarantine ----

// `security`: a restore of the whole run leaves it where it is, only its own id brings it back.
// `seal` (one file): stored under a name no program opens by itself and, off Windows, without any permission.
function quarantineItem({ src, runId, findingId, ctx, security = false, seal = false }) {
  checkRunId(runId);
  checkFindingId(findingId);
  const fs = fsOf(ctx);
  const P = pathFor(ctx);
  const target = normalizeTarget(src, platformOf(ctx));
  if (typeof target !== 'string' || !target) throw new Error('src must be a path');
  const st = fs.lstatSync(target); // the entry itself: a link is moved as a link
  const name = P.basename(target);
  if (!name) throw new Error('refusing to quarantine a volume root');

  const root = quarantineRoot(target, ctx);
  if (!root) throw coded('E_NO_QUARANTINE', `no writable quarantine location on the same volume as ${target}`);
  for (const r of new Set([root, ...indexRoots(ctx)])) {
    const a = P.resolve(r);
    const b = P.resolve(target);
    if (keyOf(ctx, a) === keyOf(ctx, b) || within(P, a, b) || within(P, b, a)) {
      throw coded('E_IN_QUARANTINE', 'that path is, is inside, or contains a quarantine folder');
    }
  }

  const sizeBytes = sizeOf(fs, P, target);
  // never through a link: chmod would change the file it leads to
  const locks = seal && platformOf(ctx) !== 'win32' && st.isFile();
  const sha256 = st.isFile() && sizeBytes <= HASH_MAX_BYTES ? sha256File(fs, target) : undefined;
  // the time of its last change right before the move, which sets a new one: with it a file swapped before the move
  // or while its hash was taken is told from the one that was scanned
  const now = fs.lstatSync(target);
  const ctimeMs = st.isFile() && Number.isFinite(now.ctimeMs) ? now.ctimeMs : undefined;

  const batch = P.join(root, runId);
  const dir = P.join(batch, findingId);
  fs.mkdirSync(dir, { recursive: true });
  const suffix = seal ? SEALED : '';
  let stored = P.join(dir, name + suffix);
  for (let n = 1; exists(fs, stored); n++) stored = P.join(dir, `${name}.${n}${suffix}`);

  const undo = () => {
    for (const d of [dir, batch]) {
      try {
        fs.rmdirSync(d); // only if empty
      } catch {
        // not empty or already gone
      }
    }
  };
  // The record comes before the move, marked: whenever the process ends, what is in the batch is known to restore,
  // list and purge. A marked record without its item is a move that never happened (see isMoved).
  const manifestFile = P.join(batch, MANIFEST);
  let entries;
  const entry = {
    findingId, original: target, stored, sizeBytes, ...(sha256 ? { sha256 } : {}), ...(ctimeMs === undefined ? {} : { ctimeMs }), movedAt: nowOf(ctx).toISOString(),
    ...(security ? { security: true } : {}), ...(locks ? { mode: st.mode & 0o7777 } : {}),
  };
  try {
    // a marked record without its item would come to life with this one, as they share a place
    entries = (readManifest(fs, manifestFile) || []).filter((e) => !e || isMoved(fs, e));
    writeManifest(fs, manifestFile, [...entries, { ...entry, moving: true }]);
  } catch (e) {
    undo();
    throw e;
  }
  try {
    // writing the record took time: the last change is read again
    const last = fs.lstatSync(target);
    if (ctimeMs !== undefined && Number.isFinite(last.ctimeMs)) entry.ctimeMs = last.ctimeMs;
    fs.renameSync(target, stored);
  } catch (e) {
    try {
      if (entries.length > 0) writeManifest(fs, manifestFile, entries);
      else fs.unlinkSync(manifestFile);
    } catch {
      // the marked record stays: without its item it counts for nothing
    }
    undo();
    if (e.code === 'EXDEV') throw coded('E_CROSS_VOLUME', `cannot move ${target} to quarantine: different volume`);
    throw e;
  }
  try {
    writeManifest(fs, manifestFile, [...entries, entry]);
  } catch {
    // the marked record says the same
  }
  let unlocked = false;
  if (locks) {
    try {
      fs.chmodSync(stored, 0);
    } catch {
      unlocked = true; // it is aside all the same; the caller says so
    }
  }
  return { stored, sizeBytes, ...(sha256 ? { sha256 } : {}), ...(unlocked ? { unlocked } : {}) };
}

// ---- restore ----

// When a file that was just put back last changed: a later change of it has another time.
function changeTime(fs, p) {
  try {
    const st = fs.lstatSync(p);
    return st.isFile() && Number.isFinite(st.ctimeMs) ? { restoredCtimeMs: st.ctimeMs } : {};
  } catch {
    return {};
  }
}

function restoreEntry(e, batch, ctx) {
  const fs = fsOf(ctx);
  const P = pathFor(ctx);
  if (typeof e.original !== 'string' || !P.isAbsolute(e.original) || typeof e.stored !== 'string') {
    return { failed: 'manifest entry is malformed' };
  }
  // looking there would contact another computer
  if (e.security && pathRefusal(e.original, platformOf(ctx)) === 'network') return { failed: 'its original place is on another computer' };
  if (!within(P, batch, e.stored)) return { failed: 'stored path is outside the quarantine batch' };
  if (!exists(fs, e.stored)) return { failed: 'stored copy is missing' };
  let dest = e.original;
  for (let n = 1; exists(fs, dest); n++) dest = `${e.original}.restored-${n}`;
  try {
    fs.mkdirSync(P.dirname(dest), { recursive: true });
    fs.renameSync(e.stored, dest);
  } catch (err) {
    return { failed: err.code === 'EXDEV' ? 'cannot move back across volumes' : err.code || err.message };
  }
  if (Number.isInteger(e.mode)) {
    try {
      fs.chmodSync(dest, e.mode);
    } catch (err) {
      return { dest, why: `it is back at ${dest}, but its permissions (${e.mode.toString(8)}) could not be set: ${err.code || err.message}` };
    }
  }
  return { dest };
}

// The entries of what was put back, kept in the run's own folder: the manifest goes with the last item, and the hash
// taken at the move is what tells later that a file is still the one that was found (lib/evidence.js).
const putBackFile = (runId, ctx) => path.join(runDir(ctx.env, runId), PUT_BACK);

// null when there is no list, or none that can be read
function readPutBack(runId, ctx) {
  try {
    return readManifest(fsOf(ctx), putBackFile(runId, ctx));
  } catch {
    return null;
  }
}

const sameMove = (a, b) => a.stored === b.stored && a.movedAt === b.movedAt && a.ctimeMs === b.ctimeMs;

// Is each of the entries on record, or not needed there? A run without its folder has no findings to tell about.
function keepPutBack(runId, entries, ctx) {
  const fs = fsOf(ctx);
  if (!exists(fs, runDir(ctx.env, runId))) return true;
  const known = readPutBack(runId, ctx) || [];
  const fresh = entries.filter((e) => !known.some((k) => k && sameMove(k, e)));
  try {
    if (fresh.length > 0) writeManifest(fs, putBackFile(runId, ctx), [...known, ...fresh]);
    return true;
  } catch {
    return false;
  }
}

// After the last item left, drop the leftover empty folders and the manifest. Best effort, never recursive.
function tidyBatch(fs, P, batch) {
  try {
    for (const d of fs.readdirSync(batch, { withFileTypes: true })) {
      if (d.isDirectory()) fs.rmdirSync(P.join(batch, d.name));
    }
    fs.unlinkSync(P.join(batch, MANIFEST));
    fs.rmdirSync(batch);
  } catch {
    // something is left in there: keep it
  }
}

// -> { restored, renamed, failed, held? }. held: ids of security items, which are only put back when named.
function restore({ runId, ids, ctx }) {
  checkRunId(runId);
  const fs = fsOf(ctx);
  const P = pathFor(ctx);
  const result = { restored: [], renamed: [], failed: [] };
  const want = Array.isArray(ids) && ids.length > 0 ? new Set(ids.map(String)) : null;
  const matched = new Set();
  for (const root of indexRoots(ctx)) {
    const batch = P.join(root, runId);
    const file = P.join(batch, MANIFEST);
    let entries;
    try {
      entries = readManifest(fs, file);
    } catch {
      result.failed.push({ id: '*', reason: `manifest unreadable: ${file}` });
      continue;
    }
    if (!entries) continue;
    entries = entries.filter((e) => !e || isMoved(fs, e));
    let changed = false;
    try {
      for (const e of entries) {
        if (!e || e.restoredAt || (want && !want.has(e.findingId))) continue;
        matched.add(e.findingId);
        if (e.security && !want) {
          result.held = [...new Set([...(result.held || []), e.findingId])];
          continue;
        }
        const r = restoreEntry(e, batch, ctx);
        if (r.failed) {
          result.failed.push({ id: e.findingId, reason: r.failed });
          continue;
        }
        e.restoredAt = nowOf(ctx).toISOString();
        Object.assign(e, changeTime(fs, r.dest));
        changed = true;
        if (r.why) result.failed.push({ id: e.findingId, reason: r.why });
        if (r.dest === e.original) result.restored.push(e.original);
        else result.renamed.push({ from: e.original, to: r.dest });
      }
    } finally {
      if (changed) writeManifest(fs, file, entries);
    }
    const kept = !changed || keepPutBack(runId, entries.filter((e) => e && e.restoredAt), ctx);
    if (kept && entries.every((e) => e && e.restoredAt)) tidyBatch(fs, P, batch);
  }
  if (want) {
    for (const id of want) if (!matched.has(id)) result.failed.push({ id, reason: 'not in quarantine' });
  }
  return result;
}

// ---- list / purge ----

// What a run moved aside for one finding: its manifest entries, the newest first, restored ones included. Those also
// come from the run's own record, as their manifest may be gone.
function quarantinedOf({ runId, findingId, ctx }) {
  checkRunId(runId);
  const fs = fsOf(ctx);
  const P = pathFor(ctx);
  const out = [];
  for (const root of indexRoots(ctx)) {
    const batch = P.join(root, runId);
    let entries = null;
    try {
      entries = readManifest(fs, P.join(batch, MANIFEST));
    } catch {
      // unreadable: nothing is known from it
    }
    for (const e of entries || []) {
      if (e && e.findingId === findingId && typeof e.original === 'string' && typeof e.stored === 'string' && within(P, batch, e.stored) && isMoved(fs, e)) out.push(e);
    }
  }
  for (const e of readPutBack(runId, ctx) || []) {
    if (!e || !e.restoredAt || e.findingId !== findingId || typeof e.original !== 'string') continue;
    if (!out.some((x) => sameMove(x, e))) out.push(e);
  }
  return out.sort((a, b) => (Date.parse(b.movedAt) || 0) - (Date.parse(a.movedAt) || 0));
}

function listQuarantine(ctx) {
  const fs = fsOf(ctx);
  const P = pathFor(ctx);
  const out = [];
  for (const root of indexRoots(ctx)) {
    let dirs;
    try {
      dirs = fs.readdirSync(root, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const d of dirs) {
      if (!d.isDirectory() || !isRunId(d.name)) continue; // links and stray files are not batches
      const batch = P.join(root, d.name);
      let entries = null;
      try {
        entries = readManifest(fs, P.join(batch, MANIFEST));
      } catch {
        // unreadable manifest: measure the folder instead
      }
      let sizeBytes;
      let moved;
      let security = false; // does it hold something a security run took away?
      if (entries) {
        const pending = entries.filter((e) => e && !e.restoredAt && isMoved(fs, e));
        if (pending.length === 0) continue; // everything was restored
        security = pending.some((e) => e.security);
        sizeBytes = pending.reduce((s, e) => s + (Number(e.sizeBytes) || 0), 0);
        moved = Math.max(...pending.map((e) => Date.parse(e.movedAt)).filter(Number.isFinite));
      }
      try {
        if (sizeBytes === undefined) sizeBytes = sizeOf(fs, P, batch);
        if (!Number.isFinite(moved)) moved = fs.lstatSync(batch).mtimeMs;
      } catch {
        continue;
      }
      out.push({ runId: d.name, root, sizeBytes, movedAt: new Date(moved).toISOString(), ...(security ? { security } : {}) });
    }
  }
  return out.sort((a, b) => (a.movedAt < b.movedAt ? -1 : a.movedAt > b.movedAt ? 1 : a.runId < b.runId ? -1 : 1));
}

function listOld(ctx, days = 30) {
  const cutoff = nowOf(ctx).getTime() - days * DAY_MS;
  return listQuarantine(ctx).filter((b) => Date.parse(b.movedAt) <= cutoff);
}

// Delete a tree by lstat, never following a link; adds the bytes of every removed non-folder to acc.
function removeTree(fs, P, p, acc) {
  const st = fs.lstatSync(p);
  if (st.isDirectory()) {
    for (const name of fs.readdirSync(p)) removeTree(fs, P, P.join(p, name), acc);
    fs.rmdirSync(p);
    return;
  }
  try {
    fs.unlinkSync(p);
  } catch (e) {
    if (!st.isSymbolicLink()) throw e;
    fs.rmdirSync(p); // a Windows folder link is removed as a folder, the link only
  }
  acc.bytes += st.size;
}

function removeBatch(root, runId, ctx, acc) {
  const fs = fsOf(ctx);
  const P = pathFor(ctx);
  const real = fs.realpathSync.native || fs.realpathSync;
  const batch = P.join(root, runId);
  if (!fs.lstatSync(batch).isDirectory()) throw new Error('batch folder is not a plain folder'); // a link
  if (!within(P, real(root), real(batch))) throw new Error('batch folder resolves outside its quarantine root');
  // The manifest is bookkeeping: freedBytes is the quarantined data, the number `list` showed.
  // It goes last: what is left when a deletion fails can still be put back.
  const names = fs.readdirSync(batch);
  for (const name of names.filter((n) => n !== MANIFEST)) removeTree(fs, P, P.join(batch, name), acc);
  if (names.includes(MANIFEST)) removeTree(fs, P, P.join(batch, MANIFEST), { bytes: 0 });
  fs.rmdirSync(batch);
}

function purge({ runId, olderThanDays, ctx }) {
  if ((runId === undefined) === (olderThanDays === undefined)) throw new Error('give exactly one of runId, olderThanDays');
  if (runId !== undefined) checkRunId(runId);
  else if (typeof olderThanDays !== 'number' || !Number.isFinite(olderThanDays) || olderThanDays < 0) {
    throw new Error('olderThanDays must be a number of days, zero or more');
  }
  const batches = runId !== undefined ? listQuarantine(ctx).filter((b) => b.runId === runId) : listOld(ctx, olderThanDays);
  const acc = { bytes: 0 };
  const purged = [];
  const failed = [];
  for (const b of batches) {
    try {
      removeBatch(b.root, b.runId, ctx, acc);
      purged.push(b.runId);
    } catch (e) {
      failed.push({ runId: b.runId, reason: e.code || e.message });
    }
  }
  return { freedBytes: acc.bytes, purged, failed };
}

module.exports = {
  sha256File,
  quarantineRoot,
  quarantineCandidates,
  quarantineItem,
  restore,
  listQuarantine, quarantinedOf,
  listOld,
  purge,
  HASH_MAX_BYTES,
};
