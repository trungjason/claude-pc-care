'use strict';
// Duplicate large files (spec 7.2, "duplicates") -> your-call findings, one per group of identical files.
// Read-only: files above the size threshold are grouped by size, then by a SHA-256 of their start and end,
// then by the SHA-256 of the whole file, streamed in chunks (nothing is kept but the digests). A file that
// changes or cannot be read while it is hashed is dropped. Rulings: one walk shared with the other scanners
// (L6); a hard link to the same file is not a duplicate, and the copy that is kept (newest modified time) is
// named in the reasons and never listed in `paths` (L10); online-only placeholders are never hashed (L8).
// A file another scanner already offers (inside a folder a caches.json entry covers, or an old installer in
// Downloads) takes no part: it is never a copy and never the one kept (R-b), so no content has every copy offered.
const crypto = require('crypto');
const { budgetCheck } = require('../walk');
const { findingId } = require('../../findings');
const { cleanText } = require('../../text');
const { formatBytes } = require('../../report');
const { getTree, installNote, walkNotes } = require('./tree');
const { coveredPaths } = require('./caches');
const { downloadCandidates } = require('./downloads');
const { pathFor, fsOf, keyOf, insideKey, inspectFile, makeGuard } = require('./common');

const DEFAULT_MIN_BYTES = 50 * 2 ** 20;
const CHUNK = 1 << 20;

// -> { hex } | { budget: true } | { error: true }. `sample` hashes only the first and last chunk.
async function hashFile(fs, p, size, { sample, overBudget }) {
  if (!fs.promises || typeof fs.promises.open !== 'function') return { error: true };
  let fh;
  try {
    fh = await fs.promises.open(p, 'r');
    const hash = crypto.createHash('sha256');
    const buf = Buffer.allocUnsafe(CHUNK);
    const ranges = sample && size > 2 * CHUNK ? [[0, CHUNK], [size - CHUNK, size]] : [[0, size]];
    for (const [from, to] of ranges) {
      let pos = from;
      while (pos < to) {
        if (overBudget()) return { budget: true };
        const want = Math.min(CHUNK, to - pos);
        const { bytesRead } = await fh.read(buf, 0, want, pos);
        if (bytesRead === 0) return { error: true }; // shorter than it said: it changed
        hash.update(buf.subarray(0, bytesRead));
        pos += bytesRead;
      }
    }
    return { hex: hash.digest('hex') };
  } catch {
    return { error: true };
  } finally {
    if (fh) await fh.close().catch(() => {});
  }
}

const COVERED = new WeakMap();

// (path) -> true when another scanner offers it: inside a folder a caches.json entry covers, or an old installer
// in Downloads. Read once per scan (and per set of entries; only tests pass their own).
function coverageOf(ctx, entries) {
  const list = COVERED.get(ctx) || [];
  COVERED.set(ctx, list);
  let hit = list.find((m) => m.entries === entries);
  if (!hit) {
    hit = {
      entries,
      promise: (async () => {
        const platform = ctx.platform;
        const folders = await coveredPaths(ctx, { entries });
        const dirs = folders.map((c) => keyOf(c.path, platform));
        const downloads = await downloadCandidates(ctx);
        const files = new Set(downloads.map((c) => keyOf(c.path, platform)));
        const covered = (p) => {
          const k = keyOf(p, platform);
          return files.has(k) || dirs.some((d) => insideKey(k, d, platform));
        };
        // what is behind the answer, for the large-file scanner
        covered.folders = folders;
        covered.downloads = downloads;
        return covered;
      })(),
    };
    list.push(hit);
  }
  return hit.promise;
}

const MEMO = new WeakMap();

// Groups of identical files, once per scan and threshold. A run with a lower threshold already done is reused.
// -> { groups, partial, uncompared }:
//   uncompared  same-size files that were not fully compared (read error, changed meanwhile, budget): nothing is
//               known about them, so large files leaves them out too.
function duplicateGroups(ctx, minBytes = DEFAULT_MIN_BYTES, entries) {
  const memo = MEMO.get(ctx) || [];
  MEMO.set(ctx, memo);
  const hit = memo.find((m) => m.minBytes <= minBytes && m.entries === entries);
  if (hit) {
    return hit.promise.then((r) => ({
      ...r,
      groups: r.groups.filter((g) => g.size >= minBytes),
      uncompared: r.uncompared.filter((f) => f.size >= minBytes),
    }));
  }
  const entry = { minBytes, entries, promise: findGroups(ctx, minBytes, entries) };
  memo.push(entry);
  return entry.promise;
}

async function findGroups(ctx, minBytes, entries) {
  const tree = await getTree(ctx, minBytes);
  const fs = fsOf(ctx);
  const overBudget = budgetCheck(ctx);
  const covered = await coverageOf(ctx, entries);
  const out = { groups: [], partial: tree.partial, uncompared: [] };
  const bySize = new Map();
  for (const f of tree.files) {
    if (f.size < minBytes) continue;
    if (!bySize.has(f.size)) bySize.set(f.size, []);
    bySize.get(f.size).push(f);
  }
  const sizes = [...bySize.keys()].filter((s) => bySize.get(s).length > 1).sort((a, b) => b - a);
  // Every file of a size shared by two or more is unknown until it has been compared to the end.
  const pending = new Map(); // path -> size
  for (const size of sizes) for (const f of bySize.get(size)) pending.set(f.path, size);
  const settle = (list) => { for (const f of list) pending.delete(f.path); };
  const finish = () => {
    out.uncompared = [...pending].map(([p, size]) => ({ path: p, size }));
    return out;
  };
  for (const size of sizes) {
    if (overBudget()) {
      out.partial = true;
      break;
    }
    // Real files only, and one entry per file on disk (hard links share a device and an inode).
    const files = [];
    const seen = new Set();
    for (const f of bySize.get(size).sort((a, b) => (a.path < b.path ? -1 : 1))) {
      const info = await inspectFile(ctx, f.path);
      if (!info || info.size !== size) {
        settle([f]); // not a plain file any more: nothing to compare
        continue;
      }
      const id = info.ino && info.ino !== '0' ? `${info.dev}:${info.ino}` : null;
      if (id && seen.has(id)) {
        settle([f]); // another name of a file already in the list
        continue;
      }
      if (id) seen.add(id);
      files.push({ path: f.path, size, mtimeMs: info.mtimeMs, nlink: info.nlink, covered: covered(f.path) });
    }
    if (files.length < 2) {
      settle(files);
      continue;
    }

    let errored = false; // a file of this size could not be read, or changed: nothing of this size is settled
    const digest = async (list, sample) => {
      const by = new Map();
      for (const f of list) {
        const h = await hashFile(fs, f.path, size, { sample, overBudget });
        if (h.budget) return null;
        if (h.error) {
          errored = true;
          continue;
        }
        if (!by.has(h.hex)) by.set(h.hex, []);
        by.get(h.hex).push(f);
      }
      return by;
    };
    const sampled = await digest(files, true);
    if (sampled === null) {
      out.partial = true;
      break;
    }
    let stop = false;
    for (const group of sampled.values()) {
      if (group.length < 2) {
        settle(group); // its start and end match nothing else
        continue;
      }
      const full = await digest(group, false);
      if (full === null) {
        stop = true;
        break;
      }
      for (const [hex, same] of full) {
        if (same.length < 2) {
          settle(same); // compared to the end: unique
          continue;
        }
        // A file changed while being hashed is dropped: look at it again afterwards.
        const stable = [];
        for (const f of same) {
          const again = await inspectFile(ctx, f.path);
          if (again && again.size === size && again.mtimeMs === f.mtimeMs) stable.push(f);
        }
        if (stable.length < same.length) errored = true; // changed meanwhile: they stay uncompared
        if (stable.length < 2) continue;
        settle(stable);
        // A file another scanner offers is never a copy and never the one kept.
        const offerable = stable.filter((f) => !f.covered);
        if (offerable.length >= 2) out.groups.push({ hex, size, files: offerable });
      }
    }
    if (errored) for (const f of files) pending.set(f.path, size); // what was left to compare with is unknown
    if (stop) {
      out.partial = true;
      break;
    }
  }
  return finish();
}

// -> the sentences saying what the comparison did not finish.
function compareNotes(tree, dup) {
  const notes = [];
  if (dup.partial && !tree.partial) notes.push('The time budget ran out before every file of the same size was compared.');
  else if (!dup.partial && dup.uncompared.length > 0) notes.push(`${dup.uncompared.length} file${dup.uncompared.length === 1 ? '' : 's'} could not be compared (unreadable, or changed while being read).`);
  return notes;
}

// -> { findings, partial, notes }
async function listDuplicates(ctx, minBytes, entries) {
  const P = pathFor(ctx.platform);
  const tree = await getTree(ctx, minBytes);
  const blocked = installNote(tree, 'Duplicate files were');
  if (blocked) return { findings: [], partial: true, notes: [blocked] };
  const dup = await duplicateGroups(ctx, minBytes, entries);
  const { groups, partial } = dup;
  const notes = [...walkNotes(tree), ...compareNotes(tree, dup)];
  const findings = [];
  for (const g of groups) {
    const ordered = [...g.files].sort((a, b) => b.mtimeMs - a.mtimeMs || (a.path < b.path ? -1 : 1));
    const [kept, ...rest] = ordered;
    const finding = { kind: 'duplicate', tier: 'yours', confidence: 'high', actions: [{ type: 'quarantine', reversible: true }] };
    const guard = makeGuard(ctx, finding);
    const copies = [];
    let needsId = false;
    for (const c of rest) {
      if (c.nlink > 1) continue; // another name for the same data stays behind: removing this one frees nothing
      const r = guard(c.path);
      if (!r.ok) continue; // act would refuse it
      if (!r.bulkOk) needsId = true;
      copies.push({ path: c.path, size: g.size, mtimeMs: c.mtimeMs });
    }
    if (copies.length === 0) continue;
    const reasons = [
      `Identical content (full SHA-256 match) to the copy kept at ${cleanText(kept.path, 260)}.`,
      'The copy with the newest modified date is the one kept; only the other copies are listed.',
      'Moved to quarantine first, so it can be restored until you empty the quarantine.',
    ];
    if (needsId) reasons.push('Some copies sit in a personal folder: a tier pick will not take them, name its id to include it.');
    const f = {
      id: findingId('duplicate', `${g.hex}:${g.size}`),
      skill: 'disk-cleanup',
      kind: 'duplicate',
      category: 'duplicates',
      title: `Duplicate: ${cleanText(P.basename(kept.path))} (${copies.length} extra cop${copies.length === 1 ? 'y' : 'ies'} of ${formatBytes(g.size)})`,
      paths: copies.map((c) => c.path).sort(),
      sizeBytes: g.size * copies.length,
      tier: 'yours',
      confidence: 'high',
      reasons,
      actions: [{ type: 'quarantine', reversible: true }],
      evidence: { sha256: g.hex, copies, kept: kept.path, keptSize: g.size, keptMtimeMs: kept.mtimeMs }, // act looks at all of them again
    };
    if (needsId) f.needsOwnId = true;
    if (partial) f.partial = true;
    findings.push(f);
  }
  return { findings, partial: notes.length > 0, notes };
}

// -> { findings, partial, notes }. Never throws.
async function scanDuplicatesDetailed(ctx, { minBytes = DEFAULT_MIN_BYTES, entries } = {}) {
  let result;
  try {
    result = await listDuplicates(ctx, minBytes, entries);
  } catch (e) {
    result = { findings: [], partial: true, notes: [`Duplicate scan failed: ${e.message}`] };
  }
  if (ctx.log) for (const n of result.notes) ctx.log(n);
  return result;
}

async function scanDuplicates(ctx, options) {
  return (await scanDuplicatesDetailed(ctx, options)).findings;
}

module.exports = { scanDuplicates, scanDuplicatesDetailed, duplicateGroups, compareNotes, coverageOf, hashFile, DEFAULT_MIN_BYTES };
