'use strict';
// Duplicate large files (spec 7.2, "duplicates") -> your-call findings, one per group of identical files.
// Read-only: files above the size threshold are grouped by size, then by a SHA-256 of their start and end,
// then by the SHA-256 of the whole file, streamed in chunks (nothing is kept but the digests). A file that
// changes or cannot be read while it is hashed is dropped. Rulings: one walk shared with the other scanners
// (L6); a hard link to the same file is not a duplicate, and the copy that is kept (newest modified time) is
// named in the reasons and never listed in `paths` (L10); online-only placeholders are never hashed (L8).
const crypto = require('crypto');
const { budgetCheck } = require('../walk');
const { findingId } = require('../../findings');
const { cleanText } = require('../../text');
const { formatBytes } = require('../../report');
const { getTree } = require('./tree');
const { pathFor, fsOf, inspectFile, makeGuard } = require('./common');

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

const MEMO = new WeakMap();

// Groups of identical files, once per scan and threshold. A run with a lower threshold already done is reused.
function duplicateGroups(ctx, minBytes = DEFAULT_MIN_BYTES) {
  const memo = MEMO.get(ctx) || [];
  MEMO.set(ctx, memo);
  const hit = memo.find((m) => m.minBytes <= minBytes);
  if (hit) return hit.promise.then((r) => ({ ...r, groups: r.groups.filter((g) => g.size >= minBytes) }));
  const entry = { minBytes, promise: findGroups(ctx, minBytes) };
  memo.push(entry);
  return entry.promise;
}

async function findGroups(ctx, minBytes) {
  const tree = await getTree(ctx, minBytes);
  const fs = fsOf(ctx);
  const overBudget = budgetCheck(ctx);
  const out = { groups: [], partial: tree.partial };
  const bySize = new Map();
  for (const f of tree.files) {
    if (f.size < minBytes) continue;
    if (!bySize.has(f.size)) bySize.set(f.size, []);
    bySize.get(f.size).push(f);
  }
  const sizes = [...bySize.keys()].filter((s) => bySize.get(s).length > 1).sort((a, b) => b - a);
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
      if (!info || info.size !== size) continue;
      const id = info.ino && info.ino !== '0' ? `${info.dev}:${info.ino}` : null;
      if (id && seen.has(id)) continue;
      if (id) seen.add(id);
      files.push({ path: f.path, size, mtimeMs: info.mtimeMs, nlink: info.nlink });
    }
    if (files.length < 2) continue;

    const digest = async (list, sample) => {
      const by = new Map();
      for (const f of list) {
        const h = await hashFile(fs, f.path, size, { sample, overBudget });
        if (h.budget) return null;
        if (h.error) continue;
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
      if (group.length < 2) continue;
      const full = await digest(group, false);
      if (full === null) {
        stop = true;
        break;
      }
      for (const [hex, same] of full) {
        if (same.length < 2) continue;
        // A file changed while being hashed is dropped: look at it again afterwards.
        const stable = [];
        for (const f of same) {
          const again = await inspectFile(ctx, f.path);
          if (again && again.size === size && again.mtimeMs === f.mtimeMs) stable.push(f);
        }
        if (stable.length >= 2) out.groups.push({ hex, size, files: stable });
      }
    }
    if (stop) {
      out.partial = true;
      break;
    }
  }
  return out;
}

async function listDuplicates(ctx, minBytes) {
  const P = pathFor(ctx.platform);
  const { groups, partial } = await duplicateGroups(ctx, minBytes);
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
      copies.push(c.path);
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
      paths: copies.sort(),
      sizeBytes: g.size * copies.length,
      tier: 'yours',
      confidence: 'high',
      reasons,
      actions: [{ type: 'quarantine', reversible: true }],
      evidence: { sha256: g.hex, kept: kept.path },
    };
    if (partial) f.partial = true;
    findings.push(f);
  }
  return findings;
}

// Never throws: a scan that fails part-way gives no findings and says so in the log.
async function scanDuplicates(ctx, { minBytes = DEFAULT_MIN_BYTES } = {}) {
  try {
    return await listDuplicates(ctx, minBytes);
  } catch (e) {
    if (ctx.log) ctx.log(`duplicate scan failed: ${e.message}`);
    return [];
  }
}

module.exports = { scanDuplicates, duplicateGroups, hashFile, DEFAULT_MIN_BYTES };
