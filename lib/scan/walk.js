'use strict';
// Read-only directory walker with a time budget (spec 6.1). Scanners measure folders with this:
// it only lists directories and lstat()s entries, never opens a file, and never follows a
// symlink or junction. Traversal is iterative (explicit stack) so depth cannot overflow the stack.
const nodeFs = require('fs');
const path = require('path');

const ENTRIES_PER_CHECK = 256;

const now = (ctx) => (typeof ctx.clock === 'function' ? ctx.clock() : Date.now());

function budgetCheck(ctx) {
  const budget = ctx.budgetMs;
  if (budget === undefined || budget === null || budget === Infinity) return () => false;
  const started = typeof ctx.scanStartedAt === 'number' ? ctx.scanStartedAt : now(ctx);
  return () => {
    if (now(ctx) - started < budget) return false;
    if (ctx.budgetHit) ctx.budgetHit(); // whoever asks stops here: the disk scan names what was cut short
    return true;
  };
}

function entryOf(p, name, st, dirent) {
  const isLink = st.isSymbolicLink() || !!(dirent && dirent.isSymbolicLink());
  return {
    path: p,
    name,
    isDir: !isLink && st.isDirectory(),
    isFile: !isLink && st.isFile(),
    isLink,
    size: isLink || !st.isFile() ? 0 : st.size,
    mtimeMs: st.mtimeMs,
  };
}

// Core traversal. visit(entry) -> 'skip' | undefined may be async. Returns {partial, skippedDirs, skippedFiles}.
async function traverse(root, ctx, maxDepth, visit) {
  const fs = (ctx && ctx.fs) || nodeFs;
  const overBudget = budgetCheck(ctx || {});
  let skippedDirs = 0;
  let skippedFiles = 0;
  let partial = false;

  let rootStat;
  try {
    rootStat = await fs.promises.lstat(root);
  } catch {
    return { partial: false, skippedDirs: 1, skippedFiles: 0 };
  }
  const rootEntry = entryOf(root, path.basename(root), rootStat, null);
  if (!rootEntry.isDir) {
    await visit(rootEntry);
    return { partial: false, skippedDirs: 0, skippedFiles: 0 };
  }

  // Only directories that will actually be read go on the stack, so an expired budget is reported
  // as partial only when a readable directory was really left unread.
  const stack = maxDepth > 0 ? [{ dir: root, depth: 0 }] : [];
  while (stack.length) {
    if (overBudget()) {
      partial = true;
      break;
    }
    const { dir, depth } = stack.pop();
    // A directory we can't read is skipped and counted, never thrown. Any opendir/listing error is
    // treated the same way (EACCES, EPERM, ENOENT, EBUSY are the expected ones): a scan must not
    // die on one folder. Errors from visit() are NOT of this kind: they propagate to the caller.
    let handle;
    try {
      handle = await fs.promises.opendir(dir);
    } catch {
      skippedDirs++;
      continue;
    }
    let visitorError;
    let visitorFailed = false;
    let seen = 0;
    try {
      for await (const dirent of handle) {
        // one folder can hold more files than the whole budget allows for, so the clock is read inside it too
        if (++seen % ENTRIES_PER_CHECK === 0 && overBudget()) {
          partial = true;
          break;
        }
        const p = path.join(dir, dirent.name);
        let st;
        try {
          st = await fs.promises.lstat(p);
        } catch (e) {
          if (!e || e.code !== 'ENOENT') skippedFiles++; // unreadable; one that vanished since the listing is gone
          continue;
        }
        const entry = entryOf(p, dirent.name, st, dirent);
        let verdict;
        try {
          verdict = await visit(entry);
        } catch (err) {
          visitorError = err;
          visitorFailed = true;
          break; // leaving the loop closes the directory handle
        }
        if (entry.isDir && verdict !== 'skip' && depth + 1 < maxDepth) stack.push({ dir: p, depth: depth + 1 });
      }
    } catch {
      skippedDirs++; // the listing broke part-way; keep what was seen
    }
    if (visitorFailed) throw visitorError;
  }
  return { partial, skippedDirs, skippedFiles };
}

async function walk(root, ctx, visit) {
  return traverse(root, ctx || {}, Infinity, visit);
}

async function sizeOf(root, ctx, { maxDepth = Infinity, skip = () => false } = {}) {
  const out = { bytes: 0, files: 0, newestMtimeMs: 0, skippedDirs: 0, partial: false };
  const r = await traverse(root, ctx || {}, maxDepth, (entry) => {
    if (skip(entry)) return 'skip';
    if (entry.isFile) {
      out.bytes += entry.size;
      out.files++;
      if (entry.mtimeMs > out.newestMtimeMs) out.newestMtimeMs = entry.mtimeMs;
    }
    return undefined;
  });
  out.skippedDirs = r.skippedDirs;
  out.partial = r.partial;
  return out;
}

module.exports = { sizeOf, walk, budgetCheck, now };
