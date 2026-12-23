'use strict';
// delete-permanent: remove each path for good. Irreversible. Never follows a link.
const nodeFs = require('fs');
const path = require('path');
const { walk } = require('../scan/walk');

// Bytes in a tree by lstat; a link counts as itself.
function sizeOf(fs, p) {
  const st = fs.lstatSync(p);
  if (!st.isDirectory()) return st.size;
  let total = 0;
  for (const name of fs.readdirSync(p)) total += sizeOf(fs, path.join(p, name));
  return total;
}

// Delete by lstat so a link is removed as a link and its target is left alone. An entry that fails does not stop the
// others. acc: { bytes, removed, failed: [{ path, error }] }, what was really removed. -> is p gone?
function removeTree(fs, p, acc) {
  try {
    const st = fs.lstatSync(p);
    if (st.isDirectory()) {
      let empty = true;
      for (const name of fs.readdirSync(p)) if (!removeTree(fs, path.join(p, name), acc)) empty = false;
      if (!empty) return false;
      fs.rmdirSync(p);
      acc.removed++;
      return true;
    }
    try {
      fs.unlinkSync(p);
    } catch (e) {
      if (!st.isSymbolicLink()) throw e;
      fs.rmdirSync(p); // a Windows folder link is removed as a folder, the link only
    }
    acc.removed++;
    if (!(st.nlink > 1)) acc.bytes += st.size; // under another name its data is still there
    return true;
  } catch (e) {
    acc.failed.push({ path: p, error: e });
    return false;
  }
}

// The failures as act reports them: one for each kind of error, with the first path and how many there are.
function byError(failed) {
  const kinds = new Map();
  for (const f of failed) {
    const kind = (f.error && f.error.code) || String(f.error);
    if (kinds.has(kind)) kinds.get(kind).count++;
    else kinds.set(kind, { ...f, count: 1 });
  }
  return [...kinds.values()];
}

// Was anything in there changed in the last `hours`? What cannot be read to the end counts as changed.
async function changedSince(fs, p, hours, now) {
  let newest = fs.lstatSync(p).mtimeMs;
  const r = await walk(p, { fs }, (entry) => { newest = Math.max(newest, entry.mtimeMs); });
  return r.partial || r.skippedDirs > 0 || r.skippedFiles > 0 || !(now - newest >= hours * 3600 * 1000);
}

async function execute(item, ctx) {
  const fs = ctx.fs || nodeFs;
  const acc = { bytes: 0, removed: 0, failed: [] };
  const hours = ctx.finding && ctx.finding.evidence && ctx.finding.evidence.minAgeHours;
  let whole = 0;
  for (const p of item.paths) {
    try {
      // the scan only offered what was old enough: it may have been used since
      if (hours && await changedSince(fs, p, hours, (ctx.now || new Date()).getTime())) throw Object.assign(new Error('changed since the scan'), { code: 'CHANGED' });
    } catch (e) {
      acc.failed.push({ path: p, error: e });
      continue;
    }
    if (removeTree(fs, p, acc)) whole++;
  }
  if (acc.removed === 0) throw (acc.failed[0] && acc.failed[0].error) || Object.assign(new Error('nothing to delete'), { code: 'E_NO_PATHS' });
  const res = { freedBytes: acc.bytes, heldBytes: 0 };
  if (acc.failed.length > 0) {
    res.note = `deleted ${whole} of ${item.paths.length} paths completely; ${acc.failed.length} entries could not be deleted`;
    res.failed = byError(acc.failed);
  }
  return res;
}

module.exports = { execute, removeTree, sizeOf };
