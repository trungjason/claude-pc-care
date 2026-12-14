'use strict';
// delete-permanent: remove each path for good. Irreversible. Never follows a link.
const nodeFs = require('fs');
const path = require('path');

// Bytes in a tree by lstat; a link counts as itself.
function sizeOf(fs, p) {
  const st = fs.lstatSync(p);
  if (!st.isDirectory()) return st.size;
  let total = 0;
  for (const name of fs.readdirSync(p)) total += sizeOf(fs, path.join(p, name));
  return total;
}

// Delete by lstat so a link is removed as a link and its target is left alone.
// acc.bytes counts what was actually removed, even when a later entry fails.
function removeTree(fs, p, acc) {
  const st = fs.lstatSync(p);
  if (st.isDirectory()) {
    for (const name of fs.readdirSync(p)) removeTree(fs, path.join(p, name), acc);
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

async function execute(item, ctx) {
  const fs = ctx.fs || nodeFs;
  const acc = { bytes: 0 };
  let removed = 0;
  const failed = [];
  for (const p of item.paths) {
    try {
      removeTree(fs, p, acc);
      removed++;
    } catch (e) {
      failed.push({ path: p, error: e });
    }
  }
  if (removed === 0) throw (failed[0] && failed[0].error) || Object.assign(new Error('nothing to delete'), { code: 'E_NO_PATHS' });
  const res = { freedBytes: acc.bytes, heldBytes: 0 };
  if (failed.length > 0) {
    res.note = `deleted ${removed} of ${item.paths.length} paths; ${failed.length} failed`;
    res.failed = failed;
  }
  return res;
}

module.exports = { execute, removeTree, sizeOf };
