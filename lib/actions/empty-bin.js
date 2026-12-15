'use strict';
// empty-bin: empty one drive's Recycle Bin (win32, the finding names the drive) or the Trash (darwin,
// linux). Irreversible.
const nodeFs = require('fs');
const path = require('path');
const realExec = require('../exec');
const { removeTree } = require('./delete-permanent');

const coded = (code, message) => Object.assign(new Error(message), { code });

// Remove everything inside each folder (the folders stay). Missing folders are fine.
function emptyFolders(fs, dirs) {
  const acc = { bytes: 0 };
  const failures = [];
  let removed = 0;
  for (const dir of dirs) {
    let names;
    try {
      names = fs.readdirSync(dir);
    } catch (e) {
      if (e.code === 'ENOENT') continue;
      throw e;
    }
    for (const name of names) {
      try {
        removeTree(fs, path.join(dir, name), acc);
        removed++;
      } catch (e) {
        failures.push(e);
      }
    }
  }
  if (removed === 0 && failures.length > 0) throw failures[0];
  return { acc, failures, removed };
}

async function execute(item, ctx) {
  const reported = Number(item.sizeBytes) || 0;
  if (ctx.platform === 'win32') {
    // Clear-RecycleBin without a drive empties every drive's bin, which may be outside the run's
    // scope: the finding names one drive, and anything but a single letter runs nothing.
    const drive = item.action && item.action.drive;
    if (typeof drive !== 'string' || !/^[A-Za-z]$/.test(drive)) throw coded('E_BAD_DRIVE', 'empty-bin on Windows needs a drive letter');
    const r = await (ctx.exec || realExec).ps(`Clear-RecycleBin -DriveLetter ${drive.toUpperCase()} -Force -ErrorAction SilentlyContinue`);
    if (r.timedOut) throw coded('TIMEOUT', 'Clear-RecycleBin did not finish in time');
    if (r.code !== 0) throw coded('E_NATIVE_FAILED', `Clear-RecycleBin exited with ${r.code}: ${String(r.stderr || '').trim().slice(-200)}`);
    return { freedBytes: reported, heldBytes: 0 };
  }
  const fs = ctx.fs || nodeFs;
  const dirs = ctx.platform === 'darwin'
    ? [path.join(ctx.home, '.Trash')]
    : [path.join(ctx.home, '.local', 'share', 'Trash', 'files'), path.join(ctx.home, '.local', 'share', 'Trash', 'info')];
  const { acc, failures } = emptyFolders(fs, dirs);
  const res = { freedBytes: acc.bytes, heldBytes: 0 };
  if (failures.length > 0) {
    res.note = `${failures.length} entries could not be removed`;
    res.failed = [{ path: ctx.platform === 'darwin' ? '~/.Trash' : '~/.local/share/Trash', error: failures[0], count: failures.length }];
  }
  return res;
}

module.exports = { execute };
