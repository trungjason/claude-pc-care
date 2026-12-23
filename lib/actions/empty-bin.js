'use strict';
// empty-bin: empty one drive's Recycle Bin (win32, the finding names the drive) or the Trash (darwin,
// linux). Irreversible.
const nodeFs = require('fs');
const path = require('path');
const realExec = require('../exec');
const { isInScope } = require('../protect');
const { removeTree } = require('./delete-permanent');

const coded = (code, message) => Object.assign(new Error(message), { code });

// The folders this action empties (win32: the drive's bin folder), written for the platform's own path rules.
function binFolders(platform, home, drive) {
  if (platform === 'win32') return [`${String(drive).toUpperCase()}:\\$Recycle.Bin`];
  const P = path.posix;
  if (platform === 'darwin') return [P.join(home, '.Trash')];
  return [P.join(home, '.local', 'share', 'Trash', 'files'), P.join(home, '.local', 'share', 'Trash', 'info')];
}

// A bin is in scope only when the bin folders themselves are inside a scope entry: a scope of
// D:\Projects does not reach D:'s whole bin, and a scope of one folder does not reach the Trash.
function binInScope({ platform, home, env, scope, drive }) {
  if (!Array.isArray(scope) || scope.length === 0) return false;
  if (platform !== 'win32' && !(typeof home === 'string' && home)) return false;
  return binFolders(platform, home, drive).every((f) => isInScope(f, scope, { platform, home, env }));
}

// Remove everything inside each folder (the folders stay). Missing folders are fine.
function emptyFolders(fs, dirs) {
  const acc = { bytes: 0, removed: 0, failed: [] };
  for (const dir of dirs) {
    let names;
    try {
      names = fs.readdirSync(dir);
    } catch (e) {
      if (e.code === 'ENOENT') continue;
      throw e;
    }
    for (const name of names) removeTree(fs, path.join(dir, name), acc);
  }
  if (acc.removed === 0 && acc.failed.length > 0) throw acc.failed[0].error;
  return acc;
}

async function execute(item, ctx) {
  if (ctx.platform === 'win32') {
    // Clear-RecycleBin without a drive empties every drive's bin, which may be outside the run's
    // scope: the finding names one drive, and anything but a single letter runs nothing.
    const drive = item.action && item.action.drive;
    if (typeof drive !== 'string' || !/^[A-Za-z]$/.test(drive)) throw coded('E_BAD_DRIVE', 'empty-bin on Windows needs a drive letter');
    if (!binInScope({ platform: 'win32', home: ctx.home, env: ctx.env, scope: ctx.scope, drive })) throw coded('E_OUT_OF_SCOPE', `the ${drive.toUpperCase()}: drive is not in this run's scope`);
    const r = await (ctx.exec || realExec).ps(`Clear-RecycleBin -DriveLetter ${drive.toUpperCase()} -Force -ErrorAction SilentlyContinue`);
    if (r.timedOut) throw coded('TIMEOUT', 'Clear-RecycleBin did not finish in time');
    if (r.code !== 0) throw coded('E_NATIVE_FAILED', `Clear-RecycleBin exited with ${r.code}: ${String(r.stderr || '').trim().slice(-200)}`);
    return { freedBytes: 0, heldBytes: 0, measure: true }; // how much was in it is an estimate
  }
  if (!binInScope({ platform: ctx.platform, home: ctx.home, env: ctx.env, scope: ctx.scope })) throw coded('E_OUT_OF_SCOPE', "the Trash is not inside this run's scope");
  const fs = ctx.fs || nodeFs;
  const dirs = binFolders(ctx.platform, ctx.home);
  const acc = emptyFolders(fs, dirs);
  const res = { freedBytes: acc.bytes, heldBytes: 0 };
  if (acc.failed.length > 0) {
    res.note = `${acc.failed.length} entries could not be removed`;
    res.failed = [{ path: ctx.platform === 'darwin' ? '~/.Trash' : '~/.local/share/Trash', error: acc.failed[0].error, count: acc.failed.length }];
  }
  return res;
}

module.exports = { execute, binFolders, binInScope };
