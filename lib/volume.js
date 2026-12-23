'use strict';
// Which volume a path lives on (spec 6.3: quarantine stays on the same volume as the item).
//   win32: the drive or share root, upper-cased ("D:\"). Pure path logic.
//   POSIX: the device id of the nearest existing ancestor, as a string.
const nodeFs = require('fs');
const path = require('path');

const pathFor = (platform) => ((platform || process.platform) === 'win32' ? path.win32 : path.posix);

// \\?\C:\x -> C:\x
const stripNamespace = (p) => (/^\\\\[?.]\\[A-Za-z]:/.test(p) ? p.slice(4) : p);

// The nearest ancestor (or p itself) that exists, as [path, stats]; null if none can be read.
function existingAncestor(p, fs) {
  let cur = p;
  for (;;) {
    try {
      return [cur, fs.statSync(cur)];
    } catch {
      const parent = path.posix.dirname(cur);
      if (parent === cur) return null;
      cur = parent;
    }
  }
}

// The root folder of the volume holding p: the drive root on win32, the mount point on POSIX.
function volumeRootOf(p, { platform, fs = nodeFs } = {}) {
  const P = pathFor(platform);
  if (P === path.win32) return P.parse(P.resolve(stripNamespace(p))).root;
  const found = existingAncestor(P.resolve(p), fs);
  if (!found) return '/';
  let [cur, st] = found;
  for (;;) {
    const parent = P.dirname(cur);
    if (parent === cur) return cur;
    try {
      if (fs.statSync(parent).dev !== st.dev) return cur;
    } catch {
      return cur;
    }
    cur = parent;
  }
}

// An id that is equal for two paths exactly when they are on the same volume; '' if unknown.
function volumeOf(p, { platform, fs = nodeFs } = {}) {
  const P = pathFor(platform);
  if (P === path.win32) return P.parse(P.resolve(stripNamespace(p))).root.toUpperCase();
  const found = existingAncestor(P.resolve(p), fs);
  return found ? String(found[1].dev) : '';
}

// Linux: does p lie on a file system that is kept in memory (tmpfs, ramfs), so that a restart empties it?
const IN_MEMORY = new Set([0x01021994, 0x858458f6]);
function inMemory(p, { platform = process.platform, fs = nodeFs } = {}) {
  if (platform !== 'linux') return false;
  try {
    const found = existingAncestor(path.posix.resolve(p), fs);
    return !!found && IN_MEMORY.has(Number(fs.statfsSync(found[0]).type));
  } catch {
    return false;
  }
}

module.exports = { volumeOf, volumeRootOf, inMemory };
