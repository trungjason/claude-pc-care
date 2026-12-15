'use strict';
// An in-memory, read-only stand-in for ctx.fs (promises.lstat / opendir / readdir), so scanners
// can be run against win32, darwin and linux paths on any host. Paths are compared with every
// separator turned into "/" and lower-cased, so the walker's host-style joins still resolve.
//   files: { '<path>': size | { size, mtimeMs } }   directories are implied by their files
//   opts.dirs: ['<path>', ...] extra (empty) directories
//   opts.links: ['<path>', ...] symbolic links (files of size 0)
//   opts.dirMtimes: { '<path>': mtimeMs } folder mtimes (default: the newest file inside)
//   opts.denied: ['<path>', ...] folders whose listing fails with EACCES
//   opts.lstatDenied: ['<path>', ...] paths whose lstat fails with EPERM
const key = (p) => {
  const k = String(p).replace(/\\/g, '/').replace(/\/+/g, '/').toLowerCase();
  return k.length > 1 && k.endsWith('/') && !/^[a-z]:\/$/.test(k) ? k.slice(0, -1) : k;
};

const err = (code, p) => Object.assign(new Error(`${code}: ${p}`), { code });

function memFs(files, opts = {}) {
  const nodes = new Map(); // key -> { type, size, mtimeMs, name }
  const add = (p, node) => nodes.set(key(p), { name: String(p).split(/[\\/]/).filter(Boolean).pop(), ...node });
  const parentOf = (k) => k.slice(0, k.lastIndexOf('/')) || '/';
  // Add every missing ancestor, keeping the original spelling of each name.
  const ensureDirs = (p) => {
    let o = String(p).replace(/\\/g, '/');
    for (;;) {
      o = o.slice(0, o.lastIndexOf('/'));
      if (!o || nodes.has(key(o))) return;
      add(o, { type: 'dir', size: 0, mtimeMs: 0 });
    }
  };
  for (const [p, v] of Object.entries(files)) {
    const f = typeof v === 'number' ? { size: v, mtimeMs: 0 } : v;
    add(p, { type: 'file', size: f.size, mtimeMs: f.mtimeMs || 0 });
    ensureDirs(p);
  }
  for (const p of opts.dirs || []) {
    if (!nodes.has(key(p))) add(p, { type: 'dir', size: 0, mtimeMs: 0 });
    ensureDirs(p);
  }
  for (const p of opts.links || []) {
    add(p, { type: 'link', size: 0, mtimeMs: 0 });
    ensureDirs(p);
  }
  const children = (k) => [...nodes.entries()].filter(([ck]) => ck !== k && parentOf(ck) === k);
  const newest = (k) => {
    let m = nodes.get(k).mtimeMs;
    for (const [ck, n] of nodes) if (ck.startsWith(k + '/') && n.mtimeMs > m) m = n.mtimeMs;
    return m;
  };
  const denied = new Set((opts.denied || []).map(key));
  const lstatDenied = new Set((opts.lstatDenied || []).map(key));
  const dirMtimes = Object.fromEntries(Object.entries(opts.dirMtimes || {}).map(([p, m]) => [key(p), m]));

  const statOf = (p) => {
    const k = key(p);
    if (lstatDenied.has(k)) throw err('EPERM', p);
    const n = nodes.get(k);
    if (!n) throw err('ENOENT', p);
    const mtimeMs = n.type === 'dir' ? (k in dirMtimes ? dirMtimes[k] : newest(k)) : n.mtimeMs;
    return {
      size: n.size,
      mtimeMs,
      isFile: () => n.type === 'file',
      isDirectory: () => n.type === 'dir',
      isSymbolicLink: () => n.type === 'link',
    };
  };
  const list = (p) => {
    const k = key(p);
    const n = nodes.get(k);
    if (!n) throw err('ENOENT', p);
    if (n.type !== 'dir') throw err('ENOTDIR', p);
    if (denied.has(k)) throw err('EACCES', p);
    return children(k).map(([, c]) => c);
  };

  const promises = {
    lstat: async (p) => statOf(p),
    readdir: async (p) => list(p).map((c) => c.name),
    opendir: async (p) => {
      const kids = list(p);
      return (async function* gen() {
        for (const c of kids) yield { name: c.name, isSymbolicLink: () => c.type === 'link' };
      }());
    },
  };
  return { promises };
}

module.exports = { memFs };
