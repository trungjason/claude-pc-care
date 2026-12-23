'use strict';
// A small writable file system in memory, for actions on win32, darwin and linux paths on any host. Only what
// quarantine and the startup readers use. `modes` are kept as they are set, which a real win32 disk does not do.
//   diskFs({ '<path>': 'text' | { text, mtimeMs, ctimeMs, birthtimeMs, ino } | { link: '<target>' } }, { mode })
const err = (code, p) => Object.assign(new Error(`${code}: ${p}`), { code });

function diskFs(files = {}, { mode = 0o644 } = {}) {
  const norm = (p) => String(p).replace(/\\/g, '/').replace(/\/+/g, '/').replace(/(.)\/$/, '$1');
  const nodes = new Map();
  const mkdir = (p) => {
    const k = norm(p);
    const parts = k.split('/');
    for (let i = 1; i <= parts.length; i++) {
      const dir = parts.slice(0, i).join('/') || '/';
      if (!nodes.has(dir)) nodes.set(dir, { dir: true, mode: 0o755 });
    }
  };
  const parent = (k) => k.slice(0, k.lastIndexOf('/')) || '/';
  const put = (p, v) => {
    mkdir(parent(norm(p)));
    nodes.set(norm(p), { mode, ...(typeof v === 'string' ? { text: v } : v) });
  };
  for (const [p, v] of Object.entries(files)) put(p, v);
  const get = (p) => {
    const n = nodes.get(norm(p));
    if (!n) throw err('ENOENT', p);
    return n;
  };
  const stat = (p) => {
    const n = get(p);
    return {
      size: (n.text || '').length, mode: n.mode, mtimeMs: n.mtimeMs || 0, ctimeMs: n.ctimeMs || 0, birthtimeMs: n.birthtimeMs || 0, ino: n.ino || 7, dev: 1,
      isFile: () => n.text !== undefined, isDirectory: () => !!n.dir, isSymbolicLink: () => n.link !== undefined,
    };
  };
  const fs = {
    nodes,
    lstatSync: stat,
    statSync: stat,
    existsSync: (p) => nodes.has(norm(p)),
    accessSync: get,
    mkdirSync: mkdir,
    readdirSync(p, o) {
      const k = norm(p);
      get(p);
      const names = [...nodes.keys()].filter((x) => x !== k && parent(x) === k).map((x) => x.slice(x.lastIndexOf('/') + 1));
      return o && o.withFileTypes ? names.map((name) => ({ name, isDirectory: () => !!nodes.get(`${k}/${name}`).dir })) : names;
    },
    readFileSync: (p) => get(p).text,
    writeFileSync: (p, text) => put(p, String(text)),
    copyFileSync: (a, b) => put(b, get(a).text),
    renameSync(a, b) {
      const [from, to] = [norm(a), norm(b)];
      get(a);
      for (const [k, n] of [...nodes]) {
        if (k !== from && !k.startsWith(`${from}/`)) continue;
        nodes.delete(k);
        nodes.set(to + k.slice(from.length), n);
        if (k === from) n.ctimeMs = (n.ctimeMs || 0) + 1; // as real systems do; what is inside a moved folder keeps its own
      }
    },
    chmodSync(p, m) { get(p).mode = m; },
    unlinkSync(p) { get(p); nodes.delete(norm(p)); },
    rmdirSync(p) {
      if (fs.readdirSync(p).length) throw err('ENOTEMPTY', p);
      nodes.delete(norm(p));
    },
    openSync: (p) => ({ text: get(p).text, at: 0 }),
    readSync(fd, buf) {
      const n = buf.write(fd.text.slice(fd.at), 0);
      fd.at += n;
      return n;
    },
    closeSync() {},
    realpathSync: (p) => { get(p); return p; },
  };
  fs.realpathSync.native = fs.realpathSync;
  fs.promises = Object.fromEntries(['lstat', 'stat', 'readdir', 'readFile', 'realpath'].map((n) => [n, async (...a) => fs[`${n}Sync`](...a)]));
  fs.promises.readlink = async (p) => { throw err('ENOENT', p); };
  return fs;
}

module.exports = { diskFs };
