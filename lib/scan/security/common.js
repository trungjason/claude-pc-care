'use strict';
// What the Task 16 collectors share: the one way their text files are read, and the one way a line taken from a
// file or a command becomes part of a row. Read-only.
const nodeFs = require('fs');

const MAX_FILE = 1 << 20;
const MAX_LINE = 300;

const WORD = '(?:token|secret|passw(?:or)?d|pwd|api[-_]?key|access[-_]?key|credential|(?<![a-z])key)';
const VALUE = `("[^"]*"|'[^']*'|[^\\s"'&;|]+)`;
const SECRETS = [
  [/(:\/\/)[^\s/@'"]+@/g, '$1***@'], // user:password@ in an address
  [/(authorization["']?\s*[:=]\s*["']?)(?:(?:bearer|basic|token|apikey)\s+)?[^\s'"]+/gi, '$1***'],
  [/\b(bearer\s+)[\w.~+/=-]{6,}/gi, '$1***'],
  [new RegExp(`(${WORD}[\\w.-]{0,40}["']?\\s*[=:]\\s*)${VALUE}`, 'gi'), '$1***'], // TOKEN=x, "password": "x"
  [new RegExp(`((?:^|\\s|["'])(?:--?|/)[\\w-]{0,40}${WORD}[\\w-]{0,40}["']?\\s+)${VALUE}`, 'gi'), '$1***'], // --token x
];

// The line with anything that looks like a secret replaced, cut to 300 characters. The only form in which text
// from a file or a command line goes into a row.
function maskSecrets(value) {
  let s = String(value).slice(0, 4000);
  for (const [re, to] of SECRETS) s = s.replace(re, to);
  return s.slice(0, MAX_LINE);
}

const fsOf = (ctx) => ctx.fs || nodeFs;
const gone = (e) => !!e && (e.code === 'ENOENT' || e.code === 'ENOTDIR');

// -> { text } | { missing: true } | { why }. A file over 1 MB is not opened. `links: false` refuses a link.
async function readSmall(ctx, file, { links = true } = {}) {
  const fs = fsOf(ctx);
  try {
    const st = await fs.promises[links ? 'stat' : 'lstat'](file);
    if (!st.isFile()) return { why: 'not an ordinary file, not read' };
    if (st.size > MAX_FILE) return { why: 'larger than 1 MB, not read' };
    return { text: String(await fs.promises.readFile(file, 'utf8')).replace(/^\uFEFF/, '') };
  } catch (e) {
    return gone(e) ? { missing: true } : { why: 'could not be read' };
  }
}

module.exports = { maskSecrets, readSmall, fsOf, gone, MAX_FILE, MAX_LINE };
