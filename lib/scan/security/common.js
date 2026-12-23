'use strict';
// What the Task 16 collectors share: the one way their text files are read. A line from a file or a command
// becomes part of a row only through lib/mask.js, passed on here. Read-only.
const nodeFs = require('fs');
const { maskSecrets, maskText, maskCommand, maskList, joinMasked, shownLine } = require('../../mask');

const MAX_FILE = 1 << 20;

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

module.exports = { maskSecrets, maskText, maskCommand, maskList, joinMasked, shownLine, readSmall, fsOf, gone, MAX_FILE };
