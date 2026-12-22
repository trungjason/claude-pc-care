'use strict';
// What arrived lately (spec 8.1): programs installed, and program files created, in the last 30 days.
// Read-only: names, sizes and file times; no file is opened and no signature is asked for here.
//   recentInstallsDetailed(ctx, days = 30) -> { items, complete, failed: string[] }
//   recentInstalls(ctx, days = 30)         -> its items
// Item = { type: 'program', name, publisher, version, installDate, installDir? }
//      | { type: 'executable', path, name, createdAt, sizeBytes }   newest first
// Program files are looked for 4 folders deep in the user-writable places and for at most 30 s.
const path = require('path');
const { walk } = require('../walk');
const { listProgramsDetailed } = require('../disk/programs');
const { envGet, DAY_MS } = require('../disk/lastused');
const { pathRefusal } = require('../../signature');
const { fsOf } = require('./common');

const MAX_DEPTH = 4;
const BUDGET_MS = 30000;
const MAX_FILES = 500;
const SKEW_MS = 60000;
const WIN_PROGRAM = /\.(exe|com|scr|pif|msi|bat|cmd|ps1|vbs|jse?|hta)$/i;
const POSIX_PROGRAM = /\.(sh|command|run|appimage|pkg|dmg|deb|rpm|jar|py)$/i;

// yyyy-mm-dd in local time, which is how install dates are recorded
const day = (ms) => {
  const d = new Date(ms);
  return [d.getFullYear(), String(d.getMonth() + 1).padStart(2, '0'), String(d.getDate()).padStart(2, '0')].join('-');
};

async function programs(ctx, now, days, out) {
  const list = await listProgramsDetailed(ctx);
  if (!list.complete) out.failed.push('installed programs');
  if (ctx.platform !== 'win32') out.failed.push('installed programs: this system records no install dates');
  const from = day(now - days * DAY_MS);
  const today = day(now);
  for (const p of list.programs) {
    if (!p.installDate || p.installDate < from || p.installDate > today) continue;
    out.items.push({
      type: 'program', name: p.name, publisher: p.publisher, version: p.version, installDate: p.installDate,
      ...(p.installDir ? { installDir: p.installDir } : {}),
    });
  }
}

function roots(ctx) {
  const P = ctx.platform === 'win32' ? path.win32 : path.posix;
  const env = ctx.env || {};
  const home = ctx.home;
  const at = (...segs) => (home ? P.join(home, ...segs) : null);
  // the likeliest places first: the time may run out
  const list = ctx.platform === 'win32'
    ? [at('Downloads'), envGet(env, 'TEMP'), envGet(env, 'APPDATA') || at('AppData', 'Roaming'), envGet(env, 'LOCALAPPDATA') || at('AppData', 'Local')]
    : ctx.platform === 'darwin'
      ? [at('Downloads'), '/private/tmp', at('Library', 'Application Support')]
      : [at('Downloads'), '/tmp'];
  return [...new Set(list.filter(Boolean))];
}

async function newFiles(ctx, now, days, out) {
  const win = ctx.platform === 'win32';
  const fs = fsOf(ctx);
  const clock = () => (typeof ctx.clock === 'function' ? ctx.clock() : Date.now());
  const timed = { ...ctx, budgetMs: BUDGET_MS, scanStartedAt: clock() };
  const key = (p) => (win ? path.win32.normalize(p).toLowerCase() : path.posix.normalize(p));
  if (!ctx.home) out.failed.push('new programs: home folder unknown');
  const found = new Map();
  const walked = new Set();
  let late = false;
  let unread = 0;
  for (const root of roots(ctx)) {
    if (pathRefusal(root, ctx.platform)) {
      out.failed.push('new programs: a folder on the network or with an unusual name was not searched');
      continue;
    }
    try {
      await fs.promises.lstat(root);
    } catch (e) {
      if (!e || e.code !== 'ENOENT') unread++;
      continue;
    }
    const r = await walk(root, timed, async (e) => {
      // the walker joins with the host's separator
      const depth = path.relative(root, e.path).split(/[\\/]/).length;
      if (e.isDir) return depth > MAX_DEPTH || walked.has(key(e.path)) ? 'skip' : undefined;
      if (!e.isFile || found.has(key(e.path))) return undefined;
      const named = (win ? WIN_PROGRAM : POSIX_PROGRAM).test(e.name);
      if (!named && (win || e.name.includes('.'))) return undefined;
      try {
        const st = await fs.promises.lstat(e.path);
        if (!named && !(st.mode & 0o111)) return undefined;
        const created = st.birthtimeMs > 0 ? st.birthtimeMs : st.mtimeMs;
        if (created >= now - days * DAY_MS && created <= now + SKEW_MS) {
          found.set(key(e.path), { type: 'executable', path: e.path, name: e.name, createdAt: new Date(created).toISOString(), sizeBytes: e.size });
        }
      } catch (err) {
        if (!err || err.code !== 'ENOENT') unread++;
      }
      return undefined;
    });
    walked.add(key(root));
    if (r.partial) late = true;
    unread += r.skippedDirs + r.skippedFiles;
  }
  if (late) out.failed.push('new programs: the time budget ran out');
  if (unread) out.failed.push(`new programs: ${unread} folders or files could not be read`);
  const newest = [...found.values()].sort((a, b) => (a.createdAt < b.createdAt ? 1 : a.createdAt > b.createdAt ? -1 : 0));
  if (newest.length > MAX_FILES) out.failed.push(`new programs: ${newest.length} found, only the newest ${MAX_FILES} are listed`);
  out.items.push(...newest.slice(0, MAX_FILES));
}

async function recentInstallsDetailed(ctx, days = 30) {
  const out = { items: [], failed: [] };
  const now = ctx.now instanceof Date ? ctx.now.getTime() : Date.now();
  await programs(ctx, now, days, out);
  await newFiles(ctx, now, days, out);
  return { items: out.items, complete: out.failed.length === 0, failed: out.failed };
}

const recentInstalls = async (ctx, days) => (await recentInstallsDetailed(ctx, days)).items;

module.exports = { recentInstalls, recentInstallsDetailed };
