'use strict';
// Small helpers the Task 12 scanners share: time, paths, the guard every actionable path goes through,
// and the facts about a candidate file that decide whether it may be offered at all.
const nodeFs = require('fs');
const path = require('path');
const { isInScope, protector } = require('../../protect');
const { walk } = require('../walk');

const DAY_MS = 864e5;

const pathFor = (platform) => (platform === 'win32' ? path.win32 : path.posix);
const fsOf = (ctx) => ctx.fs || nodeFs;
const nowMs = (ctx) => (ctx.now instanceof Date ? ctx.now.getTime() : Date.now());
const foldsCase = (platform) => platform === 'win32' || platform === 'darwin';

function envGet(env, name, platform) {
  if (!env) return undefined;
  if (typeof env[name] === 'string' && env[name]) return env[name];
  if (platform === 'win32') {
    const lower = name.toLowerCase();
    for (const k of Object.keys(env)) if (k.toLowerCase() === lower && typeof env[k] === 'string' && env[k]) return env[k];
  }
  return undefined;
}

// A drive-letter or UNC path on win32, a rooted path elsewhere.
function isStrictAbsolute(v, platform) {
  if (typeof v !== 'string' || v.includes('\0')) return false;
  return platform === 'win32' ? /^([A-Za-z]:[\\/]|\\\\[^\\/]+[\\/][^\\/]+)/.test(v) : v.startsWith('/');
}

// The home folder when it is a usable absolute path, else null: nothing is built from a relative home.
const usableHome = (ctx) => (isStrictAbsolute(ctx.home, ctx.platform) ? ctx.home : null);

// A comparison key: separators and case as the platform treats them, no trailing separator.
function keyOf(p, platform) {
  const P = pathFor(platform);
  let k = P.normalize(String(p));
  const root = P.parse(k).root;
  while (k.length > root.length && /[\\/]$/.test(k)) k = k.slice(0, -1);
  return foldsCase(platform) ? k.toLowerCase() : k;
}

const insideKey = (child, parent, platform) => {
  const sep = pathFor(platform).sep;
  return child === parent || child.startsWith(parent.endsWith(sep) ? parent : parent + sep);
};

// The checker of this scan (lib/protect.js): it resolves the fixed places once, not again for each path. Kept by ctx, and
// made anew when what it was made from is replaced.
const CHECKERS = new WeakMap();
function checkerOf(ctx, home = usableHome(ctx)) {
  const { platform, env, scope } = ctx;
  const had = CHECKERS.get(ctx);
  if (had && had.home === home && had.platform === platform && had.env === env && had.scope === scope) return had.checker;
  const checker = protector({ platform, home, env: env || {}, scope });
  CHECKERS.set(ctx, { home, platform, env, scope, checker });
  return checker;
}

// The guard: would `act` accept this path for this finding? The same protected-path and scope rules, checked now.
// Every item can be picked by naming its id, so the path is judged as an individual pick; `bulkOk` says whether a
// tier pick would also take it (a personal folder or Program Files needs the id named), so the report can say so.
function makeGuard(ctx, finding) {
  const home = usableHome(ctx);
  if (!home) return () => ({ ok: false, bulkOk: false, reason: 'home folder unknown' });
  const { check } = checkerOf(ctx, home);
  const base = { finding, action: 'quarantine' };
  return (p) => {
    const picked = check(p, { ...base, individuallyPicked: true });
    if (picked.protected) return { ok: false, bulkOk: false, reason: picked.reason };
    const bulk = check(p, { ...base, individuallyPicked: false });
    return { ok: true, bulkOk: !bulk.protected, reason: bulk.reason };
  };
}

// The run scope, asked before anything is measured. holds(p): p lies in it. touches(p): p, or something inside p, does.
// (Without a scope nothing is ruled out here: act, and the end of the scan, refuse everything then.)
function scopeOf(ctx) {
  const { scope, platform } = ctx;
  if (!Array.isArray(scope)) return { holds: () => true, touches: () => true };
  const o = { platform, home: usableHome(ctx), env: ctx.env || {} };
  const holds = checkerOf(ctx).inScope;
  const roots = scope.filter((s) => typeof s === 'string' && s.trim()).map((s) => (platform === 'win32' && /^[A-Za-z]:$/.test(s.trim()) ? `${s.trim()}\\` : s));
  return { holds, touches: (p) => holds(p) || roots.some((r) => isInScope(r, [p], o)) };
}

// A real file's facts, or null for a link, a folder, something unreadable, or an online-only placeholder
// (a OneDrive or iCloud file whose content is not on this disk: hashing it would download it, and removing
// it frees nothing). `ageMs` is the newest of the modified and created times, because a download can carry
// the server's old modified date. Reads the file entry only, never its content.
async function inspectFile(ctx, p) {
  const fs = fsOf(ctx);
  let st;
  try {
    st = await fs.promises.lstat(p, { bigint: true });
  } catch {
    return null;
  }
  const num = (v) => (typeof v === 'bigint' ? Number(v) : v);
  if (!st.isFile() || st.isSymbolicLink()) return null;
  const size = num(st.size);
  const blocks = num(st.blocks);
  if (size > 0 && blocks === 0) return null; // placeholder
  const mtimeMs = num(st.mtimeMs);
  const born = num(st.birthtimeMs);
  const newestMs = Math.max(mtimeMs, Number.isFinite(born) ? born : 0);
  return {
    size,
    mtimeMs,
    newestMs,
    nlink: num(st.nlink),
    dev: st.dev === undefined ? undefined : String(st.dev),
    ino: st.ino === undefined ? undefined : String(st.ino),
  };
}

// The sizes of every file under some paths (folders or files), for "is there a file of exactly this size in
// there?". Reads names and sizes only. -> { sizes: Set, complete, timedOut, unreadable }: timedOut when the time
// budget ended first, unreadable counts the paths and folders that could not be read. Either makes it not complete: a
// size that is not in the set may still be there. A path that is gone holds nothing.
async function collectSizes(ctx, paths) {
  const fs = fsOf(ctx);
  const sizes = new Set();
  let timedOut = false;
  let unreadable = 0;
  for (const p of paths) {
    try {
      await fs.promises.lstat(p);
    } catch (e) {
      if (!e || e.code !== 'ENOENT') unreadable++;
      continue;
    }
    const r = await walk(p, ctx, (e) => {
      if (e.isFile) sizes.add(e.size);
    });
    if (r.partial) timedOut = true;
    unreadable += r.skippedDirs + r.skippedFiles;
  }
  return { sizes, complete: !timedOut && unreadable === 0, timedOut, unreadable };
}

module.exports = {
  collectSizes, DAY_MS, pathFor, fsOf, nowMs, foldsCase, envGet, isStrictAbsolute, usableHome, keyOf, insideKey, makeGuard, checkerOf, scopeOf, inspectFile };
