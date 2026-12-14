'use strict';
// Protected and sensitive path rules (spec 6.2 rules 3 and 4).
//   isProtected: paths `pc-care act` must refuse to touch, whatever the plan says.
//   isSensitive: locations where the guard hook makes Claude ask before reading.
// Pure path logic: every platform's rules run on any OS by passing `platform`. The only
// filesystem access is realpath, and only when `platform` is the platform we are running on.
const fs = require('fs');
const path = require('path');
const { home: dataHome } = require('./home');

// Loaded once.
const PROTECTED = require('../data/protected-paths.json');
const SENSITIVE = require('../data/sensitive-paths.json');

function envGet(env, name) {
  if (!env) return undefined;
  if (typeof env[name] === 'string' && env[name]) return env[name];
  const lower = name.toLowerCase();
  for (const k of Object.keys(env)) {
    if (k.toLowerCase() === lower && typeof env[k] === 'string' && env[k]) return env[k];
  }
  return undefined;
}

function makeCtx(platform, home, env) {
  const P = platform === 'win32' ? path.win32 : path.posix;
  const fold = platform === 'win32' || platform === 'darwin';
  const canTouchFs = platform === process.platform;

  // Value of a %TOKEN% or $XDG_TOKEN; env first, then the standard default under `home`.
  function token(name) {
    const fromEnv = envGet(env, name);
    if (fromEnv) return fromEnv;
    switch (name.toUpperCase()) {
      case 'LOCALAPPDATA': return P.join(home, 'AppData', 'Local');
      case 'APPDATA': return P.join(home, 'AppData', 'Roaming');
      case 'SYSTEMROOT': return envGet(env, 'windir') || 'C:\\Windows';
      case 'PROGRAMFILES': return 'C:\\Program Files';
      case 'PROGRAMFILES(X86)': return 'C:\\Program Files (x86)';
      case 'PROGRAMDATA': return 'C:\\ProgramData';
      case 'XDG_CONFIG_HOME': return P.join(home, '.config');
      case 'XDG_DATA_HOME': return P.join(home, '.local', 'share');
      case 'XDG_CACHE_HOME': return P.join(home, '.cache');
      default: return undefined; // OneDrive, ProgramW6432, XDG user dirs: only when set
    }
  }

  // `~` and %VAR% / $XDG_VAR expansion. null when a variable has no value.
  function expand(s) {
    let out = s;
    if (out === '~' || out.startsWith('~/') || out.startsWith('~\\')) out = home + out.slice(1);
    let missing = false;
    out = out.replace(/%([^%]+)%|\$(XDG_[A-Z_]+)/g, (m, a, b) => {
      const v = token(a || b);
      if (v === undefined) missing = true;
      return v === undefined ? m : v;
    });
    return missing ? null : out;
  }

  function realpath(p) {
    if (!canTouchFs) return p;
    // Resolve symlinks through the deepest existing ancestor, so a not-yet-existing
    // path beneath a symlinked directory is still judged by where it really lives.
    const tail = [];
    let cur = p;
    for (;;) {
      try {
        const real = fs.realpathSync.native(cur);
        return tail.length ? P.join(real, ...tail.reverse()) : real;
      } catch {
        const parent = P.dirname(cur);
        if (parent === cur) return p;
        tail.push(P.basename(cur));
        cur = parent;
      }
    }
  }

  // Normalised comparison key, or null if `raw` is not a usable absolute path.
  // `relative: true` resolves a relative path against the working directory instead.
  function norm(raw, { relative = false } = {}) {
    if (typeof raw !== 'string' || !raw.trim() || raw.includes('\0')) return null;
    let s = expand(raw.trim());
    if (s === null) return null;
    if (platform === 'win32') {
      if (/^\\\\[?.]\\[A-Za-z]:/.test(s)) s = s.slice(4); // \\?\C:\x -> C:\x
      if (!relative && !/^([A-Za-z]:[\\/]|\\\\[^\\/]+[\\/][^\\/]+)/.test(s)) return null; // no drive-relative or rooted-only paths
    } else if (!relative && !s.startsWith('/')) {
      return null;
    }
    let r = P.resolve(s); // collapses `.` and `..`
    if (platform === 'win32') {
      // Windows ignores trailing dots and spaces in a name: `Windows.` is `Windows`.
      const { root } = P.parse(r);
      const rest = r.slice(root.length).split(P.sep).map((seg) => seg.replace(/[. ]+$/, '')).filter(Boolean);
      r = root + rest.join(P.sep);
    }
    r = realpath(r);
    return fold ? r.toLowerCase() : r;
  }

  function inside(child, parent) {
    if (child === parent) return true;
    return child.startsWith(parent.endsWith(P.sep) ? parent : parent + P.sep);
  }

  return { P, fold, home, env, expand, norm, inside, platform };
}

// Normalised key for each entry; unusable entries are dropped.
const keys = (ctx, list) => list.map((e) => ctx.norm(e)).filter((k) => k !== null);
const anyInside = (ctx, key, list) => keys(ctx, list).some((root) => ctx.inside(key, root));

function dataDirs(ctx, env) {
  const dirs = [];
  if (envGet(env, 'PC_CARE_HOME')) dirs.push(envGet(env, 'PC_CARE_HOME'));
  dirs.push(ctx.P.join(ctx.home, '.pc-care'));
  if (ctx.platform === process.platform) dirs.push(dataHome(env)); // lib/home.js, the real data dir
  return dirs;
}

function isProtected(p, options) {
  const o = options || {};
  const platform = o.platform || process.platform;
  const env = o.env || process.env;
  const homeDir = o.home || '';
  const ctx = makeCtx(platform, homeDir, env);
  const key = ctx.norm(p);
  if (key === null) return { protected: true, reason: 'not a usable absolute path' };
  const { P } = ctx;

  // Quarantine: any `.pc-care-quarantine` segment, anything under the pc-care data dir
  // (which holds quarantine/). Task 5 may extend this; the signature stays.
  const quarantineSeg = ctx.fold ? PROTECTED.quarantineSegment.toLowerCase() : PROTECTED.quarantineSegment;
  if (key.split(P.sep).includes(quarantineSeg) || anyInside(ctx, key, dataDirs(ctx, env))) {
    return { protected: true, reason: 'pc-care quarantine and data folder' };
  }

  // OS directories.
  const osDirs = platform === 'win32'
    ? PROTECTED.osDirs.win32
    : PROTECTED.osDirs.unix.concat(platform === 'darwin' ? PROTECTED.osDirs.darwin : []);
  if (anyInside(ctx, key, osDirs)) return { protected: true, reason: 'operating system directory' };

  // /Library and ~/Library, except their Caches and Logs subfolders (macOS).
  if (platform === 'darwin' && anyInside(ctx, key, PROTECTED.library.roots)) {
    const allowed = PROTECTED.library.roots.flatMap((r) => PROTECTED.library.allowedSubfolders.map((s) => r + '/' + s));
    if (!anyInside(ctx, key, allowed)) return { protected: true, reason: 'macOS Library folder (only Caches and Logs may be cleaned)' };
  }

  // Program Files: unless an uninstall, or a high-confidence leftover the user picked individually.
  if (platform === 'win32' && o.action !== 'uninstall') {
    const root = P.parse(key).root;
    const first = key.slice(root.length).split(P.sep)[0] || '';
    const inProgramFiles = first.startsWith(PROTECTED.programFilesNamePrefix) || anyInside(ctx, key, PROTECTED.programFiles);
    const f = o.finding;
    const exempt = !!(f && f.kind === 'leftover' && f.confidence === 'high' && o.individuallyPicked === true);
    if (inProgramFiles && !exempt) {
      return { protected: true, reason: 'Program Files (only a high-confidence leftover picked individually, or an uninstall, may touch it)' };
    }
  }

  // Personal folders, unless the user picked the item individually.
  if (o.individuallyPicked !== true) {
    const personal = [];
    for (const root of PROTECTED.personal.roots) for (const f of PROTECTED.personal.folders) personal.push(root + '/' + f);
    personal.push(...PROTECTED.personal.xdg);
    if (anyInside(ctx, key, personal)) return { protected: true, reason: 'personal folder (Documents, Pictures, Desktop, Videos, Music): pick the item individually' };
  }

  // Scope: must be equal to or inside a scope entry. Empty or missing scope means nothing is in scope.
  const scope = Array.isArray(o.scope) ? o.scope : [];
  if (!anyInside(ctx, key, scope)) return { protected: true, reason: 'outside the run scope' };

  return { protected: false };
}

function globToRegExp(glob, flags) {
  const src = glob.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.');
  return new RegExp('^' + src + '$', flags);
}

const NAME_PATTERNS = {
  fold: SENSITIVE.fileNames.map((g) => globToRegExp(g, 'i')),
  exact: SENSITIVE.fileNames.map((g) => globToRegExp(g, '')),
};

function isSensitive(p, options) {
  const o = options || {};
  const platform = o.platform || process.platform;
  const ctx = makeCtx(platform, o.home || '', o.env || process.env);
  const key = ctx.norm(p, { relative: true });
  if (key === null) return false;

  const dirs = SENSITIVE.dirs.all.concat(SENSITIVE.dirs[platform] || []);
  if (anyInside(ctx, key, dirs)) return true;

  const name = ctx.P.basename(key);
  return (ctx.fold ? NAME_PATTERNS.fold : NAME_PATTERNS.exact).some((re) => re.test(name));
}

module.exports = { isProtected, isSensitive };
