'use strict';
// Protected and sensitive path rules (spec 6.2 rules 3 and 4).
//   isProtected: paths `pc-care act` must refuse to touch, whatever the plan says.
//   protector: the same judgement for many paths, for a scan; act and what it runs ask isProtected each time.
//   isSensitive: locations where the guard hook makes Claude ask before reading.
// Pure path logic: every platform's rules run on any OS by passing `platform`. The only
// filesystem access is realpath, and only when `platform` is the platform we are running on.
const fs = require('fs');
const os = require('os');
const path = require('path');
const { home: dataHome, paths: dataPaths } = require('./home');

// Loaded once.
const PROTECTED = require('../data/protected-paths.json');
const SENSITIVE = require('../data/sensitive-paths.json');

// A segment that looks like an 8.3 short name (PROGRA~1, LONGNA~1).
const SHORT_NAME = /~\d/;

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
    if (out === '~' || out.startsWith('~/') || (platform === 'win32' && out.startsWith('~\\'))) out = home + out.slice(1);
    let missing = false;
    out = out.replace(/%([^%]+)%|\$(XDG_[A-Z_]+)/g, (m, a, b) => {
      const v = token(a || b);
      if (v === undefined) missing = true;
      return v === undefined ? m : v;
    });
    return missing ? null : out;
  }

  const realFn = () => fs.realpathSync.native || fs.realpathSync;

  // Resolve symlinks (and, on Windows, 8.3 short names) through the deepest existing ancestor, so a
  // not-yet-existing path beneath a symlinked directory is still judged by where it really lives.
  // `unresolved` lists the trailing segments the file system never confirmed: all of them when this
  // host is not the platform being judged or nothing on the way exists.
  function resolveReal(p) {
    const everything = () => ({ path: p, unresolved: p.slice(P.parse(p).root.length).split(P.sep).filter(Boolean) });
    if (!canTouchFs) return everything();
    const tail = [];
    let cur = p;
    for (;;) {
      try {
        const real = realFn()(cur);
        tail.reverse();
        return { path: tail.length ? P.join(real, ...tail) : real, unresolved: tail };
      } catch {
        const parent = P.dirname(cur);
        if (parent === cur) return everything();
        tail.push(P.basename(cur));
        cur = parent;
      }
    }
  }
  const realpath = (p) => resolveReal(p).path;

  // Normalised comparison key, or null if `raw` is not a usable absolute path.
  // `relative: true` resolves a relative path against the working directory instead.
  // `entry: true` keeps a link at the end of the path as the entry itself (only the parent
  // directory is resolved), which is what act renames or deletes; default resolves everything.
  // `flags`, when given, gets `shortName: true` if a Windows 8.3 short name (`PROGRA~1`) in the path
  // could not be resolved to the real name: the path cannot then be judged by what it really is.
  function norm(raw, { relative = false, entry = false, flags = null } = {}) {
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
    const parent = P.dirname(r);
    if (entry && parent !== r) {
      r = P.join(realpath(parent), P.basename(r));
    } else {
      const res = resolveReal(r);
      r = res.path;
      if (flags && platform === 'win32' && res.unresolved.some((seg) => SHORT_NAME.test(seg))) flags.shortName = true;
    }
    return fold ? r.toLowerCase() : r;
  }

  function inside(child, parent) {
    if (child === parent) return true;
    return child.startsWith(parent.endsWith(P.sep) ? parent : parent + P.sep);
  }

  // `key` equals, lies inside, or contains (is an ancestor of) `root`.
  const overlaps = (key, root) => inside(key, root) || inside(root, key);

  // The key of a fixed place (a rule's folder, home, the scope), resolved once for this ctx. Never used for the path that
  // is judged: that one is looked up each time.
  const known = new Map();
  function fixed(raw) {
    if (!known.has(raw)) known.set(raw, norm(raw));
    return known.get(raw);
  }

  return { P, fold, home, env, expand, norm, fixed, inside, overlaps, platform };
}

// Normalised key for each entry; unusable entries are dropped.
const keys = (ctx, list) => list.map((e) => ctx.fixed(e)).filter((k) => k !== null);
const anyInside = (ctx, key, list) => keys(ctx, list).some((root) => ctx.inside(key, root));
// Protected means the path, anything below it, or anything it contains.
const anyOverlap = (ctx, key, list) => keys(ctx, list).some((root) => ctx.overlaps(key, root));

// The data folder and every quarantine folder on record, read once for this ctx.
function ownDirs(ctx, env) {
  ctx.own ||= dataDirs(ctx, env).concat(indexRoots(ctx, env));
  return ctx.own;
}

function dataDirs(ctx, env) {
  const dirs = [];
  if (envGet(env, 'PC_CARE_HOME')) dirs.push(envGet(env, 'PC_CARE_HOME'));
  dirs.push(ctx.P.join(ctx.home, '.pc-care'));
  if (ctx.platform === process.platform) dirs.push(dataHome(env)); // lib/home.js, the real data dir
  return dirs;
}

// Quarantine roots recorded in quarantine-index.json (written by lib/quarantine.js: { roots: [...] }).
// Unreadable or malformed index: no extra roots, the fixed rules still apply.
function indexRoots(ctx, env) {
  if (ctx.platform !== process.platform) return [];
  try {
    const idx = JSON.parse(fs.readFileSync(dataPaths(env).quarantineIndex, 'utf8'));
    return Array.isArray(idx && idx.roots) ? idx.roots.filter((r) => typeof r === 'string' && r) : [];
  } catch {
    return [];
  }
}

// Which home to use: the one given, else the real one on this platform, else unknown.
function homeFor(o, platform) {
  if (o.home) return o.home;
  return platform === process.platform ? os.homedir() : '';
}

function personalRule(ctx, key, picked) {
  const { P } = ctx;
  const fold = (x) => (ctx.fold ? x.toLowerCase() : x);
  const folders = PROTECTED.personal.folders.map(fold);
  const staticFolders = [];
  for (const r of PROTECTED.personal.roots) for (const f of PROTECTED.personal.folders) staticFolders.push(r + '/' + f);
  staticFolders.push(...PROTECTED.personal.xdg);
  // An ancestor of a personal folder (home, a OneDrive root) is never lifted by a pick.
  const folderKeys = keys(ctx, staticFolders);
  if (folderKeys.some((f) => key !== f && ctx.inside(f, key))) return 'ancestor';
  let hit = folderKeys.some((f) => ctx.inside(key, f));
  // `~/OneDrive - <Org>` style roots (OneDrive for Business) matched by name under home.
  const homeKey = ctx.fixed('~');
  if (homeKey && ctx.inside(key, homeKey) && key !== homeKey) {
    const rel = key.slice(homeKey.length + (homeKey.endsWith(P.sep) ? 0 : 1)).split(P.sep);
    const globs = PROTECTED.personal.homeGlobRoots.map((g) => globToRegExp(g, 'i'));
    if (globs.some((re) => re.test(rel[0]))) {
      if (rel.length === 1) return 'ancestor';
      if (folders.includes(fold(rel[1]))) hit = true;
    }
  }
  return hit ? (picked ? null : 'personal') : null;
}

// Rule 3 for one resolved key. Scope is checked separately (it concerns the entry only).
function ruleFor(ctx, key, o, env) {
  const { P, platform } = ctx;

  // Quarantine: any `.pc-care-quarantine` segment, anything under or above the pc-care data dir
  // (which holds quarantine/), and every root the quarantine index has recorded.
  const quarantineSeg = ctx.fold ? PROTECTED.quarantineSegment.toLowerCase() : PROTECTED.quarantineSegment;
  if (key.split(P.sep).includes(quarantineSeg) || anyOverlap(ctx, key, ownDirs(ctx, env))) {
    return 'pc-care quarantine and data folder';
  }

  // Another user's profile: a sibling of home under its parent (bob next to home under Users, /home or /Users).
  // Skipped when the parent is a filesystem root (home such as /root), else it would cover everything.
  const homeKey = ctx.fixed('~');
  if (homeKey) {
    const parent = P.dirname(homeKey);
    if (parent !== homeKey && P.dirname(parent) !== parent && ctx.inside(key, parent) && key !== parent) {
      const name = key.slice(parent.length + (parent.endsWith(P.sep) ? 0 : 1)).split(P.sep)[0];
      const shared = platform === 'win32' ? 'public' : platform === 'darwin' ? 'shared' : null;
      if (name !== P.basename(homeKey) && name !== shared) return 'another user\'s profile';
    }
  }

  // Bare volume roots (D:\) and UNC share roots, and system folders on any volume.
  if (platform === 'win32') {
    const { root } = P.parse(key);
    if (key.length <= root.length || key + P.sep === root) return 'volume or share root';
    const first = key.slice(root.length).split(P.sep)[0];
    if (PROTECTED.volumeSystemFolders.includes(first)) return 'Windows system folder';
  }

  // OS directories (and anything containing one, such as / or C:\).
  const osDirs = platform === 'win32'
    ? PROTECTED.osDirs.win32
    : PROTECTED.osDirs.unix.concat(platform === 'darwin' ? PROTECTED.osDirs.darwin : []);
  if (anyOverlap(ctx, key, osDirs)) return 'operating system directory';
  if (platform === 'win32') {
    const root = P.parse(key).root;
    const rest = key.slice(root.length);
    if (rest && !rest.includes(P.sep) && PROTECTED.volumeRootFiles.includes(rest)) return 'Windows system file (pagefile, hibernation, swap)';
  }

  // /Library and ~/Library, except their Caches and Logs subfolders (macOS).
  if (platform === 'darwin' && anyOverlap(ctx, key, PROTECTED.library.roots)) {
    const allowed = PROTECTED.library.roots.flatMap((r) => PROTECTED.library.allowedSubfolders.map((s) => r + '/' + s));
    if (!anyInside(ctx, key, allowed)) return 'macOS Library folder (only Caches and Logs may be cleaned)';
  }

  // Program Files: unless an uninstall, or a high-confidence leftover the user picked individually.
  if (platform === 'win32' && o.action !== 'uninstall') {
    const pfKeys = keys(ctx, PROTECTED.programFiles);
    const root = P.parse(key).root;
    const segs = key.slice(root.length).split(P.sep).filter(Boolean);
    const byName = segs.length > 0 && segs[0].startsWith(PROTECTED.programFilesNamePrefix);
    const ancestor = pfKeys.some((r) => key !== r && ctx.inside(r, key));
    const inPf = byName || pfKeys.some((r) => ctx.inside(key, r));
    const strictlyInside = (byName && segs.length >= 2) || pfKeys.some((r) => key !== r && ctx.inside(key, r));
    const f = o.finding;
    const exempt = !!(f && f.kind === 'leftover' && f.confidence === 'high' && o.individuallyPicked === true) && strictlyInside;
    if (ancestor || (inPf && !exempt)) {
      return 'Program Files (only a high-confidence leftover picked individually, or an uninstall, may touch it)';
    }
  }

  // Personal folders, unless the user picked the item individually.
  const personal = personalRule(ctx, key, o.individuallyPicked === true);
  if (personal) return 'personal folder (Documents, Pictures, Desktop, Videos, Music, OneDrive): pick the item individually';

  return null;
}

// Strip trailing separators (never from a root), so the judgement and the action use the same path.
function normalizeTarget(p, platform) {
  if (typeof p !== 'string') return p;
  const P = (platform || process.platform) === 'win32' ? path.win32 : path.posix;
  const { root } = P.parse(p);
  let s = p;
  const trailing = P === path.win32 ? /[\\/]$/ : /\/$/;
  while (s.length > root.length && trailing.test(s)) s = s.slice(0, -1);
  return s;
}

// A checker for many paths: { platform, home, env, scope } -> { check(p, { finding, individuallyPicked, action }), inScope(p) }.
// The fixed places are resolved once, at their first use, so it is for one scan only: a link among them that changes, or a
// new quarantine folder, is not seen. Every path that is judged is resolved anew.
function protector(options) {
  const o = options || {};
  const platform = o.platform || process.platform;
  const env = o.env || process.env;
  const home = homeFor(o, platform);
  const ctx = makeCtx(platform, home, env);
  const scope = Array.isArray(o.scope) ? o.scope : [];
  return {
    check: (p, how) => judge(ctx, p, { ...how, scope, home, env, platform }),
    inScope: (p) => scopeHolds(ctx, p, scope),
  };
}

const isProtected = (p, options) => protector(options).check(p, options || {});

function judge(ctx, p, o) {
  const { env, platform } = o;
  p = normalizeTarget(p, platform);
  if (!o.home) return { protected: true, reason: 'home folder unknown, cannot tell personal folders apart' };
  // The entry act will rename or delete (a link stays a link), and the fully resolved target:
  // either one landing in a protected place is a refusal.
  const entry = ctx.norm(p, { entry: true });
  const flags = {};
  const target = ctx.norm(p, { flags });
  if (entry === null || target === null) return { protected: true, reason: 'not a usable absolute path' };
  // A short name that no existing folder confirms could stand for anything (C:\PROGRA~1 is Program Files).
  if (flags.shortName) return { protected: true, reason: 'Windows short (8.3) name that cannot be resolved to the real folder' };

  for (const key of entry === target ? [entry] : [entry, target]) {
    const reason = ruleFor(ctx, key, o, env);
    if (reason) return { protected: true, reason };
  }

  // Scope: must be equal to or inside a scope entry. Empty or missing scope means nothing is in scope.
  const { scope } = o;
  if (!anyInside(ctx, entry, scope)) return { protected: true, reason: 'outside the run scope' };
  // ...and so must the place a link inside scope leads to.
  if (target !== entry && !anyInside(ctx, target, scope)) return { protected: true, reason: 'link target outside scope' };

  return { protected: false };
}

// Is `p` itself (not just something under it) inside one of the scope entries? Same containment
// and path rules as the scope check in isProtected. On win32 a bare "D:" scope entry means the
// drive root. No protected-path rules apply here: this only answers the scope question.
const isInScope = (p, scope, options) => protector({ ...options, scope }).inScope(p);

function scopeHolds(ctx, p, scope) {
  const { platform } = ctx;
  const key = ctx.norm(normalizeTarget(p, platform), { entry: true });
  if (key === null) return false;
  const list = scope.map((e) => (platform === 'win32' && typeof e === 'string' && /^[A-Za-z]:$/.test(e.trim()) ? `${e.trim()}\\` : e));
  return anyInside(ctx, key, list);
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
  const homeDir = homeFor(o, platform);
  if (!homeDir) return true; // cannot locate home-based secrets: ask
  const ctx = makeCtx(platform, homeDir, o.env || process.env);
  const dirs = SENSITIVE.dirs.all.concat(SENSITIVE.dirs[platform] || []);
  const names = ctx.fold ? NAME_PATTERNS.fold : NAME_PATTERNS.exact;
  // Reading a link reads its target: check both the entry and where it leads.
  return [ctx.norm(p, { relative: true, entry: true }), ctx.norm(p, { relative: true })].some((key) => {
    if (key === null) return false;
    return anyInside(ctx, key, dirs) || names.some((re) => re.test(ctx.P.basename(key)));
  });
}

module.exports = { isProtected, isSensitive, isInScope, normalizeTarget, protector };
