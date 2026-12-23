'use strict';
// Known cache locations (data/caches.json) -> disk findings (spec 7.3). Read-only: this measures
// folders, it never deletes or runs a cleaner. The rule it keeps: a finding never offers an action
// that `act` would refuse, and never claims space its action does not free.
//   - one finding per entry, listing every existing path the entry matches;
//   - live folders (user Temp, crash dumps) list only their direct children untouched for 24 h;
//   - anything under %SystemRoot% is information only (act refuses it), except Windows' own
//     component cleanup, which is a native-clean item with no paths;
//   - entries that need admin go to needsAdmin when the scan is not elevated.
const nodeFs = require('fs');
const path = require('path');
const { sizeOf, budgetCheck } = require('../walk');
const { findingId } = require('../../findings');
const { isProtected } = require('../../protect');
const { binInScope } = require('../../actions/empty-bin');
const { scopeOf } = require('./common');

const PLATFORMS = ['win32', 'darwin', 'linux'];
const HOUR_MS = 3600e3;
const CHILDREN_PER_CHECK = 64;
const BROWSER_CACHE_DIRS = ['Cache', 'Code Cache', 'GPUCache', 'cache2'];
const TOKENS = ['TEMP', 'LOCALAPPDATA', 'APPDATA', 'SYSTEMROOT', 'XDG_CACHE_HOME', 'XDG_DATA_HOME', 'XDG_CONFIG_HOME'];
const PATTERN_HEAD = /^(~|%[^%\\/]+%|\$[A-Z_]+)(?:[\\/](.*))?$/;

const pathFor = (platform) => (platform === 'win32' ? path.win32 : path.posix);
const nonEmpty = (s) => typeof s === 'string' && s.trim().length > 0;

function loadEntries() {
  return require('../../../data/caches.json');
}

// ---------------------------------------------------------------- data file validation

function checkPattern(pattern, { allowBare, label }) {
  const errs = [];
  if (!nonEmpty(pattern)) return [`${label}: pattern must be a non-empty string`];
  const p = pattern.replace('<drive>', 'C');
  const m = PATTERN_HEAD.exec(p);
  let rest;
  if (m) {
    const name = m[1] === '~' ? '~' : m[1].replace(/^%|%$|^\$/g, '').toUpperCase();
    if (name !== '~' && !TOKENS.includes(name)) errs.push(`${label}: unknown variable ${m[1]}`);
    rest = m[2] || '';
    if (name === '~' && rest === '') errs.push(`${label}: the home folder itself is never a cache location`);
  } else if (/^[A-Za-z]:[\\/]/.test(p) || p.startsWith('/')) {
    rest = p.replace(/^[A-Za-z]:[\\/]/, '').replace(/^\/+/, '');
    if (rest === '') errs.push(`${label}: a volume root is never a cache location`);
  } else {
    errs.push(`${label}: must start with ~, %VAR%, $XDG_VAR or an absolute path`);
    return errs;
  }
  const segs = rest === '' ? [] : rest.split(/[\\/]/);
  if (segs.some((s) => s === '' || s === '.' || s === '..')) errs.push(`${label}: empty, . or .. segment`);
  if (rest === '' && m && m[1] !== '~' && !allowBare) errs.push(`${label}: a bare variable needs contents: true`);
  return errs;
}

const patternsOf = (paths, platform) => (Array.isArray(paths) ? paths : (paths && paths[platform]) || []);

function validateEntry(e) {
  if (!e || typeof e !== 'object') return ['entry must be an object'];
  const errs = [];
  const id = e.id;
  if (typeof id !== 'string' || !/^[a-z0-9-]+$/.test(id)) errs.push('id must be lowercase letters, digits and dashes');
  const L = (s) => `${id}: ${s}`;
  if (!Array.isArray(e.platforms) || e.platforms.length === 0 || !e.platforms.every((p) => PLATFORMS.includes(p))) errs.push(L(`platforms must be a non-empty subset of ${PLATFORMS.join(', ')}`));
  for (const k of ['category', 'title', 'reason']) if (!nonEmpty(e[k])) errs.push(L(`${k} must be a non-empty string`));
  if (!['safe', 'check'].includes(e.tier)) errs.push(L('tier must be safe or check'));
  if (e.needsAdmin !== undefined && e.needsAdmin !== true) errs.push(L('needsAdmin, when present, must be true'));
  if (e.note !== undefined && !nonEmpty(e.note)) errs.push(L('note must be a non-empty string'));

  const kinds = ['nativeClean', 'emptyBin', 'infoOnly'].filter((k) => e[k] !== undefined);
  if (kinds.length > 1) errs.push(L(`only one of nativeClean, emptyBin, infoOnly (found ${kinds.join(', ')})`));
  if (e.nativeClean !== undefined) {
    const n = e.nativeClean;
    if (!n || !Array.isArray(n.command) || n.command.length === 0 || !n.command.every(nonEmpty)) errs.push(L('nativeClean.command must be a non-empty list of strings'));
    if (!n || n.reversible !== false) errs.push(L('nativeClean.reversible must be false'));
    if (n && n.timeoutMs !== undefined && !(Number.isFinite(n.timeoutMs) && n.timeoutMs > 0)) errs.push(L('nativeClean.timeoutMs must be a positive number'));
  }
  if (e.emptyBin !== undefined && e.emptyBin !== true) errs.push(L('emptyBin must be true'));
  if (e.infoOnly !== undefined && !nonEmpty(e.infoOnly)) errs.push(L('infoOnly must say how to clear it'));

  if (e.contents !== undefined && e.contents !== true) errs.push(L('contents must be true'));
  if (e.minAgeHours !== undefined && !(e.contents === true && Number.isFinite(e.minAgeHours) && e.minAgeHours > 0)) errs.push(L('minAgeHours needs contents: true and a positive number'));
  if (e.excludeClaimed !== undefined && !(e.contents === true && e.excludeClaimed === true)) errs.push(L('excludeClaimed needs contents: true'));
  if (e.contents && (e.nativeClean || e.emptyBin)) errs.push(L('contents cannot be combined with nativeClean or emptyBin'));

  // paths: a list for every listed platform, or an object keyed by platform
  let all = [];
  if (Array.isArray(e.paths)) {
    all = e.paths;
  } else if (e.paths && typeof e.paths === 'object') {
    for (const [k, v] of Object.entries(e.paths)) {
      if (!Array.isArray(e.platforms) || !e.platforms.includes(k)) errs.push(L(`paths has a list for ${k}, which the entry does not list in platforms`));
      if (!Array.isArray(v)) errs.push(L(`paths.${k} must be a list`));
      else all = all.concat(v);
    }
  } else {
    errs.push(L('paths must be a list, or an object of lists keyed by platform'));
  }
  for (const p of all) errs.push(...checkPattern(p, { allowBare: e.contents === true, label: L(p) }));

  // location: where a path-less entry (native-clean, bin) lives; used to detect it and as evidence
  const locations = typeof e.location === 'string' ? [e.location] : e.location && typeof e.location === 'object' ? Object.values(e.location) : [];
  if (e.location !== undefined && locations.length === 0) errs.push(L('location must be a pattern or an object of patterns keyed by platform'));
  for (const p of locations) errs.push(...checkPattern(p, { allowBare: false, label: L(`location ${p}`) }));
  if ((e.nativeClean && all.length === 0 || e.emptyBin) && locations.length === 0) errs.push(L('a path-less item needs a location'));
  if (e.emptyBin && e.location && typeof e.location === 'object') {
    for (const p of e.platforms || []) if (!e.location[p]) errs.push(L(`location is missing for ${p}`));
  }

  // browsers: cache folders only, never a profile root (spec 6.2)
  if (e.category === 'browser cache') {
    for (const p of all) {
      const last = String(p).split(/[\\/]/).pop();
      if (!BROWSER_CACHE_DIRS.includes(last)) errs.push(L(`${p}: browser entries may only list ${BROWSER_CACHE_DIRS.join(', ')} folders`));
    }
    if (!/close the browser/i.test(String(e.note || ''))) errs.push(L('browser entries need a note to close the browser first'));
  }

  // Anything under %SystemRoot% is refused by act: information only, or Windows' own cleanup with no paths.
  const underRoot = (p) => /^%SystemRoot%/i.test(String(p));
  if (all.some(underRoot) || locations.some(underRoot)) {
    if (e.needsAdmin !== true) errs.push(L('items under %SystemRoot% need needsAdmin: true'));
    if (!(e.infoOnly || (e.nativeClean && all.length === 0))) errs.push(L('items under %SystemRoot% must be information only, or native-clean with no paths'));
  }
  return errs;
}

// ---------------------------------------------------------------- pattern expansion

function envGet(env, name, platform) {
  if (!env) return undefined;
  if (typeof env[name] === 'string' && env[name]) return env[name];
  if (platform === 'win32') {
    const lower = name.toLowerCase();
    for (const k of Object.keys(env)) if (k.toLowerCase() === lower && typeof env[k] === 'string' && env[k]) return env[k];
  }
  return undefined;
}

// A drive-letter or UNC path on win32, a rooted path elsewhere. "\\foo" and "D:foo" are not places.
function isStrictAbsolute(v, platform) {
  if (typeof v !== 'string' || v.includes('\0')) return false;
  return platform === 'win32' ? /^([A-Za-z]:[\\/]|\\\\[^\\/]+[\\/][^\\/]+)/.test(v) : v.startsWith('/');
}

// The home folder when it is a usable absolute path, else null: nothing is ever built from a relative home.
function usableHome(ctx) {
  return isStrictAbsolute(ctx.home, ctx.platform) ? ctx.home : null;
}

const TEMP_NAME = /^te?mp\d*$/i; // Temp, Tmp, temp, Temp2 ...
const CACHE_NAME = /cache/i;

// An environment value is trusted as a base folder only when it is an absolute path that is not a
// volume root, not the home folder and not above it, and (for temp and cache variables) has a segment
// that looks like what the variable says: a folder merely called D:\Projects is never "temp".
function envBase(value, kind, ctx) {
  const P = pathFor(ctx.platform);
  if (!isStrictAbsolute(value, ctx.platform)) return undefined;
  const fold = (x) => (ctx.platform === 'win32' ? x.toLowerCase() : x);
  const strip = (x) => {
    const root = P.parse(x).root;
    let t = x;
    while (t.length > root.length && /[\\/]$/.test(t)) t = t.slice(0, -1);
    return t;
  };
  const n = strip(P.normalize(value));
  const root = P.parse(n).root;
  if (n.length <= root.length) return undefined;
  const home = usableHome(ctx);
  if (home) {
    const h = fold(strip(P.normalize(home)));
    const v = fold(n);
    if (v === h || h.startsWith(v.endsWith(P.sep) ? v : v + P.sep)) return undefined;
  }
  const segments = n.slice(root.length).split(P.sep).filter(Boolean);
  if (kind === 'temp' && !segments.some((x) => TEMP_NAME.test(x))) return undefined;
  if (kind === 'cache' && !segments.some((x) => CACHE_NAME.test(x))) return undefined;
  return n;
}

function tokenValue(name, ctx) {
  const P = pathFor(ctx.platform);
  const env = (n, kind) => envBase(envGet(ctx.env, n, ctx.platform), kind, ctx);
  const home = usableHome(ctx);
  const underHome = (...segs) => (home ? P.join(home, ...segs) : undefined);
  const local = () => env('LOCALAPPDATA') || underHome('AppData', 'Local');
  const sub = (base, ...segs) => (base ? P.join(base, ...segs) : undefined);
  switch (name.toUpperCase()) {
    case 'LOCALAPPDATA': return local();
    case 'APPDATA': return env('APPDATA') || underHome('AppData', 'Roaming');
    case 'SYSTEMROOT': return env('SystemRoot') || env('windir') || 'C:\\Windows';
    case 'TEMP': return env('TEMP', 'temp') || env('TMP', 'temp') || sub(local(), 'Temp');
    case 'XDG_CACHE_HOME': return env('XDG_CACHE_HOME', 'cache') || underHome('.cache');
    case 'XDG_DATA_HOME': return env('XDG_DATA_HOME') || underHome('.local', 'share');
    case 'XDG_CONFIG_HOME': return env('XDG_CONFIG_HOME') || underHome('.config');
    default: return undefined;
  }
}

// pattern -> { base, segments } (segments may hold `*`), or null when a variable has no value.
function splitPattern(pattern, ctx) {
  const P = pathFor(ctx.platform);
  const m = PATTERN_HEAD.exec(pattern);
  let base;
  let rest;
  if (m) {
    base = m[1] === '~' ? usableHome(ctx) : tokenValue(m[1].replace(/^%|%$|^\$/g, ''), ctx);
    rest = m[2] || '';
  } else if (P.isAbsolute(pattern)) {
    const root = P.parse(pattern).root;
    base = root;
    rest = pattern.slice(root.length);
  } else {
    return null;
  }
  if (!base) return null;
  return { base, segments: rest.split(/[\\/]/).filter(Boolean) };
}

const segmentRegExp = (seg, platform) => new RegExp(`^${seg.replace(/[.+^${}()|[\]\\?]/g, '\\$&').replace(/\*/g, '.*')}$`, platform === 'win32' ? 'i' : '');

// Existing, non-link paths a pattern matches, sorted. `*` stands for part of one path segment.
async function matchPattern(pattern, ctx) {
  const sp = splitPattern(pattern, ctx);
  if (!sp || sp.segments.some((s) => s === '.' || s === '..')) return [];
  const P = pathFor(ctx.platform);
  const fs = ctx.fs || nodeFs;
  let cur = [sp.base];
  for (const seg of sp.segments) {
    if (!seg.includes('*')) {
      cur = cur.map((c) => P.join(c, seg));
      continue;
    }
    const re = segmentRegExp(seg, ctx.platform);
    const next = [];
    for (const c of cur) {
      let names;
      try {
        names = await fs.promises.readdir(c);
      } catch {
        continue; // missing, not a folder, or unreadable
      }
      for (const n of [...names].sort()) if (re.test(n)) next.push(P.join(c, n));
    }
    cur = next;
  }
  const out = [];
  for (const p of cur) {
    try {
      const st = await fs.promises.lstat(p);
      if (!st.isSymbolicLink()) out.push(p); // a link is never listed: act would judge its target
    } catch {
      // not there, or not readable
    }
  }
  return out.sort();
}

async function matchAll(patterns, ctx) {
  const seen = new Set();
  const out = [];
  for (const pat of patterns) {
    for (const p of await matchPattern(pat, ctx)) {
      if (!seen.has(p)) {
        seen.add(p);
        out.push(p);
      }
    }
  }
  return out;
}

// ---------------------------------------------------------------- drives and locations

function driveOfPath(s) {
  const m = /^([A-Za-z]):/.exec(String(s || ''));
  return m ? m[1].toUpperCase() : null;
}

function systemDrive(ctx) {
  return driveOfPath(envGet(ctx.env, 'SystemDrive', 'win32')) || driveOfPath(ctx.home) || 'C';
}

// Drive letters the run's scope names. There is no fallback: a scope that names no drive reaches no bin.
function driveLettersInScope(ctx) {
  const drives = [];
  for (const s of ctx.scope || []) {
    const d = driveOfPath(s);
    if (d && !drives.includes(d)) drives.push(d);
  }
  return drives;
}

const locationPatterns = (entry, platform) => {
  const l = entry.location;
  if (!l) return [];
  return typeof l === 'string' ? [l] : l[platform] ? [l[platform]] : [];
};

// ---------------------------------------------------------------- findings

function actionsFor(entry, drive) {
  if (entry.emptyBin) return [{ type: 'empty-bin', reversible: false, ...(drive ? { drive } : {}) }];
  if (entry.infoOnly) return [];
  if (entry.nativeClean) {
    const n = entry.nativeClean;
    return [{ type: 'native-clean', reversible: false, command: [...n.command], ...(n.timeoutMs ? { timeoutMs: n.timeoutMs } : {}) }];
  }
  return [entry.tier === 'check' ? { type: 'quarantine', reversible: true } : { type: 'delete-permanent', reversible: false }];
}

function reasonsFor(entry, actions) {
  // reasons[0] is the line the report shows beside the size: for an information-only item, how to clear it by hand.
  const r = entry.infoOnly ? [`Clear it by hand: ${entry.infoOnly}`] : [];
  r.push(entry.reason);
  if (entry.note) r.push(entry.note);
  if (entry.contents && entry.minAgeHours) r.push(`Only items untouched for ${entry.minAgeHours} hours or more are listed.`);
  if (entry.infoOnly) r.push('pc-care does not change this one.');
  const a = actions[0];
  if (a && a.type === 'native-clean') r.push(`Cleaned by the owning tool (${a.command.join(' ')}); this cannot be undone.`);
  if (a && a.type === 'delete-permanent') r.push('Deleted for good, not moved to quarantine: it is rebuilt automatically, so quarantining it would free nothing.');
  if (a && a.type === 'quarantine') r.push('Moved to quarantine first, so it can be restored until you empty the quarantine.');
  return r;
}

function makeFinding(entry, { key, title, paths, sizeBytes, partial, location, drive }) {
  const actions = actionsFor(entry, drive);
  const f = {
    id: findingId('cache', key || entry.id),
    skill: 'disk-cleanup',
    kind: 'cache',
    category: entry.category,
    title: title || entry.title,
    paths,
    sizeBytes,
    tier: entry.tier,
    reasons: reasonsFor(entry, actions),
    actions,
    evidence: { entry: entry.id, ...(location ? { location } : {}), ...(entry.minAgeHours ? { minAgeHours: entry.minAgeHours } : {}) },
  };
  if (entry.needsAdmin) f.needsAdmin = true;
  if (partial) f.partial = true;
  return f;
}

// Would `act` accept these paths for this entry's action? The same protected-path and scope rules it
// applies, checked now, so a finding never lists what act would refuse. Information-only items and
// bins carry no path action, so for them only the scope counts.
function pathGuard(entry, ctx) {
  const actions = actionsFor(entry);
  const type = actions[0] && actions[0].type;
  if (!['native-clean', 'quarantine', 'delete-permanent'].includes(type)) return scopeOf(ctx).holds;
  const home = usableHome(ctx);
  if (!home) return () => false;
  const finding = { kind: 'cache', tier: entry.tier, actions };
  return (p) => !isProtected(p, { platform: ctx.platform, home, env: ctx.env || {}, scope: ctx.scope, finding, individuallyPicked: false, action: type }).protected;
}

// Direct children of `dir` that qualify for a "contents" entry, with their sizes.
async function childrenOf(dir, entry, ctx, claimed, allowed) {
  const P = pathFor(ctx.platform);
  const fs = ctx.fs || nodeFs;
  const fold = (s) => (ctx.platform === 'win32' ? s.toLowerCase() : s);
  const nowMs = ctx.now instanceof Date ? ctx.now.getTime() : Date.now();
  const minAgeMs = (entry.minAgeHours || 0) * HOUR_MS;
  const out = { paths: [], bytes: 0, partial: false };
  let names;
  try {
    names = await fs.promises.readdir(dir);
  } catch (e) {
    if (!e || (e.code !== 'ENOENT' && e.code !== 'ENOTDIR')) out.unreadable = true;
    return out;
  }
  // one folder (a user's Temp) can hold more than the whole budget allows for: look at the clock now and then
  const overBudget = budgetCheck(ctx);
  let seen = 0;
  for (const name of [...names].sort()) {
    if (++seen % CHILDREN_PER_CHECK === 0 && overBudget()) {
      out.partial = true;
      break;
    }
    const p = P.join(dir, name);
    if (claimed && claimed.some((q) => fold(q) === fold(p) || fold(q).startsWith(fold(p) + P.sep) || fold(p).startsWith(fold(q) + P.sep))) continue;
    let st;
    try {
      st = await fs.promises.lstat(p);
    } catch {
      continue;
    }
    if (st.isSymbolicLink()) continue;
    if (minAgeMs > 0 && nowMs - st.mtimeMs < minAgeMs) continue;
    if (!allowed(p)) continue; // act would refuse it (asked last: it takes the longest)
    let bytes;
    let newest = st.mtimeMs;
    if (st.isFile()) {
      bytes = st.size;
    } else if (st.isDirectory()) {
      const r = await sizeOf(p, ctx);
      if (minAgeMs > 0) {
        // Without every file's time we cannot say the folder is old: leave it out.
        if (r.partial) {
          out.partial = true;
          continue;
        }
        if (r.skippedDirs > 0) continue;
        newest = Math.max(newest, r.newestMtimeMs);
      } else if (r.partial) {
        out.partial = true;
      }
      bytes = r.bytes;
    } else {
      continue;
    }
    if (minAgeMs > 0 && nowMs - newest < minAgeMs) continue;
    out.paths.push(p);
    out.bytes += bytes;
  }
  return out;
}

async function measure(paths, ctx) {
  let bytes = 0;
  let partial = false;
  for (const p of paths) {
    const r = await sizeOf(p, ctx);
    bytes += r.bytes;
    if (r.partial) partial = true;
  }
  return { bytes, partial };
}

// The bins a scan of this scope offers to empty, with the folders of each: one per drive in scope on win32.
async function binTargets(entry, ctx) {
  const platform = ctx.platform;
  const out = [];
  const targets = platform === 'win32'
    ? driveLettersInScope(ctx).map((d) => ({ drive: d, pattern: entry.location.win32.replace('<drive>', d), title: `Recycle Bin (${d}:)`, key: `${entry.id}:${d}` }))
    : [{ pattern: locationPatterns(entry, platform)[0], title: 'Trash', key: entry.id }];
  for (const t of targets) {
    if (!t.pattern) continue;
    // Only when the bin folders themselves are inside the scope (D:\Projects does not reach D:'s whole bin).
    if (!binInScope({ platform, home: ctx.home, env: ctx.env, scope: ctx.scope, drive: t.drive })) continue;
    const found = await matchPattern(t.pattern, ctx);
    if (found.length > 0) out.push({ ...t, found });
  }
  return out;
}

// Every folder of those bins. Emptying cannot be undone, so the large-file scanner checks what is in them.
async function binFolders(ctx, options = {}) {
  const out = [];
  for (const e of options.entries || loadEntries()) {
    if (!e.emptyBin || validateEntry(e).length > 0 || !e.platforms.includes(ctx.platform)) continue;
    for (const t of await binTargets(e, ctx)) out.push(...t.found);
  }
  return out;
}

async function binFindings(entry, ctx) {
  const out = [];
  for (const t of await binTargets(entry, ctx)) {
    const { found } = t;
    const size = await measure(found, ctx);
    if (size.bytes === 0 && !size.partial) continue; // nothing in it: nothing to offer
    out.push(makeFinding(entry, { key: t.key, title: t.title, paths: [], sizeBytes: size.bytes, partial: size.partial, location: found[0], drive: t.drive }));
  }
  return out;
}

// ---------------------------------------------------------------- scan

async function scanCachesDetailed(ctx, options = {}) {
  const platform = ctx.platform;
  const all = options.entries || loadEntries();
  const entries = [];
  for (const e of all) {
    const errs = validateEntry(e);
    if (errs.length > 0) {
      if (ctx.log) ctx.log(`skipping caches.json entry ${e && e.id}: ${errs[0]}`);
      continue;
    }
    if (e.platforms.includes(platform)) entries.push(e);
  }

  // Everything each entry matches now, so "claimed" folders are known before ~/.cache is split.
  const matches = new Map();
  const failed = []; // titles of the entries that could not be checked
  const fail = (e, err) => {
    if (!failed.includes(e.title)) failed.push(e.title);
    if (ctx.log) ctx.log(`caches.json entry ${e.id} failed: ${err.message}`);
  };
  for (const e of entries) {
    if (e.emptyBin) continue;
    try {
      const pats = patternsOf(e.paths, platform);
      matches.set(e.id, await matchAll(pats.length > 0 ? pats : locationPatterns(e, platform), ctx));
    } catch (err) {
      fail(e, err);
      matches.set(e.id, []);
    }
  }

  const findings = [];
  const needsAdmin = [];
  const scope = scopeOf(ctx);
  const unreadable = new Set(); // cache folders whose listing failed
  for (const e of entries) {
    try {
      if (e.emptyBin) {
        findings.push(...await binFindings(e, ctx));
        continue;
      }
      // before anything is read or measured: what lies outside the scope is not looked into
      const found = (matches.get(e.id) || []).filter(e.contents ? scope.touches : scope.holds);
      if (found.length === 0) continue;
      if (e.needsAdmin && !ctx.isAdmin) {
        if (!needsAdmin.includes(e.title)) needsAdmin.push(e.title);
        continue;
      }
      const hasPaths = patternsOf(e.paths, platform).length > 0;
      if (!hasPaths) {
        // Windows' component cleanup, journalctl: nothing to list, and the gain is unknown until it runs.
        findings.push(makeFinding(e, { paths: [], sizeBytes: 0, location: found[0] }));
        continue;
      }
      const allowed = pathGuard(e, ctx);
      let paths = e.contents ? [] : found.filter(allowed);
      let size;
      if (e.contents) {
        const claimed = e.excludeClaimed ? [...matches].filter(([id]) => id !== e.id).flatMap(([, v]) => v) : null;
        let bytes = 0;
        let partial = false;
        for (const dir of found) {
          const c = await childrenOf(dir, e, ctx, claimed, allowed);
          paths.push(...c.paths);
          bytes += c.bytes;
          if (c.partial) partial = true;
          if (c.unreadable) unreadable.add(dir);
        }
        size = { bytes, partial };
      } else {
        size = await measure(paths, ctx);
      }
      if (paths.length === 0) continue; // everything was refused, or nothing qualified
      if (size.bytes === 0 && !size.partial) continue; // empty: nothing to reclaim
      findings.push(makeFinding(e, { paths, sizeBytes: size.bytes, partial: size.partial }));
    } catch (err) {
      fail(e, err);
    }
  }
  const notes = failed.length ? [`${failed.length} cache location${failed.length === 1 ? '' : 's'} could not be checked: ${failed.join(', ')}.`] : [];
  if (unreadable.size > 0) notes.push(`${unreadable.size} cache folder${unreadable.size === 1 ? '' : 's'} could not be read, so what is inside was not checked.`);
  return { findings, needsAdmin, partial: notes.length > 0, notes };
}

// Every existing folder some caches.json entry matches, from every platform's list (not only this one's):
// [{ path, contents, needsAdmin }]. `contents` entries own what is inside the folder. The leftover scanner uses it so a
// folder a cache entry already covers is never listed a second time.
async function coveredPaths(ctx, options = {}) {
  const out = [];
  for (const e of options.entries || loadEntries()) {
    if (validateEntry(e).length > 0) continue;
    const pats = [];
    if (Array.isArray(e.paths)) pats.push(...e.paths);
    else if (e.paths && typeof e.paths === 'object') for (const v of Object.values(e.paths)) pats.push(...v);
    if (typeof e.location === 'string') pats.push(e.location);
    else if (e.location && typeof e.location === 'object') pats.push(...Object.values(e.location));
    try {
      for (const p of await matchAll(pats.filter((x) => !String(x).includes('<drive>')), ctx)) out.push({ path: p, contents: e.contents === true, needsAdmin: e.needsAdmin === true });
    } catch {
      // an entry that cannot be matched covers nothing
    }
  }
  return out;
}

async function scanCaches(ctx, options) {
  return (await scanCachesDetailed(ctx, options)).findings;
}

module.exports = { scanCaches, scanCachesDetailed, coveredPaths, binFolders, loadEntries, validateEntry, splitPattern, driveLettersInScope, systemDrive };
