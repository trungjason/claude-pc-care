'use strict';
// Folders that no installed program accounts for (spec 7.3, "Leftovers") -> findings. Read-only: it lists a few
// well-known parent folders, measures the candidates and compares their names with the installed-programs list.
// Rules it keeps (rulings L1 to L5), because a wrong flag here moves someone's data:
//   - an incomplete or empty program list means no leftovers at all, with a note saying why;
//   - the wording never states "leftover of an uninstalled program" as a fact: many tools never appear in a
//     programs list (portable apps, npm/pip/cargo/go tools, games' save folders), so it says "no installed
//     program matches";
//   - a folder under Roaming, Local AppData, ~/.config or ~/.local/share holds settings or saves and is at best
//     'yours'; only ProgramData, Program Files and cache folders can be 'check';
//   - on macOS, ~/Library outside Caches and Logs is protected: those findings are information only;
//   - a folder a caches.json entry already covers is never listed again;
//   - a folder untouched for less than 30 days (newest file anywhere inside), or one whose walk was partial or
//     unreadable, is never listed; nor is one holding a program that is on PATH;
//   - a folder that matches an installed program in any way (its name, publisher, bundle id, install folder, an
//     executable, or any folder of an install path below its root) is in use, and nothing below it is ever a
//     finding (R-a); the programs it is compared with also include hidden registry rows, Store packages and the
//     executables of services and running programs (R-e).
const { sizeOf, budgetCheck } = require('../walk');
const { findingId } = require('../../findings');
const { cleanText } = require('../../text');
const { listProgramsDetailed } = require('./programs');
const { coveredPaths, systemDrive } = require('./caches');
const { DAY_MS, pathFor, fsOf, nowMs, envGet, usableHome, keyOf, insideKey, makeGuard, scopeOf } = require('./common');

const RECENT_DAYS = 30;
const HIGH_BELOW = 0.3; // a score under this: nothing resembles the folder
const MATCH_FROM = 0.6; // a score from this up: the folder belongs to an installed program

// ---------------------------------------------------------------- names

const NOISE = new Set(['inc', 'llc', 'ltd', 'corp', 'software', 'technologies']);
const REVERSE_DNS = new Set(['com', 'org', 'net', 'io', 'app', 'co', 'dev', 'edu', 'gov', 'me']);
const NOISE_TAIL = /(inc|llc|ltd|corp|software|technologies)+$/u;

// Lowercase words (letters and digits of any script) without the company-suffix words.
const wordsOf = (s) => String(s || '').toLowerCase().split(/[^\p{L}\p{N}\p{M}]+/u).filter((w) => w && !NOISE.has(w));

function describe(text) {
  const words = wordsOf(text);
  let norm = words.join('');
  const cut = norm.replace(NOISE_TAIL, '');
  if (cut.length >= 3) norm = cut;
  const bigrams = new Set();
  for (let i = 0; i + 1 < norm.length; i++) bigrams.add(norm.slice(i, i + 2));
  return { words, norm, bigrams };
}

function containsSeq(hay, needle) {
  if (needle.length === 0 || needle.length > hay.length) return false;
  for (let i = 0; i + needle.length <= hay.length; i++) {
    if (needle.every((w, j) => hay[i + j] === w)) return true;
  }
  return false;
}

function dice(a, b) {
  if (a.size === 0 || b.size === 0) return 0;
  let common = 0;
  for (const x of a) if (b.has(x)) common++;
  return (2 * common) / (a.size + b.size);
}

function scoreOne(d, c) {
  if (!d.norm || !c.norm) return 0;
  if (d.norm === c.norm) return 1;
  let best = 0;
  if (d.norm.length >= 3 && containsSeq(c.words, d.words)) best = 0.9; // "Code" inside "Microsoft Visual Studio Code"
  else if (c.norm.length >= 3 && containsSeq(d.words, c.words)) best = 0.8; // "Foo Studio Beta" holds "Foo Studio"
  else {
    const [s, l] = d.norm.length <= c.norm.length ? [d.norm, c.norm] : [c.norm, d.norm];
    if (s.length >= 4 && l.includes(s)) best = s.length / l.length;
  }
  return Math.max(best, dice(d.bigrams, c.bigrams));
}

const baseName = (p) => String(p || '').split(/[\\/]/).filter(Boolean).pop() || '';

// What a program is called by, as comparable names: its name, publisher, bundle id or package name (whole and in
// parts), install folder name, executable names, and every folder of an install or executable path below one of
// `roots` (ProgramData\\Tencent for ...\\Tencent\\QQMusic).
const DESCRIBED = new WeakMap();

function segmentsBelow(p, roots, platform) {
  const P = pathFor(platform);
  const key = keyOf(p, platform);
  for (const r of roots) {
    const rk = keyOf(r, platform);
    if (key !== rk && insideKey(key, rk, platform)) return P.relative(r, p).split(/[\\/]/).filter((x) => x && x !== '..');
  }
  return [];
}

function namesOf(programs, { roots = [], platform = 'win32' } = {}) {
  const cacheKey = `${platform}|${roots.join('|')}`;
  let byRoots = DESCRIBED.get(programs);
  if (!byRoots) DESCRIBED.set(programs, (byRoots = new Map()));
  if (byRoots.has(cacheKey)) return byRoots.get(cacheKey);
  const out = [];
  for (const p of programs) {
    const texts = [p.name, p.publisher, baseName(p.installDir)];
    for (const id of [p.bundleId, p.packageName]) {
      if (!id) continue;
      const parts = String(id).split('.').filter((x) => x && !REVERSE_DNS.has(x.toLowerCase()));
      texts.push(parts.join(' '), ...parts.filter((x) => x.length >= 3));
    }
    if (p.installDir) texts.push(...segmentsBelow(p.installDir, roots, platform));
    for (const e of p.executables || []) {
      texts.push(baseName(e).replace(/\.exe$/i, ''));
      texts.push(...segmentsBelow(e, roots, platform).slice(0, -1));
    }
    for (const t of texts) {
      const d = describe(t);
      if (d.norm) out.push({ ...d, program: p });
    }
  }
  byRoots.set(cacheKey, out);
  return out;
}

// -> 0..1: how well a folder name matches the installed programs (name, publisher, bundle id parts, install
// folder name). 1 is the same name; under 0.3 nothing resembles it; 0.6 and over counts as a match.
function matchScore(dirName, programs, opts) {
  return closestMatch(dirName, programs, opts).score;
}

function closestMatch(dirName, programs, opts) {
  let d = describe(dirName);
  // a bundle-id folder (com.contoso.paint) is compared without its reverse-DNS prefix
  const raw = String(dirName || '');
  if (/^[a-z0-9-]+(\.[a-z0-9_-]+){2,}$/i.test(raw) && REVERSE_DNS.has(raw.split('.')[0].toLowerCase())) {
    d = describe(raw.split('.').slice(1).join(' '));
  }
  let best = { score: 0, program: null };
  if (!String(dirName || '').trim()) return best;
  if (!d.norm) return { score: 1, program: null }; // nothing comparable in the name (symbols, emoji): treated as matched, never flagged
  if (d.norm.length < 3) return { score: 1, program: null }; // too short to compare (R, Qt): treated as matched, never flagged
  for (const c of namesOf(programs, opts)) {
    const s = scoreOne(d, c);
    if (s > best.score) best = { score: s, program: c.program };
    if (best.score >= 1) break;
  }
  return best;
}

// ---------------------------------------------------------------- places and shared folders

// Folders many programs share: never a leftover, whatever the programs list says.
const SHARED = new Set([
  'microsoft', 'packages', 'temp', 'tmp', 'programs', 'apple', 'apple computer', 'windows', 'windowsapps', 'common files',
  'microsoft shared', 'package cache', 'ssh', 'usoprivate', 'usoshared', 'connecteddevicesplatform', 'd3dscache',
  'placeholdertilelogofolder', 'virtualstore', 'crashdumps', 'publishers', 'comms', 'history', 'inetcache', 'iconcache',
  'tokenbroker', 'application data', 'desktop', 'documents', 'start menu', 'templates', 'modifiablewindowsapps', 'windows nt',
  'internet explorer', 'reference assemblies', 'msbuild', 'dotnet', 'nuget', 'npm', 'pip', 'python',
  // operating system, licensing, anti-cheat and driver folders
  'hyper-v', 'wsl', 'flexnet', 'flexlm', 'easyanticheat', 'easyanticheat_eos', 'battleye', 'punkbuster', 'xigncode3', 'gameguard', 'nprotect',
  'softwaredistribution', 'catroot', 'catroot2', 'driverstore', 'drivers', 'wer', 'diagnostics', 'installer', 'installshield installation information',
  'uninstall information', 'realtek', 'synaptics', 'dolby',
  // Linux desktop and session folders
  'systemd', 'autostart', 'dconf', 'gtk-2.0', 'gtk-3.0', 'gtk-4.0', 'pulse', 'pipewire', 'fontconfig', 'gnome', 'gnome-shell', 'kde',
  'menus', 'xdg-desktop-portal', 'ibus', 'enchant', 'evolution', 'gvfs', 'applications', 'icons', 'mime', 'keyrings', 'fonts', 'themes',
  'trash', 'flatpak', 'nautilus', 'desktop-directories', 'xorg', 'sounds', 'backgrounds', 'snap', 'user-dirs',
]);
// Names starting with windows or microsoft (Windows Defender, WindowsPowerShell, Microsoft.NET ...) belong to the system.
const SHARED_PATTERNS = [/^com\.apple\./i, /^group\.com\.apple\./i, /^regid\./i, /^\./, /^(windows|microsoft)/i];
// Vendor folders that are shared while any program of that vendor is installed.
const SHARED_IF_INSTALLED = {
  google: /google/i, mozilla: /mozilla|firefox|thunderbird/i, adobe: /adobe/i, jetbrains: /jetbrains/i, oracle: /oracle|java|virtualbox|mysql/i,
  'nvidia corporation': /nvidia/i, nvidia: /nvidia/i, intel: /intel/i, amd: /\bamd\b|radeon/i,
};

// A GUID or a long hex string says nothing a name can be compared with (installer and cache folders).
const OPAQUE = /^\{?[0-9a-f]{8}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{12}\}?$|^[0-9a-f]{16,}$/i;

function isShared(name, programs) {
  if (OPAQUE.test(String(name))) return true;
  const n = String(name).toLowerCase();
  if (SHARED.has(n) || SHARED_PATTERNS.some((re) => re.test(name))) return true;
  const re = SHARED_IF_INSTALLED[n];
  return !!re && programs.some((p) => re.test(`${p.name} ${p.publisher}`));
}

// The parent folders to look in, per platform (only their direct children are judged: R-a).
// tierHigh: the tier a high-confidence folder there may have ('yours' where it holds settings or saves).
function areasFor(ctx) {
  const platform = ctx.platform;
  const P = pathFor(platform);
  const env = ctx.env || {};
  const home = usableHome(ctx);
  const areas = [];
  const add = (a) => {
    if (a.dir && !areas.some((x) => keyOf(x.dir, platform) === keyOf(a.dir, platform))) areas.push(a);
  };
  if (platform === 'win32') {
    const sys = `${systemDrive(ctx)}:\\`;
    add({ id: 'programdata', label: 'ProgramData', dir: envGet(env, 'ProgramData', platform) || P.join(sys, 'ProgramData'), tierHigh: 'check' });
    add({ id: 'local', label: 'AppData\\Local', dir: envGet(env, 'LOCALAPPDATA', platform) || (home && P.join(home, 'AppData', 'Local')), tierHigh: 'yours', settings: true });
    add({ id: 'roaming', label: 'AppData\\Roaming', dir: envGet(env, 'APPDATA', platform) || (home && P.join(home, 'AppData', 'Roaming')), tierHigh: 'yours', settings: true });
    for (const [n, d] of [['ProgramFiles', 'Program Files'], ['ProgramFiles(x86)', 'Program Files (x86)'], ['ProgramW6432', null]]) {
      add({ id: 'programfiles', label: 'Program Files', dir: envGet(env, n, platform) || (d && P.join(sys, d)), tierHigh: 'check', programFiles: true });
    }
  } else if (platform === 'darwin' && home) {
    const lib = P.join(home, 'Library');
    add({ id: 'appsupport', label: '~/Library/Application Support', dir: P.join(lib, 'Application Support'), tierHigh: 'yours', infoOnly: true });
    add({ id: 'preferences', label: '~/Library/Preferences', dir: P.join(lib, 'Preferences'), tierHigh: 'yours', infoOnly: true });
    add({ id: 'containers', label: '~/Library/Containers', dir: P.join(lib, 'Containers'), tierHigh: 'yours', infoOnly: true });
    add({ id: 'library-caches', label: '~/Library/Caches', dir: P.join(lib, 'Caches'), tierHigh: 'check' });
  } else if (platform === 'linux' && home) {
    add({ id: 'config', label: '~/.config', dir: envGet(env, 'XDG_CONFIG_HOME', platform) || P.join(home, '.config'), tierHigh: 'yours', settings: true });
    add({ id: 'share', label: '~/.local/share', dir: envGet(env, 'XDG_DATA_HOME', platform) || P.join(home, '.local', 'share'), tierHigh: 'yours', settings: true });
    add({ id: 'cache', label: '~/.cache', dir: envGet(env, 'XDG_CACHE_HOME', platform) || P.join(home, '.cache'), tierHigh: 'check' });
  }
  return areas.filter((a) => a.dir);
}

// ---------------------------------------------------------------- PATH

const EXE_EXT = /\.(exe|cmd|bat|com)$/i;

// Is something in this folder a program that is run from the command line? Either a PATH entry lies inside
// the folder, or an executable at its top (or in bin/) is also found by name in a PATH folder.
async function holdsPathProgram(ctx, dir) {
  const platform = ctx.platform;
  const P = pathFor(platform);
  const fs = fsOf(ctx);
  const raw = envGet(ctx.env || {}, 'PATH', platform) || '';
  const dirs = raw.split(platform === 'win32' ? ';' : ':').map((s) => s.trim().replace(/^"|"$/g, '')).filter(Boolean);
  const here = keyOf(dir, platform);
  if (dirs.some((d) => insideKey(keyOf(d, platform), here, platform))) return true;
  const names = [];
  for (const sub of [dir, P.join(dir, 'bin')]) {
    let list;
    try {
      list = await fs.promises.readdir(sub);
    } catch {
      continue;
    }
    for (const n of list) {
      if (names.length >= 60) break;
      if (platform === 'win32' && !EXE_EXT.test(n)) continue;
      try {
        const st = await fs.promises.lstat(P.join(sub, n));
        if (!st.isFile() && !st.isSymbolicLink()) continue;
        if (platform !== 'win32' && typeof st.mode === 'number' && (st.mode & 0o111) === 0) continue;
        names.push(n);
      } catch {
        // gone
      }
    }
  }
  for (const d of dirs.slice(0, 80)) {
    for (const n of names) {
      try {
        await fs.promises.lstat(P.join(d, n));
        return true;
      } catch {
        // not in this PATH folder
      }
    }
  }
  return false;
}

// ---------------------------------------------------------------- scan

const agoMonths = (ms, now) => Math.max(1, Math.round((now - ms) / DAY_MS / 30.44));

// { findings, notes, complete }: `notes` says why a scan was skipped or left out.
async function runLeftovers(ctx, extra) {
  const notes = [];
  const note = (m) => {
    notes.push(m);
    if (ctx.log) ctx.log(m);
  };
  const out = { findings: [], notes, complete: true };
  const areas = areasFor(ctx);
  const scope = scopeOf(ctx);
  const inReach = areas.filter((a) => scope.touches(a.dir));
  if (inReach.length === 0) return out; // nothing to compare

  // The programs to compare with. Whether that list is complete always comes from the scan's own program list
  // (read once, shared) unless the caller states it: a list handed in is never taken to be complete on its word.
  // Besides the programs, matchOnly (hidden registry rows, Store packages, service and running executables) is
  // matched against; it is never listed. A failed Store, services or running query makes the list incomplete.
  let list;
  try {
    if (Array.isArray(extra.programs) && typeof extra.complete === 'boolean') {
      list = {
        programs: extra.programs,
        complete: extra.complete && extra.matchComplete !== false,
        failed: [...(extra.failed || []), ...(extra.matchComplete === false ? ['Store, services or running programs'] : [])],
        matchOnly: Array.isArray(extra.matchOnly) ? extra.matchOnly : [],
      };
    } else {
      const detailed = await listProgramsDetailed(ctx);
      list = {
        programs: Array.isArray(extra.programs) ? extra.programs : detailed.programs,
        complete: detailed.complete && detailed.matchComplete !== false,
        failed: [...detailed.failed, ...(detailed.matchFailed || [])],
        matchOnly: Array.isArray(extra.matchOnly) ? extra.matchOnly : detailed.matchOnly || [],
      };
    }
  } catch (e) {
    note(`Leftover scan skipped: the list of installed programs could not be read (${e.message}).`);
    out.complete = false;
    return out;
  }
  const programs = list.programs || [];
  if (!list.complete) {
    note(`Leftover scan skipped: the list of installed programs may be incomplete (${(list.failed || []).join(', ') || 'unknown source'} could not be read), so every folder could look unmatched.`);
    out.complete = false;
    return out;
  }
  if (programs.length === 0) {
    note('Leftover scan skipped: no installed programs were found, so there is nothing to compare folders with.');
    out.complete = false;
    return out;
  }
  const everything = [...programs, ...list.matchOnly];

  const platform = ctx.platform;
  const P = pathFor(platform);
  const fs = fsOf(ctx);
  const now = nowMs(ctx);
  const covered = (await coveredPaths(ctx, { entries: extra.entries })).map((c) => keyOf(c.path, platform));
  const isCovered = (p) => {
    const k = keyOf(p, platform);
    return covered.some((c) => insideKey(k, c, platform) || insideKey(c, k, platform));
  };
  const programDirs = everything.filter((p) => p.installDir).map((p) => keyOf(p.installDir, platform));
  const programExes = everything.flatMap((p) => p.executables || []).map((e) => keyOf(e, platform));
  const matchOpts = { roots: areas.map((a) => a.dir), platform };
  // Service command lines, as text: a folder whose path appears in one is in use.
  const env = ctx.env || {};
  const commands = everything.filter((p) => p.rawCommand).map((p) => p.rawCommand
    .replace(/%([^%]+)%/g, (all, name) => envGet(env, name, platform) || all)
    .replace(/\//g, '\\')
    .toLowerCase());
  const namedByCommand = (k) => commands.some((c) => {
    for (let i = c.indexOf(k); i !== -1; i = c.indexOf(k, i + 1)) {
      if (/^($|[\\\s",;'])/.test(c.slice(i + k.length))) return true;
    }
    return false;
  });
  const ownedByProgram = (p) => {
    const k = keyOf(p, platform);
    return namedByCommand(k.toLowerCase()) || programDirs.some((d) => insideKey(k, d, platform) || insideKey(d, k, platform)) || programExes.some((e) => insideKey(e, k, platform));
  };

  async function childDirs(dir) {
    let names;
    try {
      names = await fs.promises.readdir(dir);
    } catch {
      return [];
    }
    const found = [];
    for (const name of [...names].sort()) {
      const p = P.join(dir, name);
      try {
        const st = await fs.promises.lstat(p);
        if (st.isDirectory() && !st.isSymbolicLink()) found.push({ name, path: p, mtimeMs: st.mtimeMs });
      } catch {
        // gone or unreadable
      }
    }
    return found;
  }

  // Does a folder inside this one belong to an installed program? Then the folder is in use too.
  async function holdsInstalledChild(c) {
    for (const child of await childDirs(c.path)) {
      if (ownedByProgram(child.path)) return true;
      const m = closestMatch(child.name, everything, matchOpts);
      if (m.program && m.score >= MATCH_FROM) return true;
    }
    return false;
  }

  // One candidate folder -> a finding, or null. A folder that matches an installed program is in use, and nothing
  // below it is looked at (R-a): the <vendor>\<product> level is never examined on its own.
  async function judge(area, c) {
    if (isShared(c.name, everything) || !scope.holds(c.path)) return null;
    if (isCovered(c.path)) return null;
    let score = 0;
    let program = null;
    if (ownedByProgram(c.path)) score = 1;
    else ({ score, program } = closestMatch(c.name, everything, matchOpts));
    if (score >= MATCH_FROM) return null;
    if (now - c.mtimeMs < RECENT_DAYS * DAY_MS) return null; // cheap test first: the folder's own time
    if (await holdsPathProgram(ctx, c.path)) return null;
    if (await holdsInstalledChild(c)) return null;
    const size = await sizeOf(c.path, ctx);
    if (size.partial || size.skippedDirs > 0) return null; // it cannot be shown to be idle
    const newest = Math.max(c.mtimeMs, size.newestMtimeMs || 0);
    if (now - newest < RECENT_DAYS * DAY_MS) return null;
    if (size.bytes === 0) return null; // nothing to reclaim

    const high = score < HIGH_BELOW;
    const confidence = high ? 'high' : 'medium';
    const tier = high && area.tierHigh === 'check' ? 'check' : 'yours';
    const actions = area.infoOnly ? [] : [{ type: 'quarantine', reversible: true }];
    let needsId = false;
    if (actions.length > 0) {
      const g = makeGuard(ctx, { kind: 'leftover', tier, confidence, actions })(c.path);
      if (!g.ok) return null; // act would refuse it
      needsId = !g.bulkOk;
    }
    const label = cleanText(c.name);
    const reasons = [];
    if (area.infoOnly) {
      reasons.push(`Remove it by hand: in Finder choose Go > Go to Folder, open ${cleanText(area.label, 80)}, and drag "${label}" to the Trash. pc-care does not change ~/Library outside Caches and Logs.`);
    }
    reasons.push(high
      ? `No installed program matches this folder's name (compared with the names, publishers, bundle ids and install folders of ${programs.length} installed programs).`
      : `Its name only loosely resembles an installed program${program ? ` (${cleanText(program.name)})` : ''}, so it may or may not belong to one.`);
    reasons.push(`Nothing inside has changed since about ${new Date(newest).toISOString().slice(0, 10)}; folders changed in the last ${RECENT_DAYS} days are never listed.`);
    reasons.push('The installed-programs list does not include portable apps, command-line tools or games that keep their saves here: look inside before you remove it.');
    reasons.push('It may hold data a program saved (databases, projects, game saves), whatever it is called.');
    reasons.push('Programs installed only for another user of this PC cannot be seen from here, so a folder one of them uses can look unmatched.');
    if (area.settings) reasons.push(`Folders under ${area.label} usually hold settings or saved data: removing one can lose both.`);
    if (actions.length > 0) reasons.push('Moved to quarantine first, so it can be restored until you empty the quarantine.');
    if (area.programFiles) reasons.push(`It is under Program Files: that needs admin rights${ctx.isAdmin ? '' : ' (run again as administrator)'}, and only a high-confidence leftover you name by its id is accepted, not a tier pick.`);
    else if (needsId) reasons.push('A tier pick will not take it: name its id to include it.');
    const f = {
      id: findingId('leftover', c.path),
      skill: 'disk-cleanup',
      kind: 'leftover',
      category: 'leftovers',
      title: high ? `Folder with no matching installed program: ${label} (${area.label})` : `Folder that may belong to an uninstalled program: ${label} (${area.label})`,
      paths: [c.path],
      sizeBytes: size.bytes,
      tier,
      confidence,
      reasons,
      actions,
      evidence: { location: c.path, area: area.id, ...(program ? { closestMatch: cleanText(program.name) } : {}), matchScore: Math.round(score * 100) / 100 },
    };
    if (needsId) f.needsOwnId = true;
    if (area.programFiles && !ctx.isAdmin) f.needsAdmin = true;
    return f;
  }

  const overBudget = budgetCheck(ctx);
  for (const area of inReach) {
    try {
      for (const c of await childDirs(area.dir)) {
        if (overBudget()) break; // what cannot be measured any more is not offered
        const r = await judge(area, c);
        if (r) out.findings.push(r);
      }
    } catch (e) {
      note(`Leftover scan of ${area.label} failed: ${e.message}`);
    }
  }
  return out;
}

// Never throws: a scan that fails part-way gives no findings and a note.
async function scanLeftoversDetailed(ctx, extra = {}) {
  try {
    return await runLeftovers(ctx, extra || {});
  } catch (e) {
    const msg = `Leftover scan failed: ${e.message}`;
    if (ctx.log) ctx.log(msg);
    return { findings: [], notes: [msg], complete: false };
  }
}

async function scanLeftovers(ctx, extra) {
  return (await scanLeftoversDetailed(ctx, extra)).findings;
}

module.exports = { scanLeftovers, scanLeftoversDetailed, matchScore, isShared, SHARED, RECENT_DAYS };
