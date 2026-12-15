'use strict';
// One walk per scan, shared by the build-output, duplicate and large-file scanners (ruling L6).
// It is read-only: it lists folders (through the walker, so the time budget and ctx.fs apply) and reads
// entry sizes and times, never file contents. What it records:
//   files     every regular file at or above a size floor (path, size, mtime), for duplicates and large files;
//   projects  every folder holding a project marker (package.json, *.csproj, Cargo.toml, pom.xml,
//             build.gradle, pyproject.toml), with the newest time of anything in it that is not build output,
//             the output folders found beside it, and whether the walk of it was complete.
// It never descends into the places no scanner may look (ruling L7), nor into build output (that is measured
// later, only for a project that turns out to be idle).
const { walk, budgetCheck } = require('../walk');
const { pathFor, fsOf, foldsCase, envGet, usableHome, keyOf, insideKey } = require('./common');

const DEFAULT_FLOOR = 50 * 2 ** 20;
const MAX_GITIGNORE = 256 * 1024;
const MAX_REPO_LEVELS = 20;

// ---------------------------------------------------------------- places nobody scans (L7)

const ANYWHERE = [
  'node_modules', '.git', '$recycle.bin', 'system volume information', '.pc-care-quarantine', 'lost+found',
  '.spotlight-v100', '.fseventsd', '.trashes', '.documentrevisions-v100', '.temporaryitems',
];
const WIN_ROOT_NAMES = ['windows', 'programdata', 'boot', 'recovery', 'perflogs', 'config.msi', 'msocache', 'documents and settings'];
const UNIX_BLOCKED = [
  '/System', '/usr', '/bin', '/sbin', '/etc', '/boot', '/lib', '/lib32', '/lib64', '/libx32', '/proc', '/sys', '/dev', '/run',
  '/var/lib', '/var/cache', '/var/log', '/var/tmp', '/tmp', '/opt', '/snap', '/mnt', '/media', '/Volumes', '/Library', '/private', '/cores',
];

// (parentDir, name, fullPath) -> true when the folder is never entered. A scope entry that lies inside one of
// these places is walked from there (its own folder is never judged); only what the walk would reach is skipped.
function blockedRules(ctx) {
  const platform = ctx.platform;
  const P = pathFor(platform);
  const fold = foldsCase(platform);
  const lc = (s) => (fold ? s.toLowerCase() : s);
  const env = ctx.env || {};
  const exact = new Set();
  const add = (p) => {
    if (typeof p === 'string' && p) exact.add(keyOf(p, platform));
  };
  const names = new Set(ANYWHERE.map(lc));
  const rootNames = new Set();
  const home = usableHome(ctx);
  if (platform === 'win32') {
    add(envGet(env, 'SystemRoot', platform) || envGet(env, 'windir', platform) || 'C:\\Windows');
    for (const n of ['ProgramFiles', 'ProgramFiles(x86)', 'ProgramW6432', 'ProgramData']) add(envGet(env, n, platform));
    add('C:\\Program Files');
    add('C:\\Program Files (x86)');
    add('C:\\ProgramData');
    names.add('appdata');
    for (const n of WIN_ROOT_NAMES) rootNames.add(n);
  } else {
    for (const d of UNIX_BLOCKED) add(d);
    if (home) {
      if (platform === 'darwin') add(P.join(home, 'Library'));
      else for (const d of ['.cache', '.config', '.local']) add(P.join(home, d));
    }
  }
  add(envGet(env, 'PC_CARE_HOME', platform));
  if (home) add(P.join(home, '.pc-care'));
  return (parent, name, full) => {
    const n = lc(name);
    if (names.has(n)) return true;
    if (exact.has(keyOf(full, platform))) return true;
    if (platform === 'win32') {
      const atRoot = P.dirname(parent) === parent; // directly under a drive or share root
      if (atRoot && (rootNames.has(n) || n.startsWith('program files') || n.startsWith('$'))) return true;
    }
    return false;
  };
}

// ---------------------------------------------------------------- scope

// The folders to walk: each scope entry (a bare "D:" is the drive root), with entries inside another dropped.
function scopeRoots(ctx) {
  const platform = ctx.platform;
  const P = pathFor(platform);
  const roots = [];
  for (const raw of Array.isArray(ctx.scope) ? ctx.scope : []) {
    if (typeof raw !== 'string' || !raw.trim()) continue;
    let s = raw.trim();
    if (platform === 'win32' && /^[A-Za-z]:$/.test(s)) s = `${s}\\`;
    if (!(platform === 'win32' ? /^([A-Za-z]:[\\/]|\\\\[^\\/]+[\\/][^\\/]+)/.test(s) : s.startsWith('/'))) continue;
    const root = P.parse(s).root;
    let t = s;
    while (t.length > root.length && /[\\/]$/.test(t)) t = t.slice(0, -1);
    roots.push({ path: t, key: keyOf(t, platform) });
  }
  roots.sort((a, b) => a.key.length - b.key.length);
  const kept = [];
  for (const r of roots) if (!kept.some((k) => insideKey(r.key, k.key, platform))) kept.push(r);
  return kept.map((r) => r.path);
}

// ---------------------------------------------------------------- project markers and output folders

function markerKinds(names, fold) {
  const kinds = new Set();
  const markers = [];
  for (const raw of names) {
    const n = fold ? raw.toLowerCase() : raw;
    let kind = null;
    if (n === 'package.json') kind = 'node';
    else if (n === 'cargo.toml') kind = 'cargo';
    else if (n === 'pom.xml') kind = 'maven';
    else if (n === 'build.gradle' || n === 'build.gradle.kts') kind = 'gradle';
    else if (n === 'pyproject.toml') kind = 'python';
    else if (n.endsWith('.csproj')) kind = 'dotnet';
    if (kind) {
      kinds.add(kind);
      markers.push(raw);
    }
  }
  return { kinds, markers };
}

// A glob with `*` and `?` as git writes them; anything fancier never matches (so never counts as ignored).
function globToRe(g) {
  if (/[[\]\\{}]/.test(g)) return null;
  return new RegExp(`^${g.replace(/[.+^$()|]/g, '\\$&').replace(/\*/g, '[^/]*').replace(/\?/g, '[^/]')}$`);
}

// Does this .gitignore text ignore the folder at `rel` (posix, relative to the file's folder)? Last matching line wins.
function gitignoreDecision(text, rel) {
  const name = rel.split('/').pop();
  let ignored = null;
  for (const raw of text.split(/\r?\n/)) {
    let line = raw.replace(/\s+$/, '');
    if (!line || line.startsWith('#')) continue;
    const negated = line.startsWith('!');
    if (negated) line = line.slice(1);
    line = line.replace(/\/+$/, ''); // a trailing slash means "folders only": this is one
    if (!line) continue;
    let target = name;
    let pattern = line;
    if (pattern.startsWith('**/')) {
      pattern = pattern.slice(3);
    } else if (pattern.includes('/')) {
      pattern = pattern.replace(/^\//, '');
      target = rel;
    } else if (pattern.startsWith('/')) {
      pattern = pattern.slice(1);
      target = rel;
    }
    const re = globToRe(pattern);
    if (re && re.test(target)) ignored = !negated;
  }
  return ignored;
}

// ---------------------------------------------------------------- the walk

async function buildTree(ctx, floor) {
  const platform = ctx.platform;
  const P = pathFor(platform);
  const fold = foldsCase(platform);
  const fs = fsOf(ctx);
  const blocked = blockedRules(ctx);
  const overBudget = budgetCheck(ctx);
  const result = { files: [], projects: [], partial: false, skippedDirs: 0, floor };
  const projects = new Map(); // key -> project
  const gitignores = new Map(); // folder key -> text | null
  const lc = (s) => (fold ? s.toLowerCase() : s);

  const enclosing = (dir) => {
    const list = [];
    if (projects.size === 0) return list;
    let cur = dir;
    for (;;) {
      const p = projects.get(keyOf(cur, platform));
      if (p) list.push(p);
      const parent = P.dirname(cur);
      if (parent === cur) return list;
      cur = parent;
    }
  };
  const markIncomplete = (dir) => {
    for (const p of enclosing(dir)) p.incomplete = true;
  };

  async function readGitignore(dir) {
    const k = keyOf(dir, platform);
    if (gitignores.has(k)) return gitignores.get(k);
    let text = null;
    try {
      const raw = await fs.promises.readFile(P.join(dir, '.gitignore'), 'utf8');
      text = typeof raw === 'string' && raw.length <= MAX_GITIGNORE ? raw : null;
    } catch {
      text = null;
    }
    gitignores.set(k, text);
    return text;
  }

  // Is `<projectDir>/<name>` listed by a .gitignore in the project or a parent up to the repository root?
  // Plain text only: git itself is never run. A folder nothing lists is not output (it may be hand-written).
  async function listedByGitignore(projectDir, name) {
    let repoRoot = null;
    let cur = projectDir;
    for (let i = 0; i < MAX_REPO_LEVELS; i++) {
      try {
        await fs.promises.lstat(P.join(cur, '.git'));
        repoRoot = cur;
        break;
      } catch {
        // not here
      }
      const parent = P.dirname(cur);
      if (parent === cur) break;
      cur = parent;
    }
    const dirs = [];
    cur = projectDir;
    for (let i = 0; i <= MAX_REPO_LEVELS; i++) {
      dirs.unshift(cur); // outermost first, so an inner file overrides an outer one
      if (!repoRoot || keyOf(cur, platform) === keyOf(repoRoot, platform)) break;
      const parent = P.dirname(cur);
      if (parent === cur) break;
      cur = parent;
    }
    let ignored = false;
    for (const d of dirs) {
      const text = await readGitignore(d);
      if (text === null) continue;
      const rel = P.relative(d, P.join(projectDir, name)).split(/[\\/]/).join('/');
      const decision = gitignoreDecision(text, rel);
      if (decision !== null) ignored = decision;
    }
    return ignored;
  }

  // -> { skip, kind }: never descend into skip; kind is set when the folder is output by construction (L9).
  async function classify(dir, name, kinds) {
    const n = lc(name);
    switch (n) {
      case 'node_modules': return { skip: true, kind: kinds.has('node') ? 'node' : null };
      case 'target': return kinds.has('cargo') || kinds.has('maven') ? { skip: true, kind: kinds.has('cargo') ? 'cargo' : 'maven' } : { skip: false, kind: null };
      case 'bin':
      case 'obj': return kinds.has('dotnet') ? { skip: true, kind: 'dotnet' } : { skip: false, kind: null };
      case '.gradle': return kinds.has('gradle') ? { skip: true, kind: 'gradle' } : { skip: false, kind: null };
      case '.venv':
      case 'venv':
        try {
          await fs.promises.lstat(P.join(dir, name, 'pyvenv.cfg'));
          return { skip: true, kind: kinds.size > 0 ? 'python' : null };
        } catch {
          return { skip: false, kind: null };
        }
      case 'build':
      case 'dist':
        return kinds.size > 0 && await listedByGitignore(dir, name) ? { skip: true, kind: 'ignored' } : { skip: false, kind: null };
      default: return { skip: false, kind: null };
    }
  }

  for (const root of scopeRoots(ctx)) {
    const stack = [{ dir: root, mtimeMs: undefined }];
    while (stack.length > 0) {
      if (overBudget()) {
        result.partial = true;
        for (const s of stack) markIncomplete(s.dir);
        break;
      }
      const { dir, mtimeMs: dirMtime } = stack.pop();
      const entries = [];
      const r = await walk(dir, ctx, (e) => {
        entries.push(e);
        return e.isDir ? 'skip' : undefined; // one folder at a time: this walk decides where to go next
      });
      const listing = entries.filter((e) => e.path !== dir);
      if (r.partial) {
        result.partial = true;
        markIncomplete(dir);
        for (const s of stack) markIncomplete(s.dir);
        break;
      }
      if (r.skippedDirs > 0) {
        result.skippedDirs++;
        markIncomplete(dir);
      }

      const { kinds, markers } = markerKinds(listing.filter((e) => e.isFile).map((e) => e.name), fold);
      let project = null;
      if (kinds.size > 0) {
        let own = dirMtime;
        if (own === undefined) {
          try {
            own = (await fs.promises.lstat(dir)).mtimeMs;
          } catch {
            own = 0;
          }
        }
        project = { root: dir, kinds, markers, outputs: [], newestMs: own || 0, incomplete: r.skippedDirs > 0 };
        projects.set(keyOf(dir, platform), project);
        result.projects.push(project);
      }

      let newest = 0;
      for (const e of listing) {
        if (e.isLink) continue;
        const child = P.join(dir, e.name);
        if (e.isFile) {
          if (e.mtimeMs > newest) newest = e.mtimeMs;
          if (e.size >= floor) result.files.push({ path: child, size: e.size, mtimeMs: e.mtimeMs });
          continue;
        }
        if (!e.isDir) continue;
        const c = await classify(dir, e.name, kinds);
        if (c.skip) {
          if (c.kind && project) project.outputs.push({ path: child, name: e.name, kind: c.kind });
          continue;
        }
        if (blocked(dir, e.name, child)) continue;
        if (e.mtimeMs > newest) newest = e.mtimeMs;
        stack.push({ dir: child, mtimeMs: e.mtimeMs });
      }
      for (const p of enclosing(dir)) if (newest > p.newestMs) p.newestMs = newest;
    }
    if (result.partial) break;
  }
  return result;
}

const TREES = new WeakMap();

// The shared tree for this scan. A request for files below the floor already walked starts a second walk
// (only tests ask for tiny files); the floor never goes above the duplicate threshold, so the normal run walks once.
function getTree(ctx, minFileBytes = DEFAULT_FLOOR) {
  const floor = Math.min(minFileBytes, DEFAULT_FLOOR);
  const cur = TREES.get(ctx);
  if (cur && cur.floor <= floor) return cur.promise;
  const promise = buildTree(ctx, floor);
  TREES.set(ctx, { floor, promise });
  return promise;
}

module.exports = { getTree, scopeRoots, blockedRules, gitignoreDecision, DEFAULT_FLOOR };
