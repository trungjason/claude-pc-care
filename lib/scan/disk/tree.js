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
const { listProgramsDetailed } = require('./programs');
const { pathFor, fsOf, foldsCase, envGet, usableHome, keyOf, insideKey } = require('./common');

const DEFAULT_FLOOR = 50 * 2 ** 20;
const MAX_GITIGNORE = 256 * 1024;
const MAX_REPO_LEVELS = 20;

// ---------------------------------------------------------------- places nobody scans (L7)

const ANYWHERE = [
  'node_modules', '.git', '.svn', '.hg', '.bzr', '$recycle.bin', 'system volume information', '.pc-care-quarantine', 'lost+found',
  '.spotlight-v100', '.fseventsd', '.trashes', '.documentrevisions-v100', '.temporaryitems',
  // games, game stores and what Windows keeps of its previous version (R-f)
  'steamapps', 'steamlibrary', 'xboxgames', 'epic games', 'gog games', 'riot games', 'windows.old', '$windows.~bt', '$winreagent', 'msocache',
];
// Bundles and libraries are one thing to the system: what is inside belongs to the application or library.
const BUNDLE_SUFFIXES = ['.app', '.photoslibrary', '.photolibrary', '.musiclibrary', '.tvlibrary', '.fcpbundle', '.logicx', '.bundle', '.framework'];
const WIN_ROOT_NAMES = ['windows', 'programdata', 'boot', 'recovery', 'perflogs', 'config.msi', 'msocache', 'documents and settings'];
const UNIX_BLOCKED = [
  '/System', '/usr', '/bin', '/sbin', '/etc', '/boot', '/lib', '/lib32', '/lib64', '/libx32', '/proc', '/sys', '/dev', '/run',
  '/var', '/tmp', '/opt', '/nix', '/srv', '/snap', '/mnt', '/media', '/Volumes', '/Library', '/Applications', '/private', '/cores',
];

// Applications and disk images are never offered as duplicates or large files: files next to an executable or
// library belong to that application, and disk images and databases belong to a system that may be running.
const APPLICATION_FILE = /\.(exe|dll|dylib)$|\.so(\.\d+)*$/i;
const NEVER_FILES = /\.(vmdk|vdi|vhd|vhdx|qcow2|raw|hdd|avhdx|ost|pst|mdf|ldf|ibd|sqlite|sqlite3|db)$/i;

// Folding case may only ever lead to fewer offers, never more (R3-a). So what protects (folders never entered,
// repositories, what makes a folder a project, resources/app) is compared without case on every platform: a `HEAD`
// or a `GOG Games` must be recognised on Linux too. What makes something an offer (an output folder's name, the
// marker that justifies it, a lockfile) is compared as the platform compares names: exact on Linux.
const low = (s) => s.toLowerCase();
const asNamed = (platform) => (foldsCase(platform) ? low : (s) => s);

const blockedByName = (name) => ANYWHERE.includes(low(name)) || BUNDLE_SUFFIXES.some((x) => low(name).endsWith(x));

// (parentDir, name, fullPath) -> true when the folder is never entered. A scope entry that lies inside one of
// these places is walked from there (its own folder is never judged); only what the walk would reach is skipped.
function blockedRules(ctx, installDirs = []) {
  const platform = ctx.platform;
  const P = pathFor(platform);
  const env = ctx.env || {};
  const exact = new Set();
  const add = (p) => {
    if (typeof p === 'string' && p) exact.add(keyOf(p, platform));
  };
  const names = new Set(ANYWHERE);
  const rootNames = new Set();
  const home = usableHome(ctx);
  for (const d of installDirs) add(d); // the install folder of every installed program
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
      add(P.join(home, 'Applications'));
      add(P.join(home, 'snap'));
    }
  }
  add(envGet(env, 'PC_CARE_HOME', platform));
  if (home) add(P.join(home, '.pc-care'));
  const homeKey = home ? keyOf(home, platform) : null;
  return (parent, name, full) => {
    const n = low(name);
    if (names.has(n)) return true;
    if (BUNDLE_SUFFIXES.some((x) => n.endsWith(x))) return true;
    if (homeKey && n.startsWith('.') && keyOf(parent, platform) === homeKey) return true; // ~/.steam, ~/.var, ~/.gradle ...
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

// The marker files, as their tools spell them.
const MARKERS = {
  'package.json': 'node', 'Cargo.toml': 'cargo', 'pom.xml': 'maven', 'build.gradle': 'gradle', 'build.gradle.kts': 'gradle', 'pyproject.toml': 'python',
};
const MARKERS_FOLDED = Object.fromEntries(Object.entries(MARKERS).map(([name, kind]) => [low(name), kind]));

// -> { markers, kinds }: `markers` are the files (spelt any way) that make the folder a project, so that it shares
// its activity with the projects around it; `kinds` are the ones spelt as the platform requires, which alone can
// make a folder beside them build output.
function markerKinds(names, platform) {
  const named = asNamed(platform);
  const exact = new Set(Object.keys(MARKERS).map(named));
  const kinds = new Set();
  const markers = [];
  for (const raw of names) {
    const n = low(raw);
    const kind = MARKERS_FOLDED[n] || (n.endsWith('.csproj') ? 'dotnet' : null);
    if (!kind) continue;
    markers.push(raw);
    if (exact.has(named(raw)) || (kind === 'dotnet' && named(raw).endsWith('.csproj'))) kinds.add(kind);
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

// ---------------------------------------------------------------- what a scan could not check

// The program-list queries that say where programs are installed, per platform (the Store, services and running
// queries do not).
const INSTALL_SOURCES = { win32: ['registry'], darwin: ['applications', 'list'] };

const folders = (n) => `${n} folder${n === 1 ? '' : 's'}`;

// -> null, or the sentence saying why nothing is offered: without the install folders, nothing under them can be
// told apart from the user's own files and projects.
function installNote(tree, what) {
  if (tree.unknownInstalls.length === 0) return null;
  return `${what} not checked: the installed-programs query "${tree.unknownInstalls.join(', ')}" failed, so the folders of installed programs cannot be told apart.`;
}

function walkNotes(tree) {
  const notes = [];
  if (tree.partial) notes.push('The time budget ran out before every folder in scope was looked at.');
  if (tree.skippedDirs > 0) notes.push(`${folders(tree.skippedDirs)} in scope could not be read, so what is inside was not checked.`);
  return notes;
}

// ---------------------------------------------------------------- the walk

const LOCKFILES = ['package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lock', 'bun.lockb'];

async function buildTree(ctx, floor) {
  const platform = ctx.platform;
  const P = pathFor(platform);
  const fs = fsOf(ctx);
  // The install folder of every installed program (and of hidden registry entries) is in use: never walked.
  let installDirs = [];
  let unknownInstalls = [];
  try {
    const list = await listProgramsDetailed(ctx);
    installDirs = [...list.programs, ...(list.matchOnly || [])].map((p) => p.installDir).filter((d) => typeof d === 'string' && d);
    unknownInstalls = list.failed.filter((f) => (INSTALL_SOURCES[platform] || []).includes(f));
  } catch {
    unknownInstalls = ['installed programs'];
  }
  const installKeys = installDirs.map((d) => keyOf(d, platform));
  const homeDir = usableHome(ctx);
  const homeKey = homeDir ? keyOf(homeDir, platform) : null;
  const blocked = blockedRules(ctx, installDirs);
  const overBudget = budgetCheck(ctx);
  const result = { files: [], projects: [], partial: false, skippedDirs: 0, floor, unknownInstalls };
  const projects = new Map(); // key -> project
  const gitignores = new Map(); // folder key -> text | null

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

  // The nearest folder at or above `dir` holding a .git, or null.
  const repoRoots = new Map();
  async function repoRootOf(dir) {
    const k = keyOf(dir, platform);
    if (repoRoots.has(k)) return repoRoots.get(k);
    let root = null;
    let cur = dir;
    for (let i = 0; i < MAX_REPO_LEVELS; i++) {
      try {
        await fs.promises.lstat(P.join(cur, '.git'));
        root = cur;
        break;
      } catch {
        // not here
      }
      const parent = P.dirname(cur);
      if (parent === cur) break;
      cur = parent;
    }
    repoRoots.set(k, root);
    return root;
  }

  // The folders from the project up to its repository root, outermost first (just the project when there is none).
  async function projectChain(projectDir) {
    const repoRoot = await repoRootOf(projectDir);
    const dirs = [];
    let cur = projectDir;
    for (let i = 0; i <= MAX_REPO_LEVELS; i++) {
      dirs.unshift(cur);
      if (!repoRoot || keyOf(cur, platform) === keyOf(repoRoot, platform)) break;
      const parent = P.dirname(cur);
      if (parent === cur) break;
      cur = parent;
    }
    return dirs;
  }

  // A lockfile in the project or a parent up to the repository root: what makes node_modules rebuildable.
  async function hasLockfile(projectDir) {
    for (const d of await projectChain(projectDir)) {
      try {
        if ((await fs.promises.readdir(d)).some((n) => LOCKFILES.includes(asNamed(platform)(n)))) return true;
      } catch {
        // not readable: no lockfile seen here
      }
    }
    return false;
  }

  // Is `<projectDir>/<name>` listed by a .gitignore in the project or a parent up to the repository root?
  // Plain text only: git itself is never run. A folder nothing lists is not output (it may be hand-written).
  async function listedByGitignore(projectDir, name) {
    let ignored = false;
    for (const d of await projectChain(projectDir)) {
      const text = await readGitignore(d);
      if (text === null) continue;
      const rel = P.relative(d, P.join(projectDir, name)).split(/[\\/]/).join('/');
      const decision = gitignoreDecision(text, rel);
      if (decision !== null) ignored = decision;
    }
    return ignored;
  }

  // Projects in places that belong to installed software are never offered (R-g): Electron's resources/app, a
  // dot folder under the home folder (editor extensions, tool installs), and the install folder of a program.
  function inUseElsewhere(dir) {
    const key = keyOf(dir, platform);
    const segs = low(key).split(/[\\/]/);
    for (let i = 0; i + 1 < segs.length; i++) if (segs[i] === 'resources' && (segs[i + 1] === 'app' || segs[i + 1] === 'app.asar.unpacked')) return true;
    if (homeKey && insideKey(key, homeKey, platform) && key !== homeKey) {
      const rest = key.slice(homeKey.length).split(/[\\/]/).filter(Boolean);
      if (rest.length > 0 && rest[0].startsWith('.')) return true;
    }
    return installKeys.some((d) => insideKey(key, d, platform));
  }

  // -> { skip, kind }: never descend into skip; kind is set when the folder is output by construction (L9).
  async function classify(dir, name, kinds) {
    switch (asNamed(platform)(name)) {
      case 'node_modules': return { skip: true, kind: kinds.has('node') && await hasLockfile(dir) ? 'node' : null };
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

      // A bare repository (HEAD, objects, refs) is git's own storage: not entered, nothing in it recorded.
      const names = new Set(listing.map((e) => low(e.name)));
      if (names.has('head') && names.has('objects') && names.has('refs') && listing.some((e) => e.isFile && low(e.name) === 'head') && listing.some((e) => e.isDir && low(e.name) === 'objects')) {
        // spelt in another way than git does, it may be the user's own folder: what changed in it still counts
        const gitSpelt = ['HEAD', 'objects', 'refs'].every((n) => listing.some((e) => asNamed(platform)(e.name) === asNamed(platform)(n)));
        const owner = gitSpelt ? null : enclosing(dir)[0];
        if (owner) owner.quiet.push(dir);
        continue;
      }
      // Next to an executable or library the files belong to an application (a game, a tool): none of the files
      // directly here is offered as a duplicate or a large file. Folders below are judged on their own, so one stray
      // program at the top of a drive or a personal folder does not hide everything under it.
      const noFiles = listing.some((e) => e.isFile && APPLICATION_FILE.test(e.name));

      const { kinds, markers } = markerKinds(listing.filter((e) => e.isFile).map((e) => e.name), platform);
      let project = null;
      if (markers.length > 0) {
        let own = dirMtime;
        if (own === undefined) {
          try {
            own = (await fs.promises.lstat(dir)).mtimeMs;
          } catch {
            own = 0;
          }
        }
        project = { root: dir, kinds, markers, outputs: [], quiet: [], newestMs: own || 0, incomplete: r.skippedDirs > 0, excluded: inUseElsewhere(dir) };
        projects.set(keyOf(dir, platform), project);
        result.projects.push(project);
      }

      let newest = 0;
      for (const e of listing) {
        if (e.isLink) continue;
        const child = P.join(dir, e.name);
        if (e.isFile) {
          if (e.mtimeMs > newest) newest = e.mtimeMs;
          if (e.size >= floor && !noFiles && !NEVER_FILES.test(e.name)) result.files.push({ path: child, size: e.size, mtimeMs: e.mtimeMs });
          continue;
        }
        if (!e.isDir) continue;
        const c = await classify(dir, e.name, kinds);
        if (c.skip) {
          if (c.kind && project) {
            project.outputs.push({ path: child, name: e.name, kind: c.kind });
          } else {
            // output that is not offered still tells whether the project around it is in use
            const owner = enclosing(dir)[0];
            if (owner) owner.quiet.push(child);
          }
          continue;
        }
        if (blocked(dir, e.name, child)) {
          // left out only because case is folded (`Steamapps`, `Foo.APP`): what changed in it still counts
          const owner = !foldsCase(platform) && e.name !== low(e.name) && blockedByName(e.name) ? enclosing(dir)[0] : null;
          if (owner) owner.quiet.push(child);
          continue;
        }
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

module.exports = { getTree, installNote, walkNotes, scopeRoots, blockedRules, gitignoreDecision, DEFAULT_FLOOR };
