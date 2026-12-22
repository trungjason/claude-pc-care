'use strict';
// Stale build output (spec 7.2, "build output in projects untouched for a year") -> check-first findings.
// Read-only. A project is a folder holding a marker file (package.json, *.csproj, Cargo.toml, pom.xml,
// build.gradle, pyproject.toml). Its output folders are the ones that are output by construction (ruling L9:
// node_modules beside package.json, target beside Cargo.toml or pom.xml, .venv/venv holding pyvenv.cfg, .gradle,
// bin and obj beside a .csproj); `build` and `dist` only when a .gitignore lists them. They are offered when the
// newest thing in the project outside those folders, in its git history if it has one, in the output folders
// themselves and in every project nested in it or around it, is a year old. node_modules also needs a lockfile, and
// nothing in an installed program's folder, Electron's resources/app or a dot folder under home is offered (R-g).
// A project whose walk was cut short or had an unreadable folder, or whose output could not be measured to the
// end, is never offered: it cannot be shown to be idle.
const { sizeOf } = require('../walk');
const { findingId } = require('../../findings');
const { cleanText } = require('../../text');
const { getTree, installNote, walkNotes } = require('./tree');
const { DAY_MS, pathFor, fsOf, nowMs, keyOf, makeGuard } = require('./common');

const STALE_DAYS = 365;
const GIT_SIGNS = ['HEAD', 'index', 'FETCH_HEAD', 'ORIG_HEAD', 'logs/HEAD'];
const MAX_REPO_LEVELS = 20;

const HINTS = {
  node: 'npm install (or yarn or pnpm install) restores node_modules',
  dotnet: 'dotnet build restores bin and obj',
  cargo: 'cargo build restores target',
  maven: 'mvn package restores target',
  gradle: 'a Gradle build restores .gradle',
  python: 'creating the virtual environment again and reinstalling its packages restores it',
  ignored: "the project's own build command restores it",
};

function ageText(ms, now) {
  const months = Math.round((now - ms) / DAY_MS / 30.44);
  return months >= 24 ? `~${Math.round(months / 12)} years` : `~${months} months`;
}

// The newest time of a few small files git keeps current (HEAD, index, the reflog): a project with recent
// commits or fetches is in use even if no source file changed.
async function gitActivity(ctx, root) {
  const P = pathFor(ctx.platform);
  const fs = fsOf(ctx);
  let cur = root;
  for (let i = 0; i < MAX_REPO_LEVELS; i++) {
    const git = P.join(cur, '.git');
    try {
      const st = await fs.promises.lstat(git);
      let newest = st.mtimeMs;
      if (st.isDirectory()) {
        for (const sign of GIT_SIGNS) {
          try {
            newest = Math.max(newest, (await fs.promises.lstat(P.join(git, ...sign.split('/')))).mtimeMs);
          } catch {
            // not there
          }
        }
      }
      return newest;
    } catch {
      // no .git at this level
    }
    const parent = P.dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }
  return 0;
}

// Projects that contain one another are one nest: the newest activity anywhere in the nest is the activity of every
// project in it (a package whose sibling changed yesterday is not idle). Keyed by the outermost project's folder.
function nestsOf(ctx, projects) {
  const platform = ctx.platform;
  const P = pathFor(platform);
  const byKey = new Map(projects.map((p) => [keyOf(p.root, platform), p]));
  const nests = new Map();
  for (const proj of projects) {
    let top = proj;
    let cur = proj.root;
    for (;;) {
      const parent = P.dirname(cur);
      if (parent === cur) break;
      cur = parent;
      const q = byKey.get(keyOf(cur, platform));
      if (q) top = q;
    }
    const k = keyOf(top.root, platform);
    if (!nests.has(k)) nests.set(k, { top, members: [] });
    nests.get(k).members.push(proj);
  }
  return [...nests.values()];
}

// The newest time of a folder and of anything in it, and whether all of it could be looked at.
async function measure(ctx, dir) {
  let st;
  try {
    st = await fsOf(ctx).promises.lstat(dir);
  } catch (e) {
    return !e || e.code !== 'ENOENT' ? { complete: false, newest: 0 } : null;
  }
  if (!st.isDirectory() || st.isSymbolicLink()) return null;
  const size = await sizeOf(dir, ctx);
  return { complete: !size.partial && size.skippedDirs === 0, newest: Math.max(st.mtimeMs, size.newestMtimeMs || 0), size };
}

// -> { findings, partial, notes }
async function findStale(ctx) {
  const tree = await getTree(ctx);
  const blocked = installNote(tree, 'Build output was');
  if (blocked) return { findings: [], partial: true, notes: [blocked] };
  const P = pathFor(ctx.platform);
  const now = nowMs(ctx);
  const findings = [];
  const notes = walkNotes(tree);
  let unmeasuredNests = 0;
  let failedNests = 0;
  for (const nest of nestsOf(ctx, tree.projects)) {
    try {
      // Anything unread anywhere in the nest, or nothing to offer in it: nothing is offered.
      if (nest.members.some((m) => m.incomplete)) continue; // the walk's own notes say why
      const candidates = nest.members.filter((m) => !m.excluded && m.outputs.length > 0);
      if (candidates.length === 0) continue;

      // Activity: the newest change anywhere in the nest outside its output folders (the walk reports it on every
      // enclosing project, so the outermost one knows all), its git history, and then the output folders themselves.
      let activity = nest.top.newestMs;
      for (const m of nest.members) activity = Math.max(activity, await gitActivity(ctx, m.root));
      if (now - activity < STALE_DAYS * DAY_MS) continue;

      const sized = new Map(); // project -> [{ o, size }]
      let unmeasured = false;
      for (const m of candidates) {
        const finding = { kind: 'build-output', tier: 'check', actions: [{ type: 'quarantine', reversible: true }] };
        const guard = makeGuard(ctx, finding);
        const list = [];
        for (const o of [...m.outputs].sort((a, b) => (a.path < b.path ? -1 : 1))) {
          const seen = await measure(ctx, o.path);
          if (!seen) continue;
          // its own time and its newest file: a build run yesterday touched this folder
          activity = Math.max(activity, seen.newest);
          if (!seen.complete) unmeasured = true; // its newest file may be among what was not read
          const g = guard(o.path);
          if (!g.ok || !seen.size) continue; // act would refuse it
          list.push({ o, size: seen.size, g });
        }
        sized.set(m, list);
      }
      // Output that is seen but not offered (no lockfile, no project file beside it, an excluded project) still
      // says whether the nest is in use.
      const others = nest.members.flatMap((m) => [...m.quiet, ...(m.excluded ? m.outputs.map((o) => o.path) : [])]);
      for (const dir of others) {
        if (unmeasured || now - activity < STALE_DAYS * DAY_MS) break;
        const seen = await measure(ctx, dir);
        if (!seen) continue;
        activity = Math.max(activity, seen.newest);
        if (!seen.complete) unmeasured = true;
      }
      if (now - activity < STALE_DAYS * DAY_MS) continue;
      if (unmeasured) {
        unmeasuredNests++;
        continue;
      }

      for (const proj of candidates) {
        const list = sized.get(proj);
        if (list.length === 0) continue;
        const name = P.basename(proj.root) || proj.root;
        const kinds = [];
        const names = [];
        let sizeBytes = 0;
        let needsId = false;
        for (const { o, size, g } of list) {
          sizeBytes += size.bytes;
          if (!kinds.includes(o.kind)) kinds.push(o.kind);
          if (!names.includes(o.name)) names.push(o.name);
          if (!g.bulkOk) needsId = true;
        }
        if (sizeBytes === 0) continue; // empty: nothing to offer

        const label = cleanText(name);
        const reasons = [
          `Nothing in ${label} or any project around it, in its output folders or in its git history, if it has one, has changed since about ${new Date(activity).toISOString().slice(0, 10)} (${ageText(activity, now)}).`,
          `Build output can be made again: ${kinds.map((k) => HINTS[k]).filter(Boolean).join('; ')}.`,
        ];
        if (kinds.includes('ignored')) reasons.push('"build" and "dist" are listed only because a .gitignore of the project lists them.');
        if (kinds.includes('node')) reasons.push('node_modules is offered because the project has a lockfile, so the same versions can be installed again.');
        reasons.push('A project can look idle and still be one you come back to: check before removing, and keep the output if you cannot rebuild it.');
        reasons.push('Moved to quarantine first, so it can be restored until you empty the quarantine.');
        if (needsId) reasons.push('It sits in a personal folder: a tier pick will not take it, name its id to include it.');
        const f = {
          id: findingId('build-output', proj.root),
          skill: 'disk-cleanup',
          kind: 'build-output',
          category: 'build output',
          title: `Build output of ${label} (project untouched for ${ageText(activity, now)}): ${names.map((n) => cleanText(n)).join(', ')}`,
          paths: list.map((x) => x.o.path),
          sizeBytes,
          tier: 'check',
          reasons,
          actions: [{ type: 'quarantine', reversible: true }],
          evidence: { project: proj.root, newestChange: new Date(activity).toISOString(), markers: [...proj.markers] },
        };
        if (needsId) f.needsOwnId = true;
        findings.push(f);
      }
    } catch (e) {
      failedNests++;
      if (ctx.log) ctx.log(`build output of ${nest && nest.top && nest.top.root} failed: ${e.message}`);
    }
  }
  if (unmeasuredNests > 0) notes.push(`The build output of ${unmeasuredNests} project${unmeasuredNests === 1 ? '' : 's'} could not be measured completely (time budget or an unreadable folder), so it is not offered.`);
  if (failedNests > 0) notes.push(`${failedNests} project${failedNests === 1 ? '' : 's'} could not be checked because of an error.`);
  return { findings, partial: notes.length > 0, notes };
}

const RESULTS = new WeakMap();

async function run(ctx) {
  let result;
  try {
    result = await findStale(ctx);
  } catch (e) {
    result = { findings: [], partial: true, notes: [`Build output scan failed: ${e.message}`] };
  }
  if (ctx.log) for (const n of result.notes) ctx.log(n);
  return result;
}

// -> { findings, partial, notes }, once per scan: the large-file scanner must see the same folders offered.
// Never throws.
function scanBuildOutputDetailed(ctx) {
  if (!RESULTS.has(ctx)) RESULTS.set(ctx, run(ctx));
  return RESULTS.get(ctx);
}

async function scanBuildOutput(ctx) {
  return [...(await scanBuildOutputDetailed(ctx)).findings];
}

module.exports = { scanBuildOutput, scanBuildOutputDetailed, STALE_DAYS };
