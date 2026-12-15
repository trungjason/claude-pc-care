'use strict';
// Stale build output (spec 7.2, "build output in projects untouched for a year") -> check-first findings.
// Read-only. A project is a folder holding a marker file (package.json, *.csproj, Cargo.toml, pom.xml,
// build.gradle, pyproject.toml). Its output folders are the ones that are output by construction (ruling L9:
// node_modules beside package.json, target beside Cargo.toml or pom.xml, .venv/venv holding pyvenv.cfg, .gradle,
// bin and obj beside a .csproj); `build` and `dist` only when a .gitignore lists them. They are offered when the
// newest thing in the project outside those folders, and in its git history if it has one, is a year old.
// A project whose walk was cut short or had an unreadable folder is never offered: it cannot be shown to be idle.
const { sizeOf } = require('../walk');
const { findingId } = require('../../findings');
const { cleanText } = require('../../text');
const { getTree } = require('./tree');
const { DAY_MS, pathFor, fsOf, nowMs, makeGuard } = require('./common');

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

async function findStale(ctx) {
  const tree = await getTree(ctx);
  const fs = fsOf(ctx);
  const P = pathFor(ctx.platform);
  const now = nowMs(ctx);
  const findings = [];
  for (const proj of tree.projects) {
    try {
      if (proj.incomplete || proj.outputs.length === 0) continue;
      const newest = Math.max(proj.newestMs, await gitActivity(ctx, proj.root));
      if (now - newest < STALE_DAYS * DAY_MS) continue;

      const name = P.basename(proj.root) || proj.root;
      const finding = { kind: 'build-output', tier: 'check', actions: [{ type: 'quarantine', reversible: true }] };
      const guard = makeGuard(ctx, finding);
      const paths = [];
      const kinds = [];
      const names = [];
      let sizeBytes = 0;
      let partial = tree.partial;
      let needsId = false;
      for (const o of [...proj.outputs].sort((a, b) => (a.path < b.path ? -1 : 1))) {
        let st;
        try {
          st = await fs.promises.lstat(o.path);
        } catch {
          continue;
        }
        if (!st.isDirectory() || st.isSymbolicLink()) continue;
        const g = guard(o.path);
        if (!g.ok) continue; // act would refuse it
        const size = await sizeOf(o.path, ctx);
        if (size.partial) partial = true;
        paths.push(o.path);
        sizeBytes += size.bytes;
        if (!kinds.includes(o.kind)) kinds.push(o.kind);
        if (!names.includes(o.name)) names.push(o.name);
        if (!g.bulkOk) needsId = true;
      }
      if (paths.length === 0) continue;
      if (sizeBytes === 0 && !partial) continue; // empty: nothing to offer

      const label = cleanText(name);
      const reasons = [
        `Nothing in ${label} outside its output folders has changed since about ${new Date(newest).toISOString().slice(0, 10)} (${ageText(newest, now)}), and its git history, if it has one, shows no recent activity.`,
        `Build output can be made again: ${kinds.map((k) => HINTS[k]).filter(Boolean).join('; ')}.`,
      ];
      if (kinds.includes('ignored')) reasons.push('"build" and "dist" are listed only because a .gitignore of the project lists them.');
      reasons.push('A project can look idle and still be one you come back to: check before removing, and keep the output if you cannot rebuild it.');
      reasons.push('Moved to quarantine first, so it can be restored until you empty the quarantine.');
      if (needsId) reasons.push('It sits in a personal folder: a tier pick will not take it, name its id to include it.');
      const f = {
        id: findingId('build-output', proj.root),
        skill: 'disk-cleanup',
        kind: 'build-output',
        category: 'build output',
        title: `Build output of ${label} (project untouched for ${ageText(newest, now)}): ${names.map((n) => cleanText(n)).join(', ')}`,
        paths,
        sizeBytes,
        tier: 'check',
        reasons,
        actions: [{ type: 'quarantine', reversible: true }],
        evidence: { project: proj.root, newestChange: new Date(newest).toISOString(), markers: [...proj.markers] },
      };
      if (partial) f.partial = true;
      findings.push(f);
    } catch (e) {
      if (ctx.log) ctx.log(`build output of ${proj && proj.root} failed: ${e.message}`);
    }
  }
  return findings;
}

// Never throws: a scan that fails part-way gives no findings and says so in the log.
async function scanBuildOutput(ctx) {
  try {
    return await findStale(ctx);
  } catch (e) {
    if (ctx.log) ctx.log(`build output scan failed: ${e.message}`);
    return [];
  }
}

module.exports = { scanBuildOutput, STALE_DAYS };
