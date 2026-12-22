'use strict';
// The whole disk scan: every scanner once, on one ctx, then the rules that only hold across scanners:
//   - one scanner failing never loses the others (it becomes a note);
//   - only what is inside the run scope is listed, programs included (act refuses anything else);
//   - no path is offered twice, and a duplicated file never has every copy offered;
//   - small items are rolled up, their members kept in the list so that approval can look them up.
// Read-only, like the scanners.
const { sortDisk, rollUp } = require('../../findings');
const { isInScope } = require('../../protect');
const { formatBytes } = require('../../report');
const { cleanText } = require('../../text');
const { budgetCheck } = require('../walk');
const { keyOf, pathFor, usableHome, collectSizes } = require('./common');
const { scanCachesDetailed } = require('./caches');
const { scanProgramsDetailed } = require('./programs');
const { scanLeftoversDetailed } = require('./leftovers');
const { scanDownloads } = require('./downloads');
const { scanBuildOutputDetailed } = require('./build-output');
const { scanDuplicatesDetailed } = require('./duplicates');
const { scanLargeFilesDetailed } = require('./large-files');
const { scanDocker } = require('./docker');
const { scanSystem } = require('./system');

const listed = async (scan, ctx) => ({ findings: await scan(ctx) });

// Each gives { findings, needsAdmin?, notes?, partial? }.
const SCANNERS = {
  caches: scanCachesDetailed,
  programs: async (ctx) => {
    const r = await scanProgramsDetailed(ctx);
    const notes = r.complete ? [] : [`The list of installed programs may be incomplete (could not read: ${r.failed.join(', ')}).`];
    return { findings: r.findings, notes, partial: !r.complete };
  },
  leftovers: async (ctx) => {
    const r = await scanLeftoversDetailed(ctx);
    return { findings: r.findings, notes: r.notes, partial: !r.complete };
  },
  downloads: (ctx) => listed(scanDownloads, ctx),
  buildOutput: scanBuildOutputDetailed,
  duplicates: scanDuplicatesDetailed,
  largeFiles: scanLargeFilesDetailed,
  docker: (ctx) => listed(scanDocker, ctx),
  system: scanSystem,
};

// In running order, which matters when the time budget runs out. `budget`: the step stops at the budget.
const STEPS = [
  { key: 'caches', progress: 'measuring caches', what: 'caches', budget: true },
  { key: 'programs', progress: 'listing installed programs', what: 'unused programs', budget: true },
  { key: 'leftovers', progress: 'looking for folders no installed program matches', what: 'leftover folders', budget: true },
  { key: 'downloads', progress: 'checking old downloads', what: 'old downloads' },
  { key: 'buildOutput', progress: 'looking through your folders for old build output', what: 'build output', budget: true },
  { key: 'duplicates', progress: 'comparing large files to find duplicates', what: 'duplicates', budget: true },
  { key: 'largeFiles', progress: 'looking for large old files', what: 'large old files', budget: true },
  { key: 'docker', progress: 'asking Docker what it can clean', what: 'Docker' },
  { key: 'system', progress: 'checking the space the system itself uses', what: 'system files' },
];

// Suspicious items seen on the way, pointing to security-scan. Nothing until Task 16 fills this in (ruling M15):
// it will return `kind: 'suspicious-hint'` findings with actions: [].
const quickHints = async () => [];

// Who keeps a path that two scanners offer: the lower number.
const PRECEDENCE = { system: 0, cache: 1, 'build-output': 2, leftover: 3, installer: 4, duplicate: 5, 'large-file': 6, program: 8 };

const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

function inScope(ctx, f) {
  const opts = { platform: ctx.platform, home: usableHome(ctx), env: ctx.env };
  const where = f.paths.length > 0 ? f.paths : [f.evidence && f.evidence.location];
  return where.every((p) => typeof p === 'string' && p && isInScope(p, ctx.scope, opts));
}

// A path's key and those of every folder above it.
function chainOf(p, platform) {
  const P = pathFor(platform);
  const out = [keyOf(p, platform)];
  for (;;) {
    const parent = P.dirname(out[out.length - 1]);
    if (parent === out[out.length - 1]) return out;
    out.push(parent);
  }
}

// A duplicate with fewer copies: its size and title count what is left.
function withCopies(f, paths) {
  const each = f.sizeBytes / f.paths.length;
  const count = `(${paths.length} extra cop${paths.length === 1 ? 'y' : 'ies'} of ${formatBytes(each)})`;
  return { ...f, paths, sizeBytes: each * paths.length, title: f.title.replace(/\(\d+ extra cop(?:y|ies) of [^()]*\)$/, count) };
}

// No path in two findings: the same path, or one inside another, is kept once, by precedence. A duplicate loses
// just the copies listed elsewhere; anything else is left out whole, since its size cannot be split.
function dedupe(findings, platform) {
  const claimed = new Set();
  const above = new Set(); // every folder above a claimed path
  const taken = (p) => {
    const chain = chainOf(p, platform);
    return above.has(chain[0]) || chain.some((k) => claimed.has(k));
  };
  const rank = (f) => PRECEDENCE[f.kind] ?? 7;
  const out = [];
  let left = 0;
  for (let f of [...findings].sort((a, b) => rank(a) - rank(b))) {
    const free = f.paths.filter((p) => !taken(p));
    if (free.length < f.paths.length) {
      left++;
      if (f.kind !== 'duplicate' || free.length === 0) continue;
      f = withCopies(f, free);
    }
    for (const p of f.paths) {
      const [own, ...parents] = chainOf(p, platform);
      claimed.add(own);
      for (const k of parents) above.add(k);
    }
    out.push(f);
  }
  const notes = left ? [`${plural(left, 'item')} overlapped another one in this report, so each path is listed once.`] : [];
  return { findings: out, notes };
}

// The last line of defence, independent of the scanners' own rules: the copy a duplicate keeps must exist and be
// offered by nothing, the duplicate itself included. Otherwise every copy could be removed.
function checkDuplicates(findings, platform) {
  const offered = new Set(findings.flatMap((f) => f.paths.map((p) => keyOf(p, platform))));
  const safe = (f) => {
    const kept = f.evidence && f.evidence.kept;
    return typeof kept === 'string' && kept !== '' && !chainOf(kept, platform).some((k) => offered.has(k));
  };
  const out = findings.filter((f) => f.kind !== 'duplicate' || safe(f));
  const left = findings.length - out.length;
  const notes = left ? [`${plural(left, 'duplicate')} left out: the copy to keep was missing, or was also listed for removal.`] : [];
  return { findings: out, notes };
}

// A leftover folder is never walked for duplicates, so a large file may have a copy inside one: a file whose exact
// size occurs there is held back, and all of them when the time budget ends before the folders are measured.
async function checkLargeFiles(ctx, findings) {
  const folders = findings.filter((f) => f.kind === 'leftover').flatMap((f) => f.paths);
  const large = findings.filter((f) => f.kind === 'large-file');
  if (large.length === 0 || folders.length === 0) return { findings, notes: [], partial: false };
  const found = await collectSizes(ctx, folders);
  const held = new Set(large.filter((f) => found.timedOut || found.sizes.has(f.sizeBytes)));
  const notes = [];
  if (found.timedOut) notes.push(`${plural(held.size, 'large file')} held back: the time budget ran out before the leftover folders were measured, so a copy in them could not be ruled out.`);
  else if (held.size > 0) notes.push(`${plural(held.size, 'large file')} held back: a file of the same size is inside a leftover folder, so it may be a copy.`);
  let out = findings.filter((f) => !held.has(f));
  if (!found.timedOut && found.unreadable > 0 && held.size < large.length) {
    const reason = 'Part of a leftover folder could not be read, so a copy there cannot be ruled out.';
    notes.push(reason);
    out = out.map((f) => (f.kind === 'large-file' ? { ...f, reasons: [...f.reasons, reason] } : f));
  }
  return { findings: out, notes, partial: notes.length > 0 };
}

// Linux packages are removed by root: pc-care lists the command for the user and offers no action of its own.
const needsRootByHand = (ctx, f) => ctx.platform === 'linux' && f.kind === 'program' && f.needsAdmin === true && f.actions.length > 0 && Array.isArray(f.actions[0].command);
const rootCommand = (f) => {
  const size = f.sizeBytes > 0 ? ` (${formatBytes(f.sizeBytes)})` : '';
  return `${f.title}${size}: run sudo ${f.actions[0].command.filter((a) => a !== '-y').join(' ')}`;
};

// -> { findings, needsAdmin, partial, notes }. `progress(text)` is told each step in plain words;
// `scanners` replaces scanners by name (tests).
async function scanDisk(ctx, { progress = () => {}, scanners = {} } = {}) {
  const overBudget = budgetCheck(ctx);
  const needsAdmin = [];
  const notes = [];
  const unfinished = [];
  let partial = false;
  let found = [];
  const merge = (r) => {
    for (const n of r.notes || []) if (!notes.includes(n)) notes.push(n);
    if (r.partial) partial = true;
  };

  for (const step of STEPS) {
    progress(step.progress);
    try {
      const r = await (scanners[step.key] || SCANNERS[step.key])(ctx);
      found.push(...r.findings);
      for (const x of r.needsAdmin || []) if (!needsAdmin.includes(x)) needsAdmin.push(x);
      merge(r);
      if (r.findings.some((f) => f.partial)) partial = true;
    } catch (e) {
      merge({ notes: [`The check for ${step.what} failed: ${cleanText(e && e.message, 300)}`], partial: true });
    }
    if (step.budget && overBudget()) unfinished.push(step.what);
  }

  const scoped = found.filter((f) => inScope(ctx, f));
  const outside = found.length - scoped.length;
  if (outside > 0) merge({ notes: [`${plural(outside, 'item')} left out: outside the folders chosen for this scan, or their place is unknown.`] });
  found = scoped;

  for (const check of [(list) => checkLargeFiles(ctx, list), (list) => dedupe(list, ctx.platform), (list) => checkDuplicates(list, ctx.platform)]) {
    const r = await check(found);
    found = r.findings;
    merge(r);
  }

  const byHand = found.filter((f) => needsRootByHand(ctx, f));
  needsAdmin.push(...byHand.map(rootCommand));
  found = found.filter((f) => !byHand.includes(f));
  found.push(...await quickHints(ctx));

  if (unfinished.length > 0) {
    partial = true;
    notes.unshift(`The time budget ran out, so these were not checked completely: ${unfinished.join(', ')}. A larger --budget-s checks more.`);
  }

  const rolled = rollUp(found);
  const members = new Set(rolled.flatMap((f) => (f.kind === 'rollup' && f.members) || []));
  const findings = sortDisk([...rolled, ...found.filter((f) => members.has(f.id))]);
  return { findings, needsAdmin, partial, notes };
}

module.exports = { scanDisk };
