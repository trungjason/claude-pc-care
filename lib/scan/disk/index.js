'use strict';
// The whole disk scan: every scanner once, on one ctx, then the rules that only hold across scanners:
//   - one scanner failing never loses the others (it becomes a note);
//   - only what is inside the run scope is listed, programs included (act refuses anything else);
//   - no path is offered twice, and a duplicated file never has every copy offered;
//   - small items are rolled up, their members kept in the list so that approval can look them up.
// Read-only, like the scanners.
// The file scanners read the disk, so they run one after another. Docker and the look at what starts
// automatically only ask other programs: they run beside them from the start.
const nodeFs = require('fs');
const { sortDisk, rollUp } = require('../../findings');
const { isInScope } = require('../../protect');
const { formatBytes } = require('../../report');
const { cleanText } = require('../../text');
const { now } = require('../walk');
const { keyOf, pathFor, usableHome, collectSizes } = require('./common');
const { scanCachesDetailed } = require('./caches');
const { scanProgramsDetailed } = require('./programs');
const { scanLeftoversDetailed } = require('./leftovers');
const { scanDownloadsDetailed } = require('./downloads');
const { scanBuildOutputDetailed } = require('./build-output');
const { scanDuplicatesDetailed } = require('./duplicates');
const { scanLargeFilesDetailed } = require('./large-files');
const { scanDockerDetailed } = require('./docker');
const { scanSystem } = require('./system');
const { quickHintsDetailed } = require('../security/persistence');

// Each gives { findings, needsAdmin?, notes?, partial? }.
const SCANNERS = {
  caches: scanCachesDetailed,
  programs: async (ctx) => {
    const r = await scanProgramsDetailed(ctx);
    const incomplete = r.complete ? [] : [`The list of installed programs may be incomplete (could not read: ${r.failed.join(', ')}).`];
    return { findings: r.findings, notes: [...incomplete, ...r.notes], partial: r.partial };
  },
  leftovers: async (ctx) => {
    const r = await scanLeftoversDetailed(ctx);
    return { findings: r.findings, notes: r.notes, partial: !r.complete };
  },
  downloads: scanDownloadsDetailed,
  buildOutput: scanBuildOutputDetailed,
  duplicates: scanDuplicatesDetailed,
  largeFiles: scanLargeFilesDetailed,
  docker: scanDockerDetailed,
  system: scanSystem,
};

// In running order. `share`: a step may use up to its share of the time that is left, out of the shares of the steps
// still to come and one for the checks at the end; what it leaves unused is there for them. The caches are many
// folders, and build output does the walk that duplicates and large files use too.
const STEPS = [
  { key: 'caches', progress: 'measuring caches', what: 'caches', share: 3 },
  { key: 'programs', progress: 'listing installed programs', what: 'unused programs', share: 1 },
  { key: 'leftovers', progress: 'looking for folders no installed program matches', what: 'leftover folders', share: 1 },
  { key: 'downloads', progress: 'checking old downloads', what: 'old downloads', share: 1 },
  { key: 'buildOutput', progress: 'looking through your folders for old build output', what: 'build output', share: 3 },
  { key: 'duplicates', progress: 'comparing large files to find duplicates', what: 'duplicates', share: 1 },
  { key: 'largeFiles', progress: 'looking for large old files', what: 'large old files', share: 1 },
  { key: 'docker', progress: 'waiting for Docker to answer', what: 'Docker', early: true },
  { key: 'system', progress: 'checking the space the system itself uses', what: 'system files', share: 1 },
];
const MIN_WAIT_MS = 5000; // what a query, or the look at the real places of paths, gets however little is left
const QUERY_MS = 60000; // as in lib/exec.js, when a query sets no limit
const BUDGET_NOTE = /time budget ran out/;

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

// Spelling alone hides overlaps (an 8.3 name, a link, a junction), so when there are duplicates to protect, every
// offered path and kept copy is also resolved. -> Map path -> { real } | { gone } | { unknown, parent }. Empty
// otherwise. `parent` is the real folder directly around a path that would not resolve, when that folder does
// resolve and the path itself is not a link: whatever the path is, it is then inside that folder.
// null when the time (`limitMs`) was over first.
async function resolvePaths(ctx, findings, limitMs) {
  const out = new Map();
  const dups = findings.filter((f) => f.kind === 'duplicate');
  const promises = (ctx.fs || nodeFs).promises;
  if (dups.length === 0 || typeof promises.realpath !== 'function') return out;
  const all = [...findings.flatMap((f) => [...f.paths, installFolder(f)]), ...dups.map((f) => f.evidence && f.evidence.kept)];
  const started = now(ctx);
  for (const p of all) {
    if (typeof p !== 'string' || !p || out.has(p)) continue;
    if (now(ctx) - started >= limitMs) return null;
    try {
      out.set(p, { real: await promises.realpath(p) });
    } catch (e) {
      out.set(p, e && (e.code === 'ENOENT' || e.code === 'ENOTDIR') ? { gone: true } : { unknown: true, parent: await parentOfUnresolved(promises, p, ctx.platform) });
    }
  }
  return out;
}

async function parentOfUnresolved(promises, p, platform) {
  try {
    if ((await promises.lstat(p)).isSymbolicLink()) return null;
    return await promises.realpath(pathFor(platform).dirname(p));
  } catch {
    return null;
  }
}

// The folder an uninstall removes. It is not among `paths` when it is itself a link, yet what it leads to goes too.
function installFolder(f) {
  const where = f.evidence && f.evidence.installLocation;
  return typeof where === 'string' && where && (f.actions || []).some((a) => a.type === 'uninstall') ? where : undefined;
}

// The spellings a path is compared under: as written, and as it really is.
function spellings(p, resolved) {
  const r = resolved.get(p);
  return r && r.real && r.real !== p ? [p, r.real] : [p];
}

const MAX_OVERLAP_NOTES = 5;
const named = (f) => `"${cleanText(f.title, 200)}"`;

// No path in two findings: the same path, or one inside another, is kept once, by precedence. A duplicate loses
// just the copies listed elsewhere; anything else is left out whole, since its size cannot be split.
function dedupe(findings, platform, resolved) {
  const claimed = new Map(); // key -> the finding that lists it
  const above = new Map(); // key of every folder above a claimed path -> a finding inside it
  const owner = (p) => {
    for (const spelt of spellings(p, resolved)) {
      const chain = chainOf(spelt, platform);
      const hit = above.get(chain[0]) || claimed.get(chain.find((k) => claimed.has(k)));
      if (hit) return hit;
    }
    return null;
  };
  const rank = (f) => PRECEDENCE[f.kind] ?? 7;
  const out = [];
  const dropped = []; // [finding, the one listed instead]
  let trimmed = 0;
  for (let f of [...findings].sort((a, b) => rank(a) - rank(b))) {
    const free = f.paths.filter((p) => !owner(p));
    if (free.length < f.paths.length) {
      if (f.kind !== 'duplicate' || free.length === 0) {
        dropped.push([f, owner(f.paths.find((p) => owner(p)))]);
        continue;
      }
      trimmed++;
      f = withCopies(f, free);
    }
    for (const p of f.paths) {
      for (const spelt of spellings(p, resolved)) {
        const [own, ...parents] = chainOf(spelt, platform);
        claimed.set(own, f);
        for (const k of parents) above.set(k, f);
      }
    }
    out.push(f);
  }
  dropped.sort((a, b) => b[0].sizeBytes - a[0].sizeBytes);
  const notes = dropped.slice(0, MAX_OVERLAP_NOTES).map(([f, other]) => `${named(f)} (${formatBytes(f.sizeBytes)}) is left out: it holds, or lies inside, what ${named(other)} lists, and each path is listed once.`);
  if (dropped.length > MAX_OVERLAP_NOTES) notes.push(`${plural(dropped.length - MAX_OVERLAP_NOTES, 'smaller item')} left out for the same reason.`);
  if (trimmed) notes.push(`${plural(trimmed, 'duplicate')} had copies that are listed elsewhere, so each path is listed once.`);
  return { findings: out, notes };
}

// The last line of defence, independent of the scanners' own rules: the copy a duplicate keeps must exist and be
// offered by nothing, the duplicate itself included. Otherwise every copy could be removed. An offered path (or
// install folder) that cannot be resolved might be any place inside its parent folder, so a copy kept there counts
// as offered; without a resolved parent it might be anywhere, and no duplicate is offered.
function checkDuplicates(findings, platform, resolved) {
  const where = (f) => [...f.paths, installFolder(f)].filter(Boolean);
  const offered = new Set(findings.flatMap((f) => where(f).flatMap((p) => spellings(p, resolved).map((s) => keyOf(s, platform)))));
  const unknown = (p) => !!(resolved.get(p) || {}).unknown;
  const unsure = new Set(); // the real folders around offered paths that did not resolve
  const kinds = new Set();
  let blind = false;
  for (const f of findings) {
    // (not for hands-off system files, which are never acted on and may well refuse to be opened)
    if (f.kind === 'duplicate' || f.tier === 'handsoff') continue;
    for (const p of where(f).filter(unknown)) {
      kinds.add(f.kind);
      const { parent } = resolved.get(p);
      if (parent) unsure.add(keyOf(parent, platform));
      else blind = true;
    }
  }
  const safe = (f) => {
    const kept = f.evidence && f.evidence.kept;
    if (blind || typeof kept !== 'string' || !kept) return false;
    if ([kept, ...f.paths].some(unknown) || (resolved.get(kept) || {}).gone) return false;
    return !spellings(kept, resolved).some((s) => chainOf(s, platform).some((k) => offered.has(k) || unsure.has(k)));
  };
  const out = findings.filter((f) => f.kind !== 'duplicate' || safe(f));
  const left = findings.length - out.length;
  const notes = left ? [`${plural(left, 'duplicate')} left out: the copy to keep was missing, was also listed for removal, or a path could not be resolved.`] : [];
  if (kinds.size > 0) {
    const rule = blind ? 'no duplicate is offered' : 'duplicates whose kept copy is in the same folder are left out';
    notes.push(`An offered item (${[...kinds].join(', ')}) could not be resolved to its real place, so ${rule}.`);
  }
  return { findings: out, notes, partial: kinds.size > 0 };
}

// Folders offered by other findings are not all walked for duplicates (leftovers, installed programs), so a large
// file may have its only other copy inside one: a file whose exact size occurs there is held back, and all of them
// when the time budget ends before the folders are measured. Duplicates were compared by content already.
async function checkLargeFiles(ctx, findings) {
  const offers = findings.filter((f) => f.kind !== 'large-file' && f.kind !== 'duplicate' && f.actions.length > 0);
  const large = findings.filter((f) => f.kind === 'large-file');
  if (large.length === 0) return { findings, notes: [], partial: false };
  const folders = offers.flatMap((f) => f.paths);
  // an install folder may be a link, which is not walked: measure what it leads to
  const promises = (ctx.fs || nodeFs).promises;
  let unresolved = 0;
  for (const p of offers.map(installFolder).filter(Boolean)) {
    try {
      const real = typeof promises.realpath === 'function' ? await promises.realpath(p) : p;
      if (!folders.includes(real)) folders.push(real);
    } catch (e) {
      if (!e || (e.code !== 'ENOENT' && e.code !== 'ENOTDIR')) unresolved++;
    }
  }
  if (folders.length === 0 && unresolved === 0) return { findings, notes: [], partial: false };
  const found = await collectSizes(ctx, folders);
  found.unreadable += unresolved;
  const held = new Set(large.filter((f) => found.timedOut || found.sizes.has(f.sizeBytes)));
  const notes = [];
  if (found.timedOut) notes.push(`${plural(held.size, 'large file')} held back: the time budget ran out before the other items in this report were measured, so a copy in them could not be ruled out.`);
  else if (held.size > 0) notes.push(`${plural(held.size, 'large file')} held back: a file of the same size is inside something else this report offers to remove or uninstall, so it may be the only other copy.`);
  let out = findings.filter((f) => !held.has(f));
  if (!found.timedOut && found.unreadable > 0 && held.size < large.length) {
    const reason = 'Part of an offered folder could not be read, so a copy of a large file there cannot be ruled out.';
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

// A query started ahead of its turn: a rejection is kept until its turn comes, so it is never unhandled.
function startQuery(run, ctx) {
  const query = { done: false };
  query.outcome = (async () => run(ctx))().then((value) => ({ value }), (error) => ({ error })).finally(() => { query.done = true; });
  return query;
}

async function resultOf(query) {
  const { value, error } = await query.outcome;
  if (error !== undefined) throw error;
  return value;
}

// -> { findings, needsAdmin, partial, notes }. `progress(text)` is told each step in plain words;
// `scanners` replaces scanners by name (tests).
async function scanDisk(ctx, { progress = () => {}, scanners = {} } = {}) {
  // The budget is dealt out on ctx itself, which what is read once per scan is kept by. It is put back at the end.
  const { budgetMs, scanStartedAt, exec } = ctx;
  const limited = Number.isFinite(budgetMs);
  const started = typeof scanStartedAt === 'number' ? scanStartedAt : now(ctx);
  const left = () => (limited ? Math.max(0, budgetMs - (now(ctx) - started)) : Infinity);
  let cut = false; // did the running step meet the end of its time?
  if (limited) {
    // no query is waited for longer than half of what is left
    const waiting = (o = {}) => ({ ...o, timeoutMs: Math.min(o.timeoutMs ?? QUERY_MS, Math.max(MIN_WAIT_MS, left() / 2)) });
    ctx.scanStartedAt = started;
    ctx.budgetHit = () => { cut = true; };
    ctx.exec = { ...exec, run: (cmd, args, o) => exec.run(cmd, args, waiting(o)), ps: (script, o) => exec.ps(script, waiting(o)) };
  }
  const shareOut = (i) => {
    if (!limited || !STEPS[i].share) return;
    const shares = STEPS.slice(i).reduce((sum, s) => sum + (s.share || 0), 1);
    ctx.budgetMs = budgetMs - left() + (left() * STEPS[i].share) / shares;
  };
  const needsAdmin = [];
  const notes = [];
  const unfinished = [];
  let partial = false;
  let found = [];
  const merge = (r) => {
    for (const n of r.notes || []) if (!notes.includes(n)) notes.push(n);
    if (r.partial) partial = true;
  };

  progress('asking Docker and looking at what starts automatically, started alongside the checks below');
  const queries = {
    docker: startQuery(scanners.docker || SCANNERS.docker, ctx),
    hints: startQuery(scanners.hints || quickHintsDetailed, ctx),
  };
  // nothing is left running, however this function ends
  try {
    return await assemble();
  } finally {
    await Promise.all(Object.values(queries).map((q) => q.outcome));
    if (limited) {
      Object.assign(ctx, { budgetMs, scanStartedAt, exec });
      delete ctx.budgetHit;
    }
  }

  async function assemble() {
    for (const [i, step] of STEPS.entries()) {
      shareOut(i);
      cut = false;
      const query = step.early ? queries[step.key] : null;
      if (!query || !query.done) progress(step.progress);
      try {
        const r = await (query ? resultOf(query) : (scanners[step.key] || SCANNERS[step.key])(ctx));
        found.push(...r.findings);
        for (const x of r.needsAdmin || []) if (!needsAdmin.includes(x)) needsAdmin.push(x);
        merge(r);
        if (r.findings.some((f) => f.partial)) partial = true;
        // (a walk that an earlier step had to stop is incomplete for this one too)
        if ((r.notes || []).some((n) => BUDGET_NOTE.test(n))) cut = true;
      } catch (e) {
        merge({ notes: [`The check for ${step.what} failed: ${cleanText(e && e.message, 300)}`], partial: true });
      }
      if (cut) unfinished.push(step.what);
    }
    ctx.budgetMs = budgetMs;

    const scoped = found.filter((f) => inScope(ctx, f));
    const outside = found.length - scoped.length;
    if (outside > 0) merge({ notes: [`${plural(outside, 'item')} left out: outside the folders chosen for this scan, or their place is unknown.`] });
    found = scoped;

    let resolved = new Map();
    const resolve = async (list) => {
      const found = await resolvePaths(ctx, list, Math.max(MIN_WAIT_MS, left()));
      if (found) {
        resolved = found;
        return { findings: list };
      }
      const others = list.filter((f) => f.kind !== 'duplicate');
      return { findings: others, notes: [`${plural(list.length - others.length, 'duplicate')} left out: the time budget ran out before the real places of all items were compared.`], partial: true };
    };
    for (const check of [(list) => checkLargeFiles(ctx, list), resolve, (list) => dedupe(list, ctx.platform, resolved), (list) => checkDuplicates(list, ctx.platform, resolved)]) {
      const r = await check(found);
      found = r.findings;
      merge(r);
    }

    const byHand = found.filter((f) => needsRootByHand(ctx, f));
    needsAdmin.push(...byHand.map(rootCommand));
    found = found.filter((f) => !byHand.includes(f));
    // suspicious items seen on the way, pointing to security-scan: no actions, not counted
    if (!queries.hints.done) progress('waiting for the look at what starts automatically');
    try {
      const hints = await resultOf(queries.hints);
      found.push(...hints.findings);
      merge(hints);
    } catch (e) {
      merge({ notes: [`The check for suspicious autostart items failed: ${cleanText(e && e.message, 300)}`], partial: true });
    }

    if (unfinished.length > 0) {
      partial = true;
      notes.unshift(`The time budget ran out, so these were not checked completely: ${unfinished.join(', ')}. A larger --budget-s checks more.`);
    }

    const rolled = rollUp(found);
    const members = new Set(rolled.flatMap((f) => (f.kind === 'rollup' && f.members) || []));
    const findings = sortDisk([...rolled, ...found.filter((f) => members.has(f.id))]);
    return { findings, needsAdmin, partial, notes };
  }
}

// The notes that say a check broke (an error in it), rather than that it could not reach something.
const BROKEN = [
  [/^The check for (.+?) failed:/],
  [/^((?:Build output|Docker|Old downloads|Duplicate|Large file|Leftover|System files) scan)(?: of .+)? failed:/],
  [/^\d+ (project|program|cache location)s? could not be checked/, 's'],
];

// The broken check a note is about, in fixed words only (the rest of a note may hold names), else null.
function failedOutright(note) {
  for (const [re, ending = ''] of BROKEN) {
    const m = re.exec(note);
    if (m) return m[1] + ending;
  }
  return null;
}

module.exports = { scanDisk, failedOutright };
