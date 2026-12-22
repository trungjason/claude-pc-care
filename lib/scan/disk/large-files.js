'use strict';
// Large files nobody has touched for a year (spec 7.2, "large old personal files") -> your-call findings.
// Read-only: it takes the big files from the shared walk (which never enters program or system folders, ruling
// L6/L7), then looks at each candidate's own times. A file is old when the newest of its modified and created
// times is a year back (L11); online-only placeholders are skipped (L8). A file already in another finding is
// left out: a copy in a duplicate group (kept or not, or the user could remove every copy) and an old
// installer in Downloads. A file with several names (hard links) is never offered, and neither is a file that
// shares its size with another and could not be compared to it (R-c): either could be one of several copies.
// Anything in a folder a cache entry covers is left to that finding. Some folders another scanner offers are never
// walked (dot folders under home, build output, application folders), so a copy there cannot be compared: a file
// whose exact size also occurs inside one of them is held back, and all of them when the time budget ends before
// those folders are measured (R2-a). A part the user cannot read is not a copy they rely on: the candidates stay,
// and say that a copy there cannot be ruled out (R2-a2). Recycle bins are measured too (emptying one cannot be
// undone); what cannot be read in them belongs to other users and is passed over in silence (R3-b).
const { findingId } = require('../../findings');
const { cleanText } = require('../../text');
const { formatBytes } = require('../../report');
const { isInScope } = require('../../protect');
const { getTree, scopeRoots, installNote, walkNotes } = require('./tree');
const { duplicateGroups, compareNotes, coverageOf } = require('./duplicates');
const { downloadCandidates } = require('./downloads');
const { scanBuildOutputDetailed } = require('./build-output');
const { binFolders } = require('./caches');
const { DAY_MS, pathFor, nowMs, keyOf, insideKey, usableHome, inspectFile, makeGuard, collectSizes } = require('./common');

const DEFAULT_MIN_BYTES = 2 ** 30;
const OLD_DAYS = 365;
const UNREAD = 'Part of a cache or build output folder could not be read, so a copy there cannot be ruled out.';

// The sizes of the files another scanner may offer to remove: in cache folders (those in scope that can be offered
// without rights we do not have), in the build output that is offered, the old installers in Downloads and the
// recycle bins. -> as collectSizes gives it.
async function offeredSizes(ctx, covered, entries) {
  const platform = ctx.platform;
  const o = { platform, home: usableHome(ctx), env: ctx.env };
  const roots = scopeRoots(ctx).map((r) => keyOf(r, platform));
  const mayBeOffered = (c) => {
    if (c.needsAdmin && !ctx.isAdmin) return false;
    const k = keyOf(c.path, platform);
    return isInScope(c.path, ctx.scope, o) || roots.some((r) => insideKey(r, k, platform));
  };
  const build = (await scanBuildOutputDetailed(ctx)).findings.flatMap((f) => f.paths);
  const bins = await binFolders(ctx, { entries });
  const binKeys = new Set(bins.map((p) => keyOf(p, platform)));
  const folders = covered.folders.filter((c) => mayBeOffered(c) && !binKeys.has(keyOf(c.path, platform))).map((c) => c.path);
  const found = await collectSizes(ctx, [...folders, ...build]);
  for (const c of covered.downloads) found.sizes.add(c.size);
  const binned = await collectSizes(ctx, bins);
  for (const size of binned.sizes) found.sizes.add(size);
  if (binned.timedOut) found.timedOut = true;
  return found;
}

// -> { findings, partial, notes }
async function listLarge(ctx, minBytes, exclude, entries) {
  const P = pathFor(ctx.platform);
  const platform = ctx.platform;
  const tree = await getTree(ctx, minBytes);
  const blocked = installNote(tree, 'Large old files were');
  if (blocked) return { findings: [], partial: true, notes: [blocked] };
  const now = nowMs(ctx);

  const claimed = new Set();
  const claim = (p) => claimed.add(keyOf(p, platform));
  for (const p of exclude) if (typeof p === 'string') claim(p);
  for (const c of await downloadCandidates(ctx)) claim(c.path);
  const dup = await duplicateGroups(ctx, minBytes, entries);
  for (const g of dup.groups) for (const f of g.files) claim(f.path);
  for (const f of dup.uncompared) claim(f.path);
  const covered = await coverageOf(ctx, entries);
  const partial = tree.partial || dup.partial || dup.uncompared.length > 0;
  const notes = [...walkNotes(tree), ...compareNotes(tree, dup)];

  const findings = [];
  for (const f of [...tree.files].sort((a, b) => b.size - a.size || (a.path < b.path ? -1 : 1))) {
    if (f.size < minBytes || claimed.has(keyOf(f.path, platform)) || covered(f.path)) continue;
    if (now - f.mtimeMs < OLD_DAYS * DAY_MS) continue; // cheap test first: the listing's own time
    const info = await inspectFile(ctx, f.path);
    if (!info || info.size < minBytes || info.nlink > 1) continue; // another name of the same data may stay or go with it
    if (now - info.newestMs < OLD_DAYS * DAY_MS) continue;
    const finding = { kind: 'large-file', tier: 'yours', actions: [{ type: 'quarantine', reversible: true }] };
    const g = makeGuard(ctx, finding)(f.path);
    if (!g.ok) continue;
    const months = Math.round((now - info.newestMs) / DAY_MS / 30.44);
    const reasons = [
      `${formatBytes(info.size)} and not changed since about ${new Date(info.newestMs).toISOString().slice(0, 10)} (~${months} months; the newest of its modified and created dates).`,
      'A date of last change does not show a file is unused: a backup, a disk image or an archive may be exactly what you keep for later.',
      'Moved to quarantine first, so it can be restored until you empty the quarantine.',
    ];
    if (!g.bulkOk) reasons.push('It sits in a personal folder: a tier pick will not take it, name its id to include it.');
    const out = {
      id: findingId('large-file', f.path),
      skill: 'disk-cleanup',
      kind: 'large-file',
      category: 'large old files',
      title: `Large file, unchanged for ~${months} months: ${cleanText(P.basename(f.path))} (${formatBytes(info.size)})`,
      paths: [f.path],
      sizeBytes: info.size,
      tier: 'yours',
      reasons,
      actions: [{ type: 'quarantine', reversible: true }],
      evidence: { newestChange: new Date(info.newestMs).toISOString() },
    };
    if (!g.bulkOk) out.needsOwnId = true;
    if (partial) out.partial = true;
    findings.push(out);
  }
  if (findings.length === 0) return { findings, partial: notes.length > 0, notes }; // nothing to hold back
  const offered = await offeredSizes(ctx, covered, entries);
  if (offered.timedOut) {
    notes.push(`${findings.length} large old file${findings.length === 1 ? ' is' : 's are'} held back: the time budget ran out before the cache and build output folders were measured, so a copy in them could not be ruled out.`);
    return { findings: [], partial: true, notes };
  }
  const kept = findings.filter((f) => !offered.sizes.has(f.sizeBytes));
  if (offered.unreadable > 0) {
    notes.push(UNREAD);
    for (const f of kept) f.reasons.push(UNREAD);
  }
  return { findings: kept, partial: notes.length > 0, notes };
}

// -> { findings, partial, notes }. Never throws.
async function scanLargeFilesDetailed(ctx, { minBytes = DEFAULT_MIN_BYTES, exclude = [], entries } = {}) {
  let result;
  try {
    result = await listLarge(ctx, minBytes, exclude, entries);
  } catch (e) {
    result = { findings: [], partial: true, notes: [`Large file scan failed: ${e.message}`] };
  }
  if (ctx.log) for (const n of result.notes) ctx.log(n);
  return result;
}

async function scanLargeFiles(ctx, options) {
  return (await scanLargeFilesDetailed(ctx, options)).findings;
}

module.exports = { scanLargeFiles, scanLargeFilesDetailed, DEFAULT_MIN_BYTES };
