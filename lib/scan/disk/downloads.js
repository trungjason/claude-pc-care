'use strict';
// Old installers and archives in ~/Downloads (spec 7.2) -> check-first findings, one per file.
// Read-only: it lists the top of the Downloads folder and reads file sizes and times. A file is old when the
// newest of its modified and created times is more than 90 days back (a download can carry the server's old
// modified date, ruling L11); online-only placeholders are skipped (ruling L8).
const { findingId } = require('../../findings');
const { cleanText } = require('../../text');
const { DAY_MS, pathFor, fsOf, nowMs, usableHome, inspectFile, makeGuard, scopeOf } = require('./common');
const { budgetCheck } = require('../walk');

const OLD_DAYS = 90;
const FILES_PER_CHECK = 50;
const EXTENSIONS = new Set(['.exe', '.msi', '.msix', '.dmg', '.pkg', '.deb', '.rpm', '.appimage', '.iso', '.zip']);
const PERSONAL_EXT = new Set(['.zip', '.iso']);

const CANDIDATES = new WeakMap();

// [{ path, name, ext, size, newestMs }] for every old installer-like file, once per scan (large files uses it too).
function downloadCandidates(ctx) {
  if (!CANDIDATES.has(ctx)) CANDIDATES.set(ctx, collect(ctx));
  return CANDIDATES.get(ctx);
}

async function collect(ctx) {
  const home = usableHome(ctx);
  if (!home) return [];
  const P = pathFor(ctx.platform);
  const dir = P.join(home, 'Downloads');
  if (!scopeOf(ctx).touches(dir)) return [];
  let names;
  try {
    names = await fsOf(ctx).promises.readdir(dir);
  } catch (e) {
    const none = [];
    // no Downloads folder is fine; one that cannot be read was not checked
    if (!e || (e.code !== 'ENOENT' && e.code !== 'ENOTDIR')) none.unreadable = true;
    return none;
  }
  const now = nowMs(ctx);
  const out = [];
  for (const name of [...names].sort()) {
    const ext = P.extname(name).toLowerCase();
    if (!EXTENSIONS.has(ext)) continue;
    const p = P.join(dir, name);
    const info = await inspectFile(ctx, p);
    if (!info || info.size <= 0) continue;
    if (now - info.newestMs <= OLD_DAYS * DAY_MS) continue;
    out.push({ path: p, name, ext, size: info.size, newestMs: info.newestMs });
  }
  return out;
}

const ageText = (ms, now) => {
  const months = Math.floor((now - ms) / DAY_MS / 30.44);
  return months < 1 ? 'over 90 days' : `~${months} months`;
};

async function listOld(ctx) {
  const now = nowMs(ctx);
  const findings = [];
  const overBudget = budgetCheck(ctx);
  let seen = 0;
  for (const c of await downloadCandidates(ctx)) {
    if (++seen % FILES_PER_CHECK === 0 && overBudget()) {
      findings.cut = true;
      break;
    }
    const finding = { kind: 'installer', tier: 'check', actions: [{ type: 'quarantine', reversible: true }] };
    const g = makeGuard(ctx, finding)(c.path);
    if (!g.ok) continue; // outside the scope, or a place act would refuse
    const reasons = [
      `In Downloads and not changed for ${ageText(c.newestMs, now)} (the newest of its modified and created dates).`,
      'Installers can be downloaded again; check that you do not need this exact version.',
    ];
    if (PERSONAL_EXT.has(c.ext)) reasons.push('An archive or disk image can hold your own files: check what is inside before removing it.');
    reasons.push('Moved to quarantine first, so it can be restored until you empty the quarantine.');
    if (!g.bulkOk) reasons.push('A tier pick will not take it: name its id to include it.');
    findings.push({
      id: findingId('installer', c.path),
      skill: 'disk-cleanup',
      kind: 'installer',
      category: 'old installers',
      title: `Old download: ${cleanText(c.name)} (${ageText(c.newestMs, now)} old)`,
      paths: [c.path],
      sizeBytes: c.size,
      tier: 'check',
      reasons,
      actions: [{ type: 'quarantine', reversible: true }],
      evidence: { newestChange: new Date(c.newestMs).toISOString() },
      ...(g.bulkOk ? {} : { needsOwnId: true }),
    });
  }
  return findings;
}

// -> { findings, partial, notes }. Never throws: a scan that fails part-way gives no findings and a note.
async function scanDownloadsDetailed(ctx) {
  let result;
  try {
    const findings = await listOld(ctx);
    const notes = (await downloadCandidates(ctx)).unreadable ? ['Old downloads were not checked: the Downloads folder could not be read.'] : [];
    if (findings.cut) notes.push('The time budget ran out before every old download was looked at.');
    result = { findings, partial: notes.length > 0, notes };
  } catch (e) {
    result = { findings: [], partial: true, notes: [`Old downloads scan failed: ${e.message}`] };
  }
  if (ctx.log) for (const n of result.notes) ctx.log(n);
  return result;
}

async function scanDownloads(ctx) {
  return (await scanDownloadsDetailed(ctx)).findings;
}

module.exports = { scanDownloads, scanDownloadsDetailed, downloadCandidates, OLD_DAYS, EXTENSIONS };
