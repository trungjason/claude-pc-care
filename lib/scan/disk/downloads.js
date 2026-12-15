'use strict';
// Old installers and archives in ~/Downloads (spec 7.2) -> check-first findings, one per file.
// Read-only: it lists the top of the Downloads folder and reads file sizes and times. A file is old when the
// newest of its modified and created times is more than 90 days back (a download can carry the server's old
// modified date, ruling L11); online-only placeholders are skipped (ruling L8).
const { findingId } = require('../../findings');
const { cleanText } = require('../../text');
const { DAY_MS, pathFor, fsOf, nowMs, usableHome, inspectFile, makeGuard } = require('./common');

const OLD_DAYS = 90;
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
  let names;
  try {
    names = await fsOf(ctx).promises.readdir(dir);
  } catch {
    return []; // no Downloads folder, or not readable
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
  for (const c of await downloadCandidates(ctx)) {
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
    });
  }
  return findings;
}

// Never throws: a scan that fails part-way gives no findings and says so in the log.
async function scanDownloads(ctx) {
  try {
    return await listOld(ctx);
  } catch (e) {
    if (ctx.log) ctx.log(`downloads scan failed: ${e.message}`);
    return [];
  }
}

module.exports = { scanDownloads, downloadCandidates, OLD_DAYS, EXTENSIONS };
