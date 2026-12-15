'use strict';
// Large files nobody has touched for a year (spec 7.2, "large old personal files") -> your-call findings.
// Read-only: it takes the big files from the shared walk (which never enters program or system folders, ruling
// L6/L7), then looks at each candidate's own times. A file is old when the newest of its modified and created
// times is a year back (L11); online-only placeholders are skipped (L8). A file already in another finding is
// left out: a copy in a duplicate group (kept or not, or the user could remove every copy) and an old
// installer in Downloads.
const { findingId } = require('../../findings');
const { cleanText } = require('../../text');
const { formatBytes } = require('../../report');
const { getTree } = require('./tree');
const { duplicateGroups } = require('./duplicates');
const { downloadCandidates } = require('./downloads');
const { DAY_MS, pathFor, nowMs, keyOf, inspectFile, makeGuard } = require('./common');

const DEFAULT_MIN_BYTES = 2 ** 30;
const OLD_DAYS = 365;

async function listLarge(ctx, minBytes, exclude) {
  const P = pathFor(ctx.platform);
  const platform = ctx.platform;
  const tree = await getTree(ctx, minBytes);
  const now = nowMs(ctx);

  const claimed = new Set();
  const claim = (p) => claimed.add(keyOf(p, platform));
  for (const p of exclude) if (typeof p === 'string') claim(p);
  for (const c of await downloadCandidates(ctx)) claim(c.path);
  for (const g of (await duplicateGroups(ctx, minBytes)).groups) for (const f of g.files) claim(f.path);

  const findings = [];
  for (const f of [...tree.files].sort((a, b) => b.size - a.size || (a.path < b.path ? -1 : 1))) {
    if (f.size < minBytes || claimed.has(keyOf(f.path, platform))) continue;
    if (now - f.mtimeMs < OLD_DAYS * DAY_MS) continue; // cheap test first: the listing's own time
    const info = await inspectFile(ctx, f.path);
    if (!info || info.size < minBytes) continue;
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
    if (tree.partial) out.partial = true;
    findings.push(out);
  }
  return findings;
}

// Never throws: a scan that fails part-way gives no findings and says so in the log.
async function scanLargeFiles(ctx, { minBytes = DEFAULT_MIN_BYTES, exclude = [] } = {}) {
  try {
    return await listLarge(ctx, minBytes, exclude);
  } catch (e) {
    if (ctx.log) ctx.log(`large file scan failed: ${e.message}`);
    return [];
  }
}

module.exports = { scanLargeFiles, DEFAULT_MIN_BYTES };
