'use strict';
// Docker images and build cache (spec 7.2, "old Docker images") -> check-first findings that run Docker's own
// cleaner. Read-only: `docker system df` only reports. Docker missing, its daemon stopped, a timeout or junk
// output all give no findings (never an error). Ruling L12:
//   - `docker image prune -a` also removes images built locally that exist nowhere else: the reasons say so;
//   - the build cache is its own finding (`docker builder prune`);
//   - on Windows and macOS, Docker Desktop keeps everything in one virtual disk file that usually does not
//     shrink, so the finding claims 0 bytes and gives Docker's estimate in the reasons; on Linux the
//     reclaimable size is real.
const { findingId } = require('../../findings');
const { cleanText, hasUnsafeChars } = require('../../text');
const { runTool } = require('./lastused');
const { systemDrive } = require('./caches');

const TIMEOUT_MS = 10 * 60 * 1000;
const UNITS = { b: 1, kb: 1e3, mb: 1e6, gb: 1e9, tb: 1e12, kib: 1024, mib: 1024 ** 2, gib: 1024 ** 3, tib: 1024 ** 4 };

// "1.234GB (45%)", "0B", "12.5kB" -> bytes, or null when it is not a size.
function parseSize(text) {
  const m = /^\s*([\d.]+)\s*([A-Za-z]+)/.exec(String(text || ''));
  if (!m) return null;
  const unit = UNITS[m[2].toLowerCase()];
  const n = Number(m[1]);
  return unit && Number.isFinite(n) ? Math.round(n * unit) : null;
}

// One JSON object per line: { Type: 'Images', Reclaimable: '1.2GB (45%)', ... }.
function parseDf(out) {
  const rows = new Map();
  for (const line of String(out || '').split(/\r?\n/)) {
    const s = line.trim();
    if (!s) continue;
    let row;
    try {
      row = JSON.parse(s);
    } catch {
      return null; // junk anywhere: trust none of it
    }
    if (!row || typeof row !== 'object' || typeof row.Type !== 'string') return null;
    rows.set(row.Type, row);
  }
  return rows;
}

async function dataRoot(ctx) {
  if (ctx.platform === 'linux') {
    const r = await runTool(ctx, 'docker', ['info', '--format', '{{.DockerRootDir}}'], { timeoutMs: 30000 });
    const dir = r.ok ? r.out.trim() : '';
    if (dir.startsWith('/') && !hasUnsafeChars(dir) && dir.length < 1024) return dir;
    return '/';
  }
  return ctx.platform === 'win32' ? `${systemDrive(ctx)}:\\` : '/';
}

async function scanDocker(ctx) {
  try {
    const r = await runTool(ctx, 'docker', ['system', 'df', '--format', '{{json .}}'], { timeoutMs: 60000 });
    if (!r.ok) return [];
    const rows = parseDf(r.out);
    if (!rows) return [];
    const desktop = ctx.platform !== 'linux';
    const location = await dataRoot(ctx);
    const findings = [];
    const make = ({ key, row, title, command, why }) => {
      const reclaim = parseSize(row && row.Reclaimable);
      if (!reclaim || reclaim <= 0) return;
      const shown = cleanText(String(row.Reclaimable).split('(')[0]);
      const reasons = [`Docker reports about ${shown} reclaimable. ${why}`];
      if (desktop) reasons.push(`On Docker Desktop everything lives in one virtual disk file that usually does not shrink after pruning, so little or no space comes back on this drive until that file is compacted. ${shown} is Docker's own estimate inside it, not space this drive gets back.`);
      reasons.push(`Cleaned by Docker itself (${command.join(' ')}); this cannot be undone.`);
      findings.push({
        id: findingId('docker', key),
        skill: 'disk-cleanup',
        kind: 'docker',
        category: 'docker',
        title: `${title} (Docker reports ~${shown} reclaimable)`,
        paths: [],
        sizeBytes: desktop ? 0 : reclaim,
        tier: 'check',
        reasons,
        actions: [{ type: 'native-clean', reversible: false, command, timeoutMs: TIMEOUT_MS }],
        evidence: { location, reclaimable: shown },
      });
    };
    make({
      key: 'images',
      row: rows.get('Images'),
      title: 'Docker images not used by any container',
      command: ['docker', 'image', 'prune', '-a', '-f'],
      why: 'Removes every image no container uses, including images you built yourself that exist nowhere else: they would have to be built again, and are lost if the Dockerfile or its sources are gone. Images used by a stopped container stay until that container is removed.',
    });
    make({
      key: 'build-cache',
      row: rows.get('Build Cache'),
      title: 'Docker build cache',
      command: ['docker', 'builder', 'prune', '-f'],
      why: 'Removes cached build steps that are not in use; the next build of an image starts those steps again and takes longer.',
    });
    return findings;
  } catch (e) {
    if (ctx.log) ctx.log(`docker scan failed: ${e.message}`);
    return [];
  }
}

module.exports = { scanDocker, parseSize, parseDf };
