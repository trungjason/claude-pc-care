'use strict';
// System-owned space that pc-care only explains (tier "hands off", spec 7.2): hibernation file,
// page and swap files, WinSxS, System Restore, local Time Machine snapshots, the Linux swap file.
// Every finding has actions: [] and a reason naming the safe setting that shrinks it. Measuring uses
// lstat and the OS's own read-only reports; a failed, timed-out or missing tool never throws and
// never invents a size.
const nodeFs = require('fs');
const path = require('path');
const { findingId } = require('../../findings');
const { splitPattern, systemDrive } = require('./caches');
const { scopeOf } = require('./common');

const TOOL_TIMEOUT_MS = 60 * 1000;
const DISM_TIMEOUT_MS = 10 * 60 * 1000;
const UNITS = { b: 1, byte: 1, bytes: 1, kb: 2 ** 10, mb: 2 ** 20, gb: 2 ** 30, tb: 2 ** 40 };

// The hands-off wording. skills/disk-cleanup/reference/tiers.md (Task 14) copies it; keep them in step.
// reasons[0] is the line the report shows beside the size: the safe setting.
const HANDS_OFF = {
  hiberfil: {
    title: 'hiberfil.sys (hibernation file)',
    reasons: [
      'Only if you never hibernate: powercfg /hibernate off (as administrator) removes it and frees the space; powercfg /hibernate on brings it back. Fast Startup needs it.',
      'Windows saves memory here for hibernation and Fast Startup. pc-care never changes it.',
    ],
  },
  pagefile: {
    title: 'pagefile.sys (virtual memory)',
    reasons: [
      'Leave it to Windows: System Properties > Advanced > Performance Settings > Advanced > Virtual memory, keep "Automatically manage paging file size for all drives". Removing it can make programs crash.',
      'Windows uses it as extra memory when RAM runs short. pc-care never changes it.',
    ],
  },
  swapfile: {
    title: 'swapfile.sys (app swap file)',
    reasons: [
      'Managed together with the page file by the same Virtual memory setting; Windows shrinks or removes it by itself when it is no longer needed.',
      'Used by Microsoft Store apps. pc-care never changes it.',
    ],
  },
  winsxs: {
    title: 'WinSxS (Windows component store)',
    reasons: [
      'The safe way to shrink it is Windows Update cleanup (Dism /Online /Cleanup-Image /StartComponentCleanup) or Settings > System > Storage > Temporary files. Never delete files in it by hand.',
      'Holds system files and update history. Most of it is shared with Windows, so the folder size seen in Explorer overstates what it really uses. pc-care never changes it directly.',
    ],
  },
  restore: {
    title: 'System Restore points',
    reasons: [
      'To limit it: System Properties > System Protection > Configure, then lower Max Usage. Deleting every restore point removes your way back from a bad update or driver.',
      'Restore points (shadow copies) let Windows undo system changes. pc-care never changes them.',
    ],
  },
  timeMachine: {
    title: 'Local Time Machine snapshots',
    reasons: [
      'macOS removes them by itself when it needs the space. To remove them now: tmutil deletelocalsnapshots <date> for each snapshot date, or turn off automatic Time Machine backups.',
      'Snapshots keep recent versions of your files on this disk between backups. macOS does not report how much space they use. pc-care never changes them.',
    ],
  },
  linuxSwap: {
    title: 'Swap file',
    reasons: [
      'To shrink or remove it: sudo swapoff <file>, resize or delete the file, then update /etc/fstab. With too little swap, programs can be killed when RAM runs out.',
      'Swap holds memory pages when RAM is full, and the hibernation image. pc-care never changes it.',
    ],
  },
};

function finding(key, wording, { paths, sizeBytes, extraReasons = [], evidence }) {
  return {
    id: findingId('system', key),
    skill: 'disk-cleanup',
    kind: 'system',
    category: 'system file',
    title: wording.title,
    paths,
    sizeBytes,
    tier: 'handsoff',
    reasons: [...wording.reasons, ...extraReasons],
    actions: [],
    ...(evidence ? { evidence } : {}),
  };
}

// { state: 'ok', size } | { state: 'absent' } | { state: 'unreadable' } by lstat only.
async function statFile(file, ctx) {
  const fs = ctx.fs || nodeFs;
  try {
    const st = await fs.promises.lstat(file);
    return { state: 'ok', size: Number.isFinite(st.size) ? st.size : 0, isDir: st.isDirectory() };
  } catch (e) {
    return e && (e.code === 'ENOENT' || e.code === 'ENOTDIR') ? { state: 'absent' } : { state: 'unreadable' };
  }
}

async function fileFinding(key, wording, file, ctx) {
  const s = await statFile(file, ctx);
  if (s.state === 'absent') return null;
  return finding(key, wording, {
    paths: [file],
    sizeBytes: s.state === 'ok' ? s.size : 0,
    extraReasons: s.state === 'ok' ? [] : ['The size could not be read (access was denied).'],
  });
}

// Run a tool; any failure (throw, timeout, non-zero exit, missing) is null. A tool that is there and failed is also
// said in the scan's notes (`what` was not measured); a missing one is not a failure.
async function runTool(fn, out, what) {
  let r;
  try {
    r = await fn();
    if (r && !r.timedOut && !r.error && r.code === 0) return String(r.stdout || '');
  } catch {
    r = null;
  }
  if (!(r && r.error === 'ENOENT')) {
    out.notes.push(`${what} was not checked: the query failed or did not answer in time.`);
    out.partial = true;
  }
  return null;
}

// "7,35 GB" and "7.35 GB" are both 7.35; "1,024.5" and "1.024,5" are 1024.5.
function toNumber(raw) {
  let t = raw.replace(/[\s  ]/g, '');
  const lastComma = t.lastIndexOf(',');
  const lastDot = t.lastIndexOf('.');
  if (lastComma >= 0 && lastDot >= 0) {
    const dec = Math.max(lastComma, lastDot);
    t = `${t.slice(0, dec).replace(/[.,]/g, '')}.${t.slice(dec + 1)}`;
  } else if (lastComma >= 0) {
    t = /^\d{1,3}(,\d{3})+$/.test(t) ? t.replace(/,/g, '') : t.replace(',', '.');
  } else if ((t.match(/\./g) || []).length > 1) {
    t = t.replace(/\./g, '');
  }
  return Number(t);
}

// Every "<label> : <number> <unit>" line, as bytes, in order. Labels are never read: tools print
// them in the user's language, but their order and the unit are stable.
function sizesIn(text) {
  const out = [];
  for (const line of String(text).split(/\r?\n/)) {
    const m = /[:：]\s*(\d[\d.,\s  ]*?)\s*(bytes?|KB|MB|GB|TB|B)\b/i.exec(line);
    if (!m) continue;
    const n = toNumber(m[1]);
    if (Number.isFinite(n)) out.push(Math.round(n * UNITS[m[2].toLowerCase()]));
  }
  return out;
}

// Dism /AnalyzeComponentStore: Explorer-reported size first, actual size second.
function actualStoreSize(text) {
  const sizes = sizesIn(text);
  return sizes.length >= 2 ? sizes[1] : sizes.length === 1 ? sizes[0] : null;
}

// vssadmin list shadowstorage: one blank-line separated block per volume, "used" size first in each.
function shadowStorageUsed(text) {
  let total = 0;
  for (const block of String(text).split(/\r?\n\s*\r?\n/)) {
    const sizes = sizesIn(block);
    if (sizes.length > 0) total += sizes[0];
  }
  return total;
}

async function windows(ctx, out) {
  const P = path.win32;
  const { holds } = scopeOf(ctx); // nothing outside the scope is measured, or named as needing an administrator
  const root = `${systemDrive(ctx)}:\\`;
  for (const [key, name] of [['hiberfil', 'hiberfil.sys'], ['pagefile', 'pagefile.sys'], ['swapfile', 'swapfile.sys']]) {
    const f = holds(P.join(root, name)) && await fileFinding(key, HANDS_OFF[key], P.join(root, name), ctx);
    if (f) out.findings.push(f);
  }

  const sp = splitPattern('%SystemRoot%/WinSxS', ctx);
  const sxs = sp ? P.join(sp.base, ...sp.segments) : null;
  if (sxs && holds(sxs) && (await statFile(sxs, ctx)).state !== 'absent') {
    let size = null;
    if (ctx.isAdmin) {
      const text = await runTool(() => ctx.exec.ps('Dism /Online /Cleanup-Image /AnalyzeComponentStore', { timeoutMs: DISM_TIMEOUT_MS }), out, 'The size of the WinSxS component store');
      size = text === null ? null : actualStoreSize(text);
    } else {
      out.needsAdmin.push('WinSxS component store size');
    }
    out.findings.push(finding('winsxs', HANDS_OFF.winsxs, {
      paths: [sxs],
      sizeBytes: size === null ? 0 : size,
      extraReasons: size !== null ? [] : [ctx.isAdmin ? 'The size could not be read: it is not available from Dism here.' : 'The real size needs an administrator scan (Dism /Online /Cleanup-Image /AnalyzeComponentStore).'],
    }));
  }

  if (!holds(root)) return;
  if (ctx.isAdmin) {
    const text = await runTool(() => ctx.exec.run('vssadmin', ['list', 'shadowstorage'], { timeoutMs: TOOL_TIMEOUT_MS }), out, 'System Restore storage');
    const used = text === null ? 0 : shadowStorageUsed(text);
    if (used > 0) out.findings.push(finding('restore', HANDS_OFF.restore, { paths: [], sizeBytes: used, evidence: { source: 'vssadmin list shadowstorage', location: `${systemDrive(ctx)}:\\` } }));
  } else {
    out.needsAdmin.push('System Restore storage size');
  }
}

async function macos(ctx, out) {
  if (!scopeOf(ctx).holds('/')) return;
  const text = await runTool(() => ctx.exec.run('tmutil', ['listlocalsnapshots', '/'], { timeoutMs: TOOL_TIMEOUT_MS }), out, 'The list of local Time Machine snapshots');
  if (text === null) return;
  const dates = [];
  for (const line of text.split(/\r?\n/)) {
    const m = /^com\.apple\.TimeMachine\.(.+?)(?:\.local)?$/.exec(line.trim());
    if (m) dates.push(m[1]);
  }
  if (dates.length === 0) return;
  const wording = { ...HANDS_OFF.timeMachine, title: `${HANDS_OFF.timeMachine.title} (${dates.length})` };
  out.findings.push(finding('time-machine', wording, {
    paths: [],
    sizeBytes: 0,
    extraReasons: [`Snapshot dates: ${dates.slice(0, 10).join(', ')}${dates.length > 10 ? ', ...' : ''}`],
    evidence: { source: 'tmutil listlocalsnapshots /', location: '/' },
  }));
}

async function linux(ctx, out) {
  const { holds } = scopeOf(ctx);
  for (const file of ['/swapfile', '/swap.img'].filter(holds)) {
    const f = await fileFinding(`linux-swap:${file}`, { ...HANDS_OFF.linuxSwap, title: `Swap file ${file}` }, file, ctx);
    if (f) out.findings.push(f);
  }
}

// -> { findings, needsAdmin, partial, notes }. Never throws.
async function scanSystem(ctx) {
  const out = { findings: [], needsAdmin: [], partial: false, notes: [] };
  const run = ctx.platform === 'win32' ? windows : ctx.platform === 'darwin' ? macos : ctx.platform === 'linux' ? linux : null;
  if (!run) return out;
  try {
    await run(ctx, out);
  } catch (e) {
    out.partial = true;
    out.notes.push(`System files scan failed: ${e.message}`);
    if (ctx.log) ctx.log(`system scan stopped early: ${e.message}`);
  }
  return out;
}

module.exports = { scanSystem, HANDS_OFF };
