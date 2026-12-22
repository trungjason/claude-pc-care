'use strict';
// Last-used estimate for an installed program (spec 7.3). Read-only: it lists a few OS records and
// reads file times, nothing more. An estimate is never proof of disuse, so every answer carries the
// source it came from and a confidence; "nothing found" is {at: null, source: 'none', confidence: 'low'}.
//   win32:  Prefetch file times (high), UserAssist (medium, only launches from the desktop, Start menu
//           or Explorer), executable access time (low);
//   darwin: Spotlight kMDItemLastUsedDate (high);
//   linux:  access time of the program's binary (low).
//   every platform: a program with an executable running right now is in use (source 'running').
// Rules that keep this from claiming "unused" wrongly:
//   - a fresh access time always protects a program; a stale one is evidence only where the mount or
//     volume is confirmed to update access times (noatime would otherwise make everything look old);
//   - a record dated in the future (clock skew) counts as "just used";
//   - generic exe names (setup, update, uninstall, launcher ...) never match by name, but a path inside
//     the program's own install folder always matches.
// Each OS-wide source is read once per scan (cached on the scan's ctx), not once per program, and
// answeredSources(ctx) says which of them actually answered, so reports never list a source that failed.
const nodeFs = require('fs');
const path = require('path');

const DAY_MS = 864e5;
const UNUSED_DAYS = 180;
const FILETIME_EPOCH_MS = 11644473600000; // 1601-01-01 to 1970-01-01
const RANK = { high: 3, medium: 2, low: 1 };
const NONE = () => ({ at: null, source: 'none', confidence: 'low' });
const SOURCE_ORDER = ['Prefetch', 'UserAssist', 'Spotlight', 'running processes', 'file access time'];

// Exe names that tell nothing about one program: installers, updaters, uninstallers, launchers.
const GENERIC_EXE = new Set([
  'setup', 'install', 'installer', 'update', 'updater', 'uninstall', 'uninstaller', 'launcher', 'helper', 'patcher',
  'bootstrapper', 'repair', 'config', 'settings', 'run', 'start', 'main', 'app', 'crashpad_handler', 'elevate', 'vc_redist',
]);

function isGenericExe(fileName) {
  const base = String(fileName).toLowerCase().replace(/\.exe$/, '');
  return GENERIC_EXE.has(base) || /^unins\d*$/.test(base) || /^uninstall/.test(base) || /^vc_redist/.test(base);
}

// ---------------------------------------------------------------- running tools

// Run a read-only tool. Never throws. { ok, absent, out, why }:
//   absent: the program is not installed (so "nothing to list" is a complete answer);
//   ok false and not absent: it ran and failed, timed out, was cut at the output cap, or threw.
async function runTool(ctx, cmd, args, { timeoutMs = 30000, anyExit = false, ...opts } = {}) {
  try {
    const r = await ctx.exec.run(cmd, args, { ...opts, timeoutMs });
    return judge(r, anyExit);
  } catch {
    return { ok: false, absent: false, out: '', why: 'threw' };
  }
}

async function runPs(ctx, script, timeoutMs = 45000, opts = {}) {
  try {
    const r = await ctx.exec.ps(script, { ...opts, timeoutMs });
    return judge(r, false);
  } catch {
    return { ok: false, absent: false, out: '', why: 'threw' };
  }
}

function judge(r, anyExit) {
  const fail = (why, absent = false) => ({ ok: false, absent, out: '', why, code: r && r.code, stderr: String((r && r.stderr) || '') });
  if (!r || typeof r !== 'object') return fail('no result');
  if (r.error === 'ENOENT') return fail('not installed', true);
  if (r.timedOut) return fail('timed out');
  if (r.truncated) return fail('output cut');
  const out = r.stdout;
  if (typeof out !== 'string') return fail('no output');
  // some tools (dpkg -S, rpm -qf) exit non-zero when one item is unknown but still print the rest
  if (r.code !== 0 && !(anyExit && out.trim().length > 0)) return fail(`exit ${r.code}`);
  return { ok: true, absent: false, out, why: '', code: r.code, stderr: String(r.stderr || '') };
}

// PowerShell 5.1 writes the OEM code page to a pipe: switch to UTF-8 first. One statement per line.
const PS_HEADER = ['[Console]::OutputEncoding = [System.Text.Encoding]::UTF8', "$ErrorActionPreference = 'SilentlyContinue'"];

// ConvertTo-Json gives a bare object for one item, nothing for none, and may be cut short.
// { ok: false } for no output, junk or cut-short JSON; never throws.
function parseJson(text) {
  const s = String(text || '').replace(/^\uFEFF/, '').trim();
  if (!s || s === 'null') return { ok: false };
  try {
    return { ok: true, value: JSON.parse(s) };
  } catch {
    return { ok: false };
  }
}

const envGet = (env, name) => {
  if (!env) return undefined;
  if (typeof env[name] === 'string' && env[name]) return env[name];
  const lower = name.toLowerCase();
  for (const k of Object.keys(env)) if (k.toLowerCase() === lower && typeof env[k] === 'string' && env[k]) return env[k];
  return undefined;
};

const nowMs = (ctx) => (ctx.now instanceof Date ? ctx.now.getTime() : Date.now());
const fsOf = (ctx) => ctx.fs || nodeFs;
const winLower = (p) => String(p).replace(/\//g, '\\').toLowerCase();
const exeBase = (p) => path.win32.basename(String(p).replace(/\//g, '\\'));
const posixBase = (p) => path.posix.basename(String(p));

// ---------------------------------------------------------------- per-scan state

const STATES = new WeakMap();

function stateOf(ctx) {
  let s = STATES.get(ctx);
  if (!s) {
    s = { memo: new Map(), exeCounts: new Map(), answered: new Set() };
    STATES.set(ctx, s);
  }
  return s;
}

// Memoise an async source for the whole scan (the promise, so concurrent callers share one read).
function once(ctx, key, fn) {
  const s = stateOf(ctx);
  if (!s.memo.has(key)) s.memo.set(key, Promise.resolve().then(fn).catch(() => null));
  return s.memo.get(key);
}

const answer = (ctx, label) => stateOf(ctx).answered.add(label);

// The sources that answered during this scan, in a fixed order (a failed source is never listed).
async function answeredSources(ctx) {
  const s = stateOf(ctx);
  await Promise.all([...s.memo.values()]);
  return SOURCE_ORDER.filter((l) => s.answered.has(l));
}

// listPrograms tells us how many programs list each exe name, so a name shared by several never matches.
function registerExecutables(ctx, programs) {
  const counts = new Map();
  for (const p of programs) {
    const names = new Set((p.executables || []).map((e) => exeBase(e).toLowerCase()));
    for (const n of names) counts.set(n, (counts.get(n) || 0) + 1);
  }
  stateOf(ctx).exeCounts = counts;
}

// ---------------------------------------------------------------- win32 sources

const USERASSIST_SCRIPT = [
  ...PS_HEADER,
  '$out = @()',
  "$root = 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist'",
  'foreach ($g in @(Get-ChildItem -Path $root)) { $item = Get-Item -Path ($g.PSPath + "\\Count"); if ($item) { foreach ($n in $item.GetValueNames()) { $v = $item.GetValue($n); if (($v -is [byte[]]) -and ($v.Length -ge 68)) { $out += [pscustomobject]@{ n = $n; t = [string][BitConverter]::ToInt64($v, 60) } } } } }',
  'ConvertTo-Json -InputObject @($out) -Compress',
].join('\n');

// Full paths of running processes (the image path only: no command lines, no owners).
const RUNNING_SCRIPT = [
  ...PS_HEADER,
  // a failed query prints an object with an error count instead of the list, never an empty list
  'try { $paths = @(Get-CimInstance -ClassName Win32_Process -ErrorAction Stop | Where-Object { $_.ExecutablePath } | ForEach-Object { $_.ExecutablePath }); ConvertTo-Json -InputObject @($paths) -Compress } catch { ConvertTo-Json -InputObject ([pscustomobject]@{ errors = 1 }) -Compress }',
].join('\n');

function rot13(s) {
  return String(s).replace(/[a-z]/gi, (c) => {
    const base = c <= 'Z' ? 65 : 97;
    return String.fromCharCode(((c.charCodeAt(0) - base + 13) % 26) + base);
  });
}

// Known-folder GUIDs that prefix UserAssist names -> the folder (from env, with the usual default).
function knownFolder(guid, ctx) {
  const env = ctx.env || {};
  const home = ctx.home;
  const sysroot = envGet(env, 'SystemRoot') || envGet(env, 'windir') || 'C:\\Windows';
  const pf = envGet(env, 'ProgramFiles') || 'C:\\Program Files';
  const pf64 = envGet(env, 'ProgramW6432') || pf;
  const pf86 = envGet(env, 'ProgramFiles(x86)') || 'C:\\Program Files (x86)';
  const j = (base, ...segs) => (base ? path.win32.join(base, ...segs) : null);
  const local = envGet(env, 'LOCALAPPDATA') || j(home, 'AppData', 'Local');
  const roaming = envGet(env, 'APPDATA') || j(home, 'AppData', 'Roaming');
  switch (guid.toUpperCase()) {
    case '1AC14E77-02E7-4E5D-B744-2EB1AE5198B7': return j(sysroot, 'System32');
    case 'D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27': return j(sysroot, 'SysWOW64');
    case 'F38BF404-1D43-42F2-9305-67DE0B28FC23': return sysroot;
    case '7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E': return pf86;
    case '6D809377-6AF0-444B-8957-A3773F02200E': return pf64;
    case '905E63B6-C1BF-494E-B29C-65B732D3D21A': return pf;
    case 'F1B32785-6FBA-4FCF-9D55-7B8E7F157091': return local;
    case '3EB685DB-65F9-4CF6-A03A-E3EF65729F3D': return roaming;
    case '62AB5D82-FDC1-4DC3-A9DD-070D1D495D97': return envGet(env, 'ProgramData') || 'C:\\ProgramData';
    case '374DE290-123F-4565-9164-39C4925E467B': return j(home, 'Downloads');
    case 'B4BFCC3A-DB2C-424C-B029-7FE99A87C641': return j(home, 'Desktop');
    case 'FDD39AD0-238F-46AF-ADB4-6C85480369C7': return j(home, 'Documents');
    case '5E6C858F-0E22-4760-9AFE-EA3317B67173': return home || null;
    default: return null;
  }
}

// One UserAssist value name -> { name, path } for an .exe entry, else null. `path` is null when the
// known-folder prefix is not one we can resolve (the entry then matches on its exe name only).
function decodeUserAssist(rawName, ctx = {}) {
  const decoded = rot13(rawName).replace(/\//g, '\\');
  if (!/\.exe$/i.test(decoded)) return null;
  const name = exeBase(decoded).toLowerCase();
  if (!name) return null;
  const guid = /^\{([0-9A-Fa-f-]{36})\}\\(.+)$/.exec(decoded);
  if (guid) {
    const base = knownFolder(guid[1], ctx);
    return { name, path: base ? path.win32.join(base, guid[2]) : null, decoded };
  }
  if (/^[A-Za-z]:\\/.test(decoded)) return { name, path: decoded, decoded };
  return { name, path: null, decoded };
}

// FILETIME (100 ns ticks since 1601, as a decimal string) -> ms since the Unix epoch; null for 0 or junk.
function filetimeToMs(t) {
  if (typeof t !== 'string' && typeof t !== 'number') return null;
  const s = String(t).trim();
  if (!/^\d{1,20}$/.test(s)) return null;
  const ticks = BigInt(s);
  if (ticks === 0n) return null;
  const ms = Number(ticks / 10000n) - FILETIME_EPOCH_MS;
  return Number.isFinite(ms) && ms > 0 ? ms : null;
}

// null when the query failed (the source did not answer); an empty list is a real answer.
async function readUserAssist(ctx) {
  const r = await runPs(ctx, USERASSIST_SCRIPT);
  const j = r.ok ? parseJson(r.out) : { ok: false };
  if (!j.ok || !Array.isArray(j.value)) return null;
  const entries = [];
  for (const e of j.value) {
    if (!e || typeof e.n !== 'string') continue;
    const d = decodeUserAssist(e.n, ctx);
    const ms = filetimeToMs(e.t);
    if (d && ms !== null) entries.push({ name: d.name, path: d.path, ms });
  }
  answer(ctx, 'UserAssist');
  return entries;
}

// Prefetch files are <EXE NAME UPPER-CASED, at most 29 characters>-<8 hex>.pf; their mtime is the last run.
function prefetchKey(exeName) {
  return String(exeName).toUpperCase().slice(0, 29);
}

async function readPrefetch(ctx) {
  const P = path.win32;
  const dir = P.join(envGet(ctx.env, 'SystemRoot') || envGet(ctx.env, 'windir') || 'C:\\Windows', 'Prefetch');
  const fs = fsOf(ctx);
  let names;
  try {
    names = await fs.promises.readdir(dir); // not readable (not admin, or prefetching is off): no source
  } catch {
    return null;
  }
  const out = new Map();
  for (const n of names) {
    const m = /^(.+)-[0-9A-F]{8}\.pf$/i.exec(n);
    if (!m) continue;
    try {
      const st = await fs.promises.lstat(P.join(dir, n));
      const key = m[1].toUpperCase();
      if (!out.has(key) || st.mtimeMs > out.get(key)) out.set(key, st.mtimeMs);
    } catch {
      // vanished or unreadable
    }
  }
  answer(ctx, 'Prefetch');
  return out;
}

// NTFS only updates access times when `fsutil behavior query disablelastaccess` says so (0 or 2 = enabled).
// true only when confirmed on; false for off, unknown or a failed query.
async function lastAccessEnabled(ctx) {
  const r = await runTool(ctx, 'fsutil', ['behavior', 'query', 'disablelastaccess'], { timeoutMs: 15000 });
  const m = r.ok ? /=\s*(\d+)/.exec(r.out) : null;
  const on = !!m && (m[1] === '0' || m[1] === '2');
  if (on) answer(ctx, 'file access time');
  return on;
}

async function readRunningWin(ctx) {
  const r = await runPs(ctx, RUNNING_SCRIPT);
  const j = r.ok ? parseJson(r.out) : { ok: false };
  if (!j.ok || !Array.isArray(j.value)) return null;
  const paths = j.value.filter((x) => typeof x === 'string' && x);
  if (paths.length === 0) return null; // Windows always has processes running: an empty list is a failed query
  answer(ctx, 'running processes');
  return paths;
}

// Full paths of everything running right now (the one shared query, also used by the program list for matching),
// or null when the query failed.
function runningPaths(ctx) {
  const read = { win32: readRunningWin, darwin: readRunningDarwin, linux: readRunningLinux }[ctx.platform];
  return read ? once(ctx, 'running', () => read(ctx)) : Promise.resolve(null);
}

// Is any program executable running? Full path equal to one of its own or inside its folder, else a
// non-generic exe name (a portable copy elsewhere is still the program running).
function runningHit(program, running, win) {
  const lc = (s) => (win ? winLower(s) : String(s));
  const sep = win ? '\\' : '/';
  const base = win ? exeBase : posixBase;
  const exes = (program.executables || []).filter((e) => typeof e === 'string' && e);
  const fulls = new Set(exes.map(lc));
  const names = new Set(exes.map((e) => base(e).toLowerCase()).filter((n) => !isGenericExe(n)));
  const dir = program.installDir ? lc(program.installDir).replace(/[\\/]+$/, '') : '';
  for (const p of running) {
    const k = lc(p);
    if (fulls.has(k) || (dir && k.startsWith(dir + sep))) return true;
    if (names.has(base(p).toLowerCase())) return true;
  }
  return false;
}

async function winLastUsed(program, ctx) {
  const state = stateOf(ctx);
  const exes = (program.executables || []).filter((e) => typeof e === 'string' && e);
  const fullList = exes.filter((e) => /^[A-Za-z]:[\\/]/.test(e));
  const fulls = new Set(fullList.map(winLower));
  const names = new Set(exes.map((e) => exeBase(e).toLowerCase()).filter((n) => !isGenericExe(n)));
  const dir = program.installDir ? winLower(program.installDir).replace(/\\+$/, '') : '';
  // A name shared by several programs is never a match by name alone.
  const nameOnly = new Set([...names].filter((n) => !((state.exeCounts.get(n) || 0) > 1)));
  const cands = [];

  const running = await once(ctx, 'running', () => readRunningWin(ctx));
  if (running && runningHit(program, running, true)) cands.push({ ms: nowMs(ctx), source: 'running', confidence: 'high' });

  const prefetch = await once(ctx, 'prefetch', () => readPrefetch(ctx));
  if (prefetch) {
    for (const n of nameOnly) {
      const ms = prefetch.get(prefetchKey(n));
      if (ms) cands.push({ ms, source: 'prefetch', confidence: 'high' });
    }
  }

  const ua = await once(ctx, 'userassist', () => readUserAssist(ctx));
  for (const e of ua || []) {
    const hit = e.path
      ? fulls.has(winLower(e.path)) || (dir && winLower(e.path).startsWith(`${dir}\\`)) // inside its own folder: always
      : nameOnly.has(e.name) && !isGenericExe(e.name);
    // byPath: the record names a full path of this program (or inside its folder), not just an exe name
    if (hit) cands.push({ ms: e.ms, source: 'userassist', confidence: 'medium', byPath: !!e.path });
  }

  if (fullList.length > 0) {
    const enabled = await once(ctx, 'lastaccess', () => lastAccessEnabled(ctx));
    const fs = fsOf(ctx);
    for (const f of fullList) {
      try {
        const st = await (fs.promises.stat || fs.promises.lstat)(f);
        // fresh always protects; stale is evidence only where updates are confirmed on
        if (st.atimeMs > 0 && (enabled || nowMs(ctx) - st.atimeMs < UNUSED_DAYS * DAY_MS)) cands.push({ ms: st.atimeMs, source: 'file-access-time', confidence: 'low' });
      } catch {
        // gone or unreadable
      }
    }
  }
  return cands;
}

// ---------------------------------------------------------------- darwin and linux

// mdls prints "2025-05-11 12:00:00 +0000", or "(null)" for a program never opened.
function parseMdlsDate(text) {
  const m = /^(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2}) ([+-])(\d{2})(\d{2})\s*$/.exec(String(text || '').trim());
  if (!m) return null;
  const ms = Date.parse(`${m[1]}T${m[2]}${m[3]}${m[4]}:${m[5]}`);
  return Number.isFinite(ms) ? ms : null;
}

async function readRunningDarwin(ctx) {
  const r = await runTool(ctx, 'ps', ['-axo', 'comm='], { timeoutMs: 15000 });
  if (!r.ok) return null;
  answer(ctx, 'running processes');
  return r.out.split(/\r?\n/).map((l) => l.trim()).filter((l) => l.startsWith('/'));
}

// /proc/<pid>/exe links; processes of other users may not be readable, which is fine.
async function readRunningLinux(ctx) {
  const fs = fsOf(ctx);
  if (typeof fs.promises.readlink !== 'function') return null;
  let pids;
  try {
    pids = (await fs.promises.readdir('/proc')).filter((n) => /^\d+$/.test(n));
  } catch {
    return null;
  }
  const out = [];
  for (const pid of pids) {
    try {
      out.push((await fs.promises.readlink(`/proc/${pid}/exe`)).replace(/ \(deleted\)$/, ''));
    } catch {
      // not ours to read, or already gone
    }
  }
  answer(ctx, 'running processes');
  return out;
}

async function darwinLastUsed(program, ctx) {
  const cands = [];
  const running = await once(ctx, 'running', () => readRunningDarwin(ctx));
  if (running && runningHit(program, running, false)) cands.push({ ms: nowMs(ctx), source: 'running', confidence: 'high' });
  if (program.installDir && /\.app$/i.test(program.installDir)) {
    const r = await runTool(ctx, 'mdls', ['-name', 'kMDItemLastUsedDate', '-raw', program.installDir], { timeoutMs: 15000 });
    if (r.ok) {
      answer(ctx, 'Spotlight');
      const ms = parseMdlsDate(r.out);
      if (ms !== null) cands.push({ ms, source: 'spotlight', confidence: 'high' });
    }
  }
  return cands;
}

// /proc/mounts -> [{ mountPoint, updatesAtime }], or null when it cannot be read.
async function readMounts(ctx) {
  const fs = fsOf(ctx);
  if (typeof fs.promises.readFile !== 'function') return null;
  let text;
  try {
    text = await fs.promises.readFile('/proc/mounts', 'utf8');
  } catch {
    return null;
  }
  const mounts = [];
  for (const line of String(text).split('\n')) {
    const f = line.trim().split(/\s+/);
    if (f.length < 4) continue;
    const mountPoint = f[1].replace(/\\([0-7]{3})/g, (m, o) => String.fromCharCode(parseInt(o, 8)));
    mounts.push({ mountPoint, updatesAtime: !f[3].split(',').includes('noatime') });
  }
  if (mounts.length > 0) answer(ctx, 'file access time');
  return mounts.length > 0 ? mounts : null;
}

function updatesAtime(mounts, file) {
  if (!mounts) return false;
  let best = null;
  for (const m of mounts) {
    const mp = m.mountPoint.replace(/\/+$/, '');
    if ((file === mp || file.startsWith(`${mp}/`) || mp === '') && (!best || mp.length > best.mp.length)) best = { mp, m };
  }
  return !!best && best.m.updatesAtime;
}

// Access time of the program's binaries. A fresh value always protects; an old one means "unused"
// only on a mount that updates it (relatime refreshes it at most once a day; noatime never does).
async function linuxLastUsed(program, ctx) {
  const fs = fsOf(ctx);
  const cands = [];
  const running = await once(ctx, 'running', () => readRunningLinux(ctx));
  if (running && runningHit(program, running, false)) cands.push({ ms: nowMs(ctx), source: 'running', confidence: 'high' });
  const files = (program.executables || []).filter((e) => typeof e === 'string' && e.startsWith('/'));
  if (files.length === 0) return cands;
  const mounts = await once(ctx, 'mounts', () => readMounts(ctx));
  for (const f of files) {
    try {
      const st = await (fs.promises.stat || fs.promises.lstat)(f);
      if (st.atimeMs > 0 && (nowMs(ctx) - st.atimeMs < UNUSED_DAYS * DAY_MS || updatesAtime(mounts, f))) cands.push({ ms: st.atimeMs, source: 'file-access-time', confidence: 'low' });
    } catch {
      // gone or unreadable
    }
  }
  return cands;
}

// ---------------------------------------------------------------- lastUsed

async function lastUsed(program, ctx) {
  try {
    const gather = { win32: winLastUsed, darwin: darwinLastUsed, linux: linuxLastUsed }[ctx.platform];
    if (!gather) return NONE();
    const now = nowMs(ctx);
    // a time in the future is clock skew: the program was used "just now", not "never"
    const cands = (await gather(program, ctx)).filter((c) => Number.isFinite(c.ms) && c.ms > 0).map((c) => ({ ...c, ms: Math.min(c.ms, now) }));
    if (cands.length === 0) return NONE();
    cands.sort((a, b) => b.ms - a.ms || RANK[b.confidence] - RANK[a.confidence]);
    const best = cands[0];
    return { at: new Date(best.ms), source: best.source, confidence: best.confidence, ...(best.byPath ? { byPath: true } : {}) };
  } catch (e) {
    if (ctx.log) ctx.log(`last-used lookup failed for ${program && program.name}: ${e.message}`);
    return NONE();
  }
}

module.exports = {
  lastUsed,
  answeredSources,
  registerExecutables,
  isGenericExe,
  decodeUserAssist,
  filetimeToMs,
  parseMdlsDate,
  parseJson,
  runTool,
  runPs,
  runningPaths,
  envGet,
  PS_HEADER,
  DAY_MS,
  UNUSED_DAYS,
  USERASSIST_SCRIPT,
  RUNNING_SCRIPT,
};
