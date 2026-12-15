'use strict';
// Last-used estimate for an installed program (spec 7.3). Read-only: it lists a few OS records and
// reads file times, nothing more. An estimate is never proof of disuse, so every answer carries the
// source it came from and a confidence; "nothing found" is {at: null, source: 'none', confidence: 'low'}.
//   win32:  Prefetch file times (high), UserAssist (medium), executable access time (low, only when
//           NTFS last-access updates are on);
//   darwin: Spotlight kMDItemLastUsedDate (high);
//   linux:  access time of the program's binary (low).
// Each OS-wide source is read once per scan (cached on the scan's ctx), not once per program.
const nodeFs = require('fs');
const path = require('path');

const DAY_MS = 864e5;
const FILETIME_EPOCH_MS = 11644473600000; // 1601-01-01 to 1970-01-01
const RANK = { high: 3, medium: 2, low: 1 };
const NONE = () => ({ at: null, source: 'none', confidence: 'low' });

// Exe names that tell nothing about one program: installers, updaters, uninstallers, launchers.
const GENERIC_EXE = new Set([
  'setup', 'install', 'installer', 'update', 'updater', 'uninstall', 'uninstaller', 'launcher', 'helper', 'patcher',
  'bootstrapper', 'repair', 'config', 'settings', 'run', 'start', 'main', 'app', 'crashpad_handler', 'elevate', 'vc_redist',
]);

function isGenericExe(fileName) {
  const base = String(fileName).toLowerCase().replace(/\.exe$/, '');
  return GENERIC_EXE.has(base) || /^unins\d*$/.test(base) || /^uninstall/.test(base) || /^vc_redist/.test(base);
}

// ---------------------------------------------------------------- small shared helpers

// Run a read-only tool. Never throws: a missing tool, a timeout, a non-zero exit or junk all give null.
async function safeRun(ctx, cmd, args, { timeoutMs = 30000, anyExit = false } = {}) {
  try {
    const r = await ctx.exec.run(cmd, args, { timeoutMs });
    if (!r || r.timedOut || (!anyExit && r.code !== 0)) return null;
    return typeof r.stdout === 'string' ? r.stdout : null;
  } catch {
    return null;
  }
}

async function safePs(ctx, script, timeoutMs = 45000) {
  try {
    const r = await ctx.exec.ps(script, { timeoutMs });
    if (!r || r.timedOut || r.code !== 0) return null;
    return typeof r.stdout === 'string' ? r.stdout : null;
  } catch {
    return null;
  }
}

// PowerShell 5.1 writes the OEM code page to a pipe: switch to UTF-8 first. One statement per line.
const PS_HEADER = ['[Console]::OutputEncoding = [System.Text.Encoding]::UTF8', "$ErrorActionPreference = 'SilentlyContinue'"];

// ConvertTo-Json gives a bare object for one item, nothing for none, and may be cut short.
// Returns an array, or null when the text is not usable JSON.
function parseJsonRows(text) {
  const s = String(text || '').replace(/^\uFEFF/, '').trim();
  if (!s || s === 'null') return [];
  try {
    const v = JSON.parse(s);
    if (Array.isArray(v)) return v.filter((x) => x && typeof x === 'object');
    return v && typeof v === 'object' ? [v] : [];
  } catch {
    return null;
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

// ---------------------------------------------------------------- per-scan state

const STATES = new WeakMap();

function stateOf(ctx) {
  let s = STATES.get(ctx);
  if (!s) {
    s = { memo: new Map(), exeCounts: new Map() };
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

async function readUserAssist(ctx) {
  const out = await safePs(ctx, USERASSIST_SCRIPT);
  const rows = parseJsonRows(out);
  if (!rows) return [];
  const entries = [];
  for (const r of rows) {
    if (typeof r.n !== 'string') continue;
    const d = decodeUserAssist(r.n, ctx);
    const ms = filetimeToMs(r.t);
    if (d && ms !== null) entries.push({ name: d.name, path: d.path, ms });
  }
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
    return new Map();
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
  return out;
}

// NTFS only updates access times when `fsutil behavior query disablelastaccess` says so (0 or 2 = enabled).
async function lastAccessEnabled(ctx) {
  const out = await safeRun(ctx, 'fsutil', ['behavior', 'query', 'disablelastaccess'], { timeoutMs: 15000 });
  const m = /=\s*(\d+)/.exec(out || '');
  return !!m && (m[1] === '0' || m[1] === '2');
}

async function winLastUsed(program, ctx) {
  const state = stateOf(ctx);
  const exes = (program.executables || []).filter((e) => typeof e === 'string' && e);
  const fulls = new Set(exes.filter((e) => /^[A-Za-z]:[\\/]/.test(e)).map(winLower));
  const names = new Set(exes.map((e) => exeBase(e).toLowerCase()).filter((n) => !isGenericExe(n)));
  const dir = program.installDir ? winLower(program.installDir).replace(/\\+$/, '') : '';
  // A name shared by several programs (or generic) is never a match on its own.
  const nameOnly = new Set([...names].filter((n) => !((state.exeCounts.get(n) || 0) > 1)));
  const cands = [];

  const prefetch = await once(ctx, 'prefetch', () => readPrefetch(ctx));
  if (prefetch) {
    for (const n of nameOnly) {
      const ms = prefetch.get(prefetchKey(n));
      if (ms) cands.push({ ms, source: 'prefetch', confidence: 'high' });
    }
  }

  const ua = await once(ctx, 'userassist', () => readUserAssist(ctx));
  for (const e of ua || []) {
    if (isGenericExe(e.name)) continue;
    const hit = e.path
      ? fulls.has(winLower(e.path)) || (dir && winLower(e.path).startsWith(`${dir}\\`))
      : nameOnly.has(e.name);
    if (hit) cands.push({ ms: e.ms, source: 'userassist', confidence: 'medium' });
  }

  if (fulls.size > 0 && await once(ctx, 'lastaccess', () => lastAccessEnabled(ctx))) {
    const fs = fsOf(ctx);
    for (const f of exes.filter((e) => /^[A-Za-z]:[\\/]/.test(e))) {
      try {
        const st = await (fs.promises.stat || fs.promises.lstat)(f);
        if (st.atimeMs > 0) cands.push({ ms: st.atimeMs, source: 'file-access-time', confidence: 'low' });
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

async function darwinLastUsed(program, ctx) {
  if (!program.installDir || !/\.app$/i.test(program.installDir)) return [];
  const out = await safeRun(ctx, 'mdls', ['-name', 'kMDItemLastUsedDate', '-raw', program.installDir], { timeoutMs: 15000 });
  const ms = parseMdlsDate(out);
  return ms === null ? [] : [{ ms, source: 'spotlight', confidence: 'high' }];
}

// Access time of the program's binaries. With relatime it is refreshed at most once a day, so it is a
// rough sign of use at best (low confidence); on a noatime mount it can only look too old.
async function linuxLastUsed(program, ctx) {
  const fs = fsOf(ctx);
  const cands = [];
  for (const f of (program.executables || []).filter((e) => typeof e === 'string' && e.startsWith('/'))) {
    try {
      const st = await (fs.promises.stat || fs.promises.lstat)(f);
      if (st.atimeMs > 0) cands.push({ ms: st.atimeMs, source: 'file-access-time', confidence: 'low' });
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
    const limit = nowMs(ctx) + DAY_MS; // a time in the future is a clock quirk, not a use
    const cands = (await gather(program, ctx)).filter((c) => Number.isFinite(c.ms) && c.ms > 0 && c.ms <= limit);
    if (cands.length === 0) return NONE();
    cands.sort((a, b) => b.ms - a.ms || RANK[b.confidence] - RANK[a.confidence]);
    const best = cands[0];
    return { at: new Date(best.ms), source: best.source, confidence: best.confidence };
  } catch (e) {
    if (ctx.log) ctx.log(`last-used lookup failed for ${program && program.name}: ${e.message}`);
    return NONE();
  }
}

// The sources lastUsed consults on this platform, for wording ("no usage record found (checked: ...)").
function sourcesChecked(platform) {
  return { win32: ['Prefetch', 'UserAssist', 'file access time'], darwin: ['Spotlight'], linux: ['file access time'] }[platform] || [];
}

module.exports = {
  lastUsed,
  registerExecutables,
  sourcesChecked,
  isGenericExe,
  decodeUserAssist,
  filetimeToMs,
  parseMdlsDate,
  parseJsonRows,
  safeRun,
  safePs,
  PS_HEADER,
  DAY_MS,
  USERASSIST_SCRIPT,
};
