'use strict';
// Installed programs (spec 7.3) and the "not used for a long time" findings built from them.
// Read-only: it lists what the OS already records and measures folders. It never runs an uninstaller
// or any command that changes the machine; the uninstall action it offers is executed later, by `act`,
// only from an approved plan. The rule it keeps (as the cache scanner does): a finding never offers
// an action `act` would refuse, and an OS tool that is missing, slow or prints junk never throws.
//   listProgramsDetailed(ctx)  { programs, complete, failed, matchOnly, matchComplete, matchFailed }, read once per
//                              scan (shared by everyone). matchOnly is what leftover matching also needs to know
//                              about (hidden registry rows, Store packages, service and running executables): never a finding.
//   listPrograms(ctx)          its programs (never filtered by scope; leftover matching uses it)
//   scanPrograms(ctx)          the ones with no sign of use for 180 days or more, as 'yours' findings
//
// `complete` is false, and `failed` names the source, whenever a query failed, timed out, was cut at the
// output cap or printed junk, or a folder could not be read: an empty list from a failed query is not
// "nothing installed". What `complete` does NOT cover: Microsoft Store (Appx) apps, portable apps that
// were never installed, other users' per-user installs, and registry entries marked SystemComponent.
const nodeFs = require('fs');
const path = require('path');
const { sizeOf } = require('../walk');
const { findingId } = require('../../findings');
const { isProtected, isInScope } = require('../../protect');
const { cleanText, hasUnsafeChars } = require('../../text');
const { runsOthers } = require('../../interpreters');
const { systemDrive } = require('./caches');
const {
  lastUsed, answeredSources, registerExecutables, isGenericExe, runTool, runPs, parseJson, envGet,
  PS_HEADER, DAY_MS, UNUSED_DAYS, RUNNING_SCRIPT, runningPaths,
} = require('./lastused');

const MAX_EXES = 25;
const MAX_SUBDIRS = 200;
const MAX_PATH = 1024;
const MAX_COMMAND = 2048;

const fsOf = (ctx) => ctx.fs || nodeFs;
const nowMs = (ctx) => (ctx.now instanceof Date ? ctx.now.getTime() : Date.now());
const winKey = (p) => path.win32.normalize(String(p)).replace(/[\\/]+$/, '').toLowerCase();
const insideKey = (child, root) => child === root || child.startsWith(`${root}\\`);
const isVolumeRoot = (p) => /^[A-Za-z]:[\\/]*$/.test(String(p).trim()) || /^\\\\[^\\/]+[\\/][^\\/]+[\\/]*$/.test(String(p).trim());

function fail(res, label) {
  if (!res.failed.includes(label)) res.failed.push(label);
}

function failMatch(res, label) {
  if (!res.matchFailed.includes(label)) res.matchFailed.push(label);
}

// ---------------------------------------------------------------- untrusted paths (ruling R-e)

// A path from untrusted data is kept exactly or dropped, never "cleaned" (a changed path is another
// file). { dir } when usable, { why } when dropped for its characters or length, {} when merely not
// an absolute folder.
function cleanDir(v, platform) {
  if (typeof v !== 'string') return {};
  let s = v.trim();
  if (!s) return {};
  if (hasUnsafeChars(s)) return { why: 'its install folder contains unusual characters' };
  if (s.length > MAX_PATH) return { why: 'its install folder path is too long' };
  if (s.length > 1 && s.startsWith('"') && s.endsWith('"')) s = s.slice(1, -1).trim();
  if (platform === 'win32') {
    if (!/^([A-Za-z]:[\\/]|\\\\[^\\/]+[\\/][^\\/]+)/.test(s)) return {};
    s = s.replace(/[\\/]+$/, '');
    return /^[A-Za-z]:$/.test(s) ? {} : { dir: s };
  }
  if (!s.startsWith('/')) return {};
  s = s.replace(/\/+$/, '');
  return s ? { dir: s } : {};
}

const safePath = (p) => typeof p === 'string' && p.length <= MAX_PATH && !hasUnsafeChars(p);

// ---------------------------------------------------------------- win32

// The script prints one JSON envelope: the rows, how many registry keys could not be read (-ErrorVariable
// sees what SilentlyContinue hides) and how many of the two machine-wide Uninstall hives are missing.
const REGISTRY_SCRIPT = [
  ...PS_HEADER,
  "$machine = @('HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall', 'HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall')",
  "$user = @('HKCU:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall')",
  // A user may have no per-user Uninstall key, and that is normal: every key is tested before it is read, and only the
  // two machine-wide hives count as missing. A key that exists but cannot be read still lands in $errors.
  '$missing = @($machine | Where-Object { -not (Test-Path -Path $_) }).Count',
  '$paths = @(); foreach ($b in ($machine + $user)) { if (Test-Path -Path $b -ErrorVariable +tpErr) { $paths += ($b + "\\*") } }',
  '$rows = @(); if ($paths.Count -gt 0) { $rows = @(Get-ItemProperty -Path $paths -ErrorVariable regErrors | Where-Object { $_.DisplayName } | ForEach-Object { [pscustomobject]@{ key = $_.PSChildName; name = $_.DisplayName; publisher = $_.Publisher; version = $_.DisplayVersion; installDate = $_.InstallDate; installLocation = $_.InstallLocation; estimatedSize = $_.EstimatedSize; uninstallString = $_.UninstallString; quietUninstallString = $_.QuietUninstallString; displayIcon = $_.DisplayIcon; windowsInstaller = $_.WindowsInstaller; systemComponent = $_.SystemComponent; parentKeyName = $_.ParentKeyName; releaseType = $_.ReleaseType; machine = [bool]($_.PSPath -match "HKEY_LOCAL_MACHINE") } }) }',
  '$errors = 0',
  'if ($regErrors) { $errors += @($regErrors).Count }',
  'if ($tpErr) { $errors += @($tpErr).Count }',
  'ConvertTo-Json -InputObject ([pscustomobject]@{ rows = $rows; errors = $errors; missing = $missing }) -Depth 4 -Compress',
].join('\n');

// Programs that start another shell or run arbitrary code or system tools are never an "uninstaller".
const NOT_UNINSTALLERS = new Set([
  'cmd.exe', 'powershell.exe', 'powershell_ise.exe', 'pwsh.exe', 'wscript.exe', 'cscript.exe', 'mshta.exe', 'rundll32.exe', 'regsvr32.exe',
  'msiexec.exe', 'wmic.exe', 'reg.exe', 'forfiles.exe', 'schtasks.exe', 'sc.exe', 'net.exe', 'net1.exe', 'bitsadmin.exe', 'certutil.exe',
  'curl.exe', 'conhost.exe', 'explorer.exe', 'pcalua.exe', 'taskkill.exe', 'installutil.exe', 'regasm.exe', 'msbuild.exe', 'wsl.exe',
  'bash.exe', 'start.exe', 'runas.exe', 'psexec.exe', 'at.exe', 'ftp.exe', 'tftp.exe', 'xcopy.exe', 'robocopy.exe', 'takeown.exe', 'icacls.exe',
]);
const GUID = '\\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\\}';

const WHY = {
  ambiguous: 'its uninstall command uses a path Windows may read differently (a short 8.3 name, a name ending in a dot or space, or a stream)',
  unusual: 'its uninstall command contains unusual characters or is too long',
  unreadable: 'its uninstall command could not be read safely',
  outside: "its uninstall command points outside the program's own folders",
  host: "its uninstall command starts a program that runs whatever it is given and does not lie in the program's own folder",
};

// Paths Windows resolves to something other than what is written: 8.3 short names (PROGRA~1), a name
// ending in a dot or space, and an alternate data stream (a `:` after the drive letter or share).
// `.` and `..` segments are fine (they are resolved before anything is judged).
function ambiguousPath(p) {
  const s = String(p).replace(/\//g, '\\');
  const unc = /^\\\\[^\\]+\\[^\\]+/.exec(s);
  const rest = unc ? s.slice(unc[0].length) : s.replace(/^[A-Za-z]:/, '');
  if (rest.includes(':') || (unc && unc[0].includes(':'))) return true;
  const segs = (unc ? unc[0].slice(2).split('\\') : []).concat(rest.split('\\')).filter(Boolean);
  return segs.some((seg) => seg !== '.' && seg !== '..' && (/~\d/.test(seg) || /[. ]$/.test(seg)));
}

// The program of a command line and what follows it: the quoted first part, or the text up to the first of
// `extensions` that a space or the end follows. null when neither can be told. Also used for autostart entries.
function headOf(s, extensions = 'exe') {
  if (s[0] === '"') {
    const end = s.indexOf('"', 1);
    return end < 0 ? null : { exe: s.slice(1, end), rest: s.slice(end + 1) };
  }
  const m = new RegExp(`^(.*?\\.(?:${extensions}))(?=\\s|$)`, 'i').exec(s);
  return m ? { exe: m[1], rest: s.slice(m[0].length) } : null;
}

// The arguments in what follows a program, quotes removed.
const argsOf = (rest) => (String(rest).match(/(?:[^\s"]+|"[^"]*")+/g) || []).map((a) => a.replace(/"/g, ''));

// "C:\x\unins000.exe" /SILENT  or  C:\Program Files\x\uninstall.exe -s  ->  {command: [exe, ...args]}, no
// shell involved; or {why} when it cannot be read with certainty or is not allowed. `allow` is
// {roots, deny}: folders (normalised here); the exe must be inside a root and not inside a deny folder.
function splitCommand(raw, allow) {
  const s = String(raw || '').trim();
  if (!s) return { why: WHY.unreadable };
  if (hasUnsafeChars(s) || s.length > MAX_COMMAND) return { why: WHY.unusual };
  if (s.includes('%') || s.includes('\\"')) return { why: WHY.unreadable };
  const head = headOf(s);
  if (!head) return { why: WHY.unreadable };
  const { exe, rest } = head;
  if (!/^([A-Za-z]:[\\/]|\\\\[^\\/]+[\\/][^\\/]+)/.test(exe) || !/\.exe$/i.test(exe)) return { why: WHY.unreadable };
  if ((rest.match(/"/g) || []).length % 2 !== 0) return { why: WHY.unreadable };
  if (ambiguousPath(exe)) return { why: WHY.ambiguous };
  const normal = path.win32.normalize(exe); // `..` resolved before anything is judged
  if (ambiguousPath(normal)) return { why: WHY.ambiguous };
  const key = winKey(normal);
  if (NOT_UNINSTALLERS.has(path.win32.basename(key))) return { why: WHY.outside };
  if (runsOthers(path.win32.basename(key).replace(/\.exe$/, '')) && !(allow && allow.own && insideKey(key, winKey(allow.own)))) return { why: WHY.host };
  if (allow) {
    const denied = (allow.deny || []).map(winKey).some((d) => insideKey(key, d));
    if (denied || !(allow.roots || []).map(winKey).some((r) => insideKey(key, r))) return { why: WHY.outside };
  }
  // the list has lost its quotes; the text as it was registered is what the uninstaller has to get
  const argLine = rest.trim();
  return { command: [normal, ...argsOf(rest)], ...(argLine ? { argLine } : {}) };
}

// Where an uninstaller may live: the program's own folder, Program Files, the installer package cache,
// and the user's app folders; never %SystemRoot%. `own`: the program's own folder, when no other program shares it.
function allowFor(ctx, installDir) {
  const env = ctx.env || {};
  const j = (base, ...segs) => (base ? path.win32.join(base, ...segs) : null);
  const pf = envGet(env, 'ProgramFiles') || 'C:\\Program Files';
  const systemRoot = envGet(env, 'SystemRoot') || envGet(env, 'windir') || 'C:\\Windows';
  // The program's own folder is a root only when it is an ordinary folder: not a volume or share root,
  // not under the system root, and without a path Windows could read as something else.
  const ownDir = installDir && !ambiguousPath(installDir) && !isVolumeRoot(installDir) && !insideKey(winKey(installDir), winKey(systemRoot)) ? installDir : null;
  const general = [
    pf,
    envGet(env, 'ProgramFiles(x86)') || 'C:\\Program Files (x86)',
    envGet(env, 'ProgramW6432') || pf,
    j(envGet(env, 'ProgramData') || 'C:\\ProgramData', 'Package Cache'),
    envGet(env, 'LOCALAPPDATA') || j(ctx.home, 'AppData', 'Local'),
    envGet(env, 'APPDATA') || j(ctx.home, 'AppData', 'Roaming'),
  ].filter(Boolean);
  const roots = ownDir ? [ownDir, ...general] : general;
  // a folder that other programs share is nobody's own
  const shared = [...general, ...general.flatMap((d) => [j(d, 'Common Files'), j(d, 'Programs')]), envGet(env, 'ProgramData'), ctx.home].filter(Boolean).map(winKey);
  const own = ownDir && !shared.some((d) => insideKey(d, winKey(ownDir)) || d === winKey(ownDir)) ? ownDir : null;
  return { roots, deny: [systemRoot], own };
}

// -> { uninstall?, why? }. MSI entries are rebuilt from a validated GUID, never taken as typed.
function windowsUninstall(row, installDir, ctx) {
  const us = typeof row.uninstallString === 'string' ? row.uninstallString.trim() : '';
  const guid = new RegExp(`^"?(?:[^"]*[\\\\/])?msiexec(?:\\.exe)?"?\\s+/[IiXx]\\s*(${GUID})`, 'i').exec(us);
  const key = typeof row.key === 'string' && new RegExp(`^${GUID}$`).test(row.key) ? row.key : null;
  const id = guid ? guid[1] : Number(row.windowsInstaller) === 1 ? key : null;
  if (id) {
    const g = id.toUpperCase();
    return { uninstall: { kind: 'msi', id: g, command: ['msiexec.exe', '/x', g] } };
  }
  const quiet = typeof row.quietUninstallString === 'string' ? row.quietUninstallString.trim() : '';
  const candidate = us || quiet;
  if (!candidate) return {};
  const r = splitCommand(candidate, allowFor(ctx, installDir));
  return r.command ? { uninstall: { kind: 'exe', command: r.command, ...(r.argLine ? { argLine: r.argLine } : {}) } } : { why: r.why };
}

function parseInstallDate(v) {
  const s = String(v || '').trim();
  const m = /^(\d{4})-?(\d{2})-?(\d{2})$/.exec(s);
  if (!m) return undefined;
  const d = new Date(`${m[1]}-${m[2]}-${m[3]}T00:00:00Z`);
  return Number.isNaN(d.getTime()) || d.toISOString().slice(0, 10) !== `${m[1]}-${m[2]}-${m[3]}` ? undefined : `${m[1]}-${m[2]}-${m[3]}`;
}

// Files and folders of one directory. Real fs gives dirents; the in-memory fs gives names (then lstat).
async function listDir(fs, dir, wantDirs) {
  const raw = await fs.promises.readdir(dir, { withFileTypes: true });
  const files = [];
  const dirs = [];
  for (const e of raw) {
    const name = typeof e === 'string' ? e : e.name;
    if (typeof name !== 'string') continue;
    if (/\.exe$/i.test(name)) {
      files.push(name);
      continue;
    }
    if (!wantDirs) continue;
    try {
      if (typeof e === 'string') {
        const st = await fs.promises.lstat(path.win32.join(dir, name));
        if (st.isDirectory() && !st.isSymbolicLink()) dirs.push(name);
      } else if (e.isDirectory() && !e.isSymbolicLink()) {
        dirs.push(name);
      }
    } catch {
      // vanished
    }
  }
  return { files: files.sort(), dirs: dirs.sort() };
}

// The program's executables: DisplayIcon's exe first, then .exe files in the install folder and two
// levels below it (bin\, app-1.2\), generic names left out. `partial` when the cap or an unreadable
// folder cut the search short: name-based sources then cannot support a "no record" claim.
async function discoverExecutables(ctx, installDir, displayIcon) {
  const fs = fsOf(ctx);
  const exes = [];
  const seen = new Set();
  let partial = false;
  const add = (p) => {
    if (!safePath(p)) {
      partial = true;
      return true;
    }
    const k = p.toLowerCase();
    if (seen.has(k)) return true;
    if (exes.length >= MAX_EXES) {
      partial = true;
      return false;
    }
    seen.add(k);
    exes.push(p);
    return true;
  };
  const icon = cleanDir(String(displayIcon || '').replace(/,\s*-?\d+\s*$/, ''), 'win32').dir;
  if (icon && /\.exe$/i.test(icon) && !isGenericExe(path.win32.basename(icon))) add(icon);
  if (installDir) {
    let level = [installDir];
    for (let depth = 0; depth <= 2 && level.length > 0 && !(partial && exes.length >= MAX_EXES); depth++) {
      const next = [];
      for (const dir of level) {
        let entries;
        try {
          entries = await listDir(fs, dir, true);
        } catch (e) {
          if (!(e && e.code === 'ENOENT')) partial = true; // a folder we cannot read may hold the exes
          continue;
        }
        for (const f of entries.files) {
          if (isGenericExe(f)) continue;
          if (!add(path.win32.join(dir, f))) break;
        }
        if (entries.dirs.length > MAX_SUBDIRS) partial = true;
        for (const d of entries.dirs.slice(0, MAX_SUBDIRS)) next.push(path.win32.join(dir, d));
      }
      if (depth === 2) {
        // The last level searched: one more look into its folders (not recursive) for an executable we would
        // otherwise never know about. Cheap, and capped; a folder we cannot read or too many to look at is partial.
        let looked = 0;
        for (const dir of next) {
          if (looked++ >= MAX_SUBDIRS) {
            partial = true;
            break;
          }
          try {
            const deeper = await listDir(fs, dir, false);
            if (deeper.files.some((f) => !isGenericExe(f))) partial = true;
          } catch (e) {
            if (!(e && e.code === 'ENOENT')) partial = true;
          }
        }
        break;
      }
      level = next;
    }
  }
  return { exes, partial };
}

// A registry row the program list leaves out, kept only so folders it owns are never called leftovers.
function hiddenEntry(row, name) {
  const dir = cleanDir(row.installLocation, 'win32').dir;
  const entry = { name, publisher: cleanText(row.publisher), version: cleanText(row.version), executables: [], source: 'registry-hidden', isApp: false };
  if (dir) entry.installDir = dir;
  const icon = typeof row.displayIcon === 'string' ? row.displayIcon.trim().replace(/,\s*-?\d+$/, '').replace(/^"|"$/g, '') : '';
  if (/^[A-Za-z]:\\.*\.exe$/i.test(icon) && safePath(icon)) entry.executables.push(icon);
  return entry;
}

// ---------------------------------------------------------------- what leftover matching also needs (R-e)

// Microsoft Store packages of the current user (names only). Other users' packages cannot be seen.
const STORE_SCRIPT = [
  ...PS_HEADER,
  '$errors = 0',
  '$pk = @()',
  'try { $pk = @(Get-AppxPackage -ErrorAction Stop | ForEach-Object { $_.Name }) } catch { $errors = 1 }',
  'ConvertTo-Json -InputObject ([pscustomobject]@{ names = $pk; errors = $errors }) -Depth 3 -Compress',
].join('\n');

// The command line of every installed service (registry ImagePath).
const SERVICES_SCRIPT = [
  ...PS_HEADER,
  '$errors = 0',
  '$svc = @()',
  "try { $svc = @(Get-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\*' -ErrorVariable svcErr | Where-Object { $_.ImagePath } | ForEach-Object { $_.ImagePath }) } catch { $errors = 1 }",
  'if ($svcErr) { $errors = @($svcErr).Count }',
  'ConvertTo-Json -InputObject ([pscustomobject]@{ paths = $svc; errors = $errors }) -Depth 3 -Compress',
].join('\n');

const MAX_MATCH_ONLY = 5000;

// The program file of a service's ImagePath: a quoted path, or the text up to the first ".exe" or ".sys", without
// the NT prefix \??\; null for a relative or variable path, or anything not a plain absolute path to such a file.
function serviceExe(raw) {
  if (typeof raw !== 'string') return null;
  const s = raw.trim().replace(/^("?)\\\?\?\\/, '$1');
  if (!s || s.length > MAX_COMMAND) return null;
  let exe = null;
  if (s.startsWith('"')) {
    const end = s.indexOf('"', 1);
    if (end > 1) exe = s.slice(1, end);
  } else {
    const m = /^(.*?\.(?:exe|sys))(?=\s|$)/i.exec(s);
    if (m) exe = m[1];
  }
  if (!exe) return null;
  exe = exe.trim();
  return /^[A-Za-z]:\\/.test(exe) && /\.(exe|sys)$/i.test(exe) && safePath(exe) ? exe : null;
}

const exeName = (p) => cleanText(path.win32.basename(p).replace(/\.(exe|sys)$/i, '')) || 'program';

async function listWindowsMatchOnly(ctx, res) {
  const asObject = async (script, label) => {
    const r = await runPs(ctx, script, 60000);
    const j = r.ok ? parseJson(r.out) : { ok: false };
    const v = j.ok ? j.value : null;
    if (!v || typeof v !== 'object' || Array.isArray(v) || Number(v.errors) > 0) {
      failMatch(res, label);
      return null;
    }
    return v;
  };
  const listOf = (x) => (Array.isArray(x) ? x : typeof x === 'string' ? [x] : []);
  // Windows always has Store packages and services: an empty list means the query did not work
  const listed = (v, label, key) => {
    const items = v ? listOf(v[key]).filter((x) => typeof x === 'string' && x.trim()) : [];
    if (v && items.length === 0) failMatch(res, label);
    return items;
  };
  const names = listed(await asObject(STORE_SCRIPT, 'store'), 'store', 'names');
  {
    for (const n of new Set(names.map((x) => cleanText(x)).filter(Boolean))) {
      if (res.matchOnly.length >= MAX_MATCH_ONLY) break;
      res.matchOnly.push({ name: n, publisher: '', version: '', executables: [], packageName: n, source: 'store', isApp: false });
    }
  }
  const services = listed(await asObject(SERVICES_SCRIPT, 'services'), 'services', 'paths');
  {
    const seen = new Set();
    for (const raw of services) {
      // the whole text of every command line: a folder it mentions is in use, whatever program hosts it (java -jar ...)
      res.matchOnly.push({ name: '', publisher: '', version: '', executables: [], rawCommand: raw, source: 'service', isApp: false });
      const exe = serviceExe(raw);
      if (!exe || seen.has(exe.toLowerCase()) || res.matchOnly.length >= MAX_MATCH_ONLY) continue;
      seen.add(exe.toLowerCase());
      const executables = [exe];
      // a short (8.3) name matches no folder by its spelling: add the real one too
      if (/~\d/.test(exe)) {
        try {
          const real = await (ctx.fs || nodeFs).promises.realpath(exe);
          if (real !== exe && safePath(real)) executables.push(real);
        } catch {
          // gone or unreadable: the registered spelling is all there is
        }
      }
      res.matchOnly.push({ name: exeName(exe), publisher: '', version: '', executables, source: 'service', isApp: false });
    }
  }
}

// Whatever is running right now: a folder holding a running executable is in use.
async function listRunningMatchOnly(ctx, res) {
  const running = await runningPaths(ctx);
  if (!Array.isArray(running)) {
    failMatch(res, 'running');
    return;
  }
  const seen = new Set();
  const win = ctx.platform === 'win32';
  for (const p of running) {
    if (!safePath(p) || p.length < 3) continue;
    const k = win ? p.toLowerCase() : p;
    if (seen.has(k) || res.matchOnly.length >= MAX_MATCH_ONLY) continue;
    seen.add(k);
    const base = (win ? path.win32 : path.posix).basename(p);
    res.matchOnly.push({ name: cleanText(base.replace(/\.exe$/i, '')) || 'program', publisher: '', version: '', executables: [p], source: 'running', isApp: false });
  }
}

async function listWindows(ctx, res) {
  const r = await runPs(ctx, REGISTRY_SCRIPT);
  const j = r.ok ? parseJson(r.out) : { ok: false };
  const env = j.ok ? j.value : null;
  if (!env || typeof env !== 'object' || Array.isArray(env) || !env.rows || typeof env.rows !== 'object') {
    fail(res, 'registry');
    return;
  }
  if (Number(env.errors) > 0 || Number(env.missing) > 0) fail(res, 'registry'); // keys unreadable or a hive missing: keep the rows, say so
  const rows = Array.isArray(env.rows) ? env.rows : [env.rows];
  const seen = new Set();
  for (const row of rows) {
    if (!row || typeof row !== 'object') continue;
    const name = cleanText(row.name);
    if (!name) continue;
    if (Number(row.systemComponent) === 1 || cleanText(row.parentKeyName) || cleanText(row.releaseType)) {
      res.matchOnly.push(hiddenEntry(row, name)); // a component, update or hotfix: not a program, but its folders are in use
      continue;
    }
    const dir = cleanDir(row.installLocation, 'win32');
    const installDir = dir.dir;
    const version = cleanText(row.version);
    const un = windowsUninstall(row, installDir, ctx);
    // Without an install folder, the same name and version is the same program only if the uninstall entry matches too.
    const uninstallKey = un.uninstall ? un.uninstall.id || un.uninstall.command.join(' ') : '';
    const dedupe = [name.toLowerCase(), version, (installDir || '').toLowerCase(), installDir ? '' : uninstallKey.toLowerCase()].join('|');
    if (seen.has(dedupe)) continue; // the same program under HKLM, WOW6432Node and HKCU
    seen.add(dedupe);
    const found = await discoverExecutables(ctx, installDir, row.displayIcon);
    const kb = Number(row.estimatedSize);
    const p = { name, publisher: cleanText(row.publisher), version, executables: found.exes, source: 'registry', isApp: true };
    if (row.machine === true) p.machine = true; // registered for every user, which takes an administrator
    if (found.partial) p.executablesPartial = true;
    if (installDir) p.installDir = installDir;
    if (dir.why) p.installDirWhy = dir.why;
    const installDate = parseInstallDate(row.installDate);
    if (installDate) p.installDate = installDate;
    if (Number.isFinite(kb) && kb > 0) p.sizeBytes = Math.round(kb * 1024);
    if (un.uninstall) p.uninstall = un.uninstall;
    if (un.why) p.uninstallWhy = un.why;
    res.programs.push(p);
  }
}

// ---------------------------------------------------------------- darwin

const norm = (s) => String(s).toLowerCase().replace(/[^a-z0-9]/g, '');

function plistValue(text, key) {
  const m = new RegExp(`^ {4}${key}\\s*=\\s*"?([^";\\n]*)"?;`, 'm').exec(text);
  return m ? m[1].trim() : '';
}

async function listDarwin(ctx, res) {
  const fs = fsOf(ctx);
  const dirs = [['/Applications', true], [ctx.home ? path.posix.join(ctx.home, 'Applications') : null, false]];
  for (const [dir, required] of dirs) {
    if (!dir) continue;
    let names;
    try {
      names = (await fs.promises.readdir(dir)).filter((n) => /\.app$/i.test(n)).sort();
    } catch (e) {
      if (!(!required && e && e.code === 'ENOENT')) fail(res, 'applications'); // only a missing ~/Applications is normal
      continue;
    }
    for (const n of names) {
      const bundle = path.posix.join(dir, n);
      try {
        if ((await fs.promises.lstat(bundle)).isSymbolicLink()) continue;
      } catch {
        fail(res, 'applications');
        continue;
      }
      const name = cleanText(n.replace(/\.app$/i, ''));
      if (!name) { // never fall back to the raw name
        fail(res, 'applications');
        continue;
      }
      const p = { name, publisher: '', version: '', executables: [], source: 'app-bundle', isApp: true };
      if (!safePath(bundle)) {
        // the real path has characters we will not pass on: list the name (leftover matching), act on nothing
        p.unverified = true;
        p.installDirWhy = 'its install folder contains unusual characters';
        fail(res, 'applications');
        res.programs.push(p);
        continue;
      }
      p.installDir = bundle;
      const info = await runTool(ctx, 'defaults', ['read', path.posix.join(bundle, 'Contents', 'Info')], { timeoutMs: 15000 });
      if (info.ok) {
        const bundleId = cleanText(plistValue(info.out, 'CFBundleIdentifier'));
        const rawExe = plistValue(info.out, 'CFBundleExecutable');
        p.version = cleanText(plistValue(info.out, 'CFBundleShortVersionString'));
        if (/^com\.apple\./i.test(bundleId)) p.publisher = 'Apple';
        if (rawExe && !/[\\/]/.test(rawExe) && !hasUnsafeChars(rawExe)) p.executables = [path.posix.join(bundle, 'Contents', 'MacOS', rawExe)];
        p.uninstall = { kind: 'app-bundle', ...(bundleId ? { id: bundleId } : {}) };
        if (bundleId) p.bundleId = bundleId;
      } else {
        // without the plist the Apple check is lost: the app stays listed but is never a finding
        p.unverified = true;
        p.uninstall = { kind: 'app-bundle' };
        fail(res, 'defaults');
      }
      res.programs.push(p);
    }
  }
  // Homebrew casks: a cask that installed one of these apps is removed with brew; the rest are listed on their own.
  const casks = await runTool(ctx, 'brew', ['list', '--cask', '--versions'], { timeoutMs: 30000 });
  if (casks.absent) return; // no brew: nothing to list, and that is complete
  if (!casks.ok) {
    fail(res, 'brew');
    return;
  }
  for (const line of casks.out.split(/\r?\n/)) {
    const [token, ...versions] = line.trim().split(/\s+/);
    if (!token || !/^[a-z0-9][a-z0-9@._+-]*$/i.test(token)) continue;
    const uninstall = { kind: 'brew', id: token, command: ['brew', 'uninstall', '--cask', token] };
    const app = res.programs.find((p) => p.source === 'app-bundle' && norm(p.name) === norm(token));
    if (app) {
      app.uninstall = uninstall;
      continue;
    }
    res.programs.push({ name: cleanText(token), publisher: '', version: cleanText(versions[0] || ''), executables: [], uninstall, source: 'brew', isApp: true });
  }
}

// ---------------------------------------------------------------- linux

const PKG_NAME = /^[a-z0-9][a-z0-9+._:-]*$/i;
const APP_DIR = '/usr/share/applications';
const DPKG_FORMAT = '${binary:Package}\\t${Installed-Size}\\t${Version}\\t${db:Status-Abbrev}\\n';

// Config-only packages ("rc") are not installed.
function parseDpkg(text) {
  const pkgs = [];
  for (const line of text.split(/\r?\n/)) {
    const [name, kb, version, status] = line.split('\t');
    if (!name || !PKG_NAME.test(name) || !version || !version.trim() || !status || status[1] !== 'i') continue;
    const size = Number(kb);
    const p = { name, publisher: '', version: cleanText(version), executables: [], source: 'dpkg', isApp: false };
    if (Number.isFinite(size) && size > 0) p.sizeBytes = Math.round(size * 1024);
    p.uninstall = { kind: 'pkg-manager', id: name, command: ['apt-get', 'remove', '-y', name] };
    pkgs.push(p);
  }
  return pkgs;
}

function parseRpm(text) {
  const pkgs = [];
  for (const line of text.split(/\r?\n/)) {
    const [name, size, version, vendor] = line.split('\t');
    if (!name || !PKG_NAME.test(name)) continue;
    const p = { name, publisher: /^\(none\)$/i.test(vendor || '') ? '' : cleanText(vendor), version: cleanText(version), executables: [], source: 'rpm', isApp: false };
    if (Number(size) > 0) p.sizeBytes = Math.round(Number(size));
    p.uninstall = { kind: 'pkg-manager', id: name, command: ['rpm', '-e', name] };
    pkgs.push(p);
  }
  return pkgs;
}

// package name -> its .desktop files, from ONE ownership query over everything in /usr/share/applications.
// null when the answer cannot be trusted (query failed, unreadable folder, counts that do not line up).
async function desktopOwners(ctx, tool) {
  const owners = new Map();
  let names;
  try {
    names = (await fsOf(ctx).promises.readdir(APP_DIR)).filter((n) => /\.desktop$/.test(n)).sort();
  } catch (e) {
    return e && e.code === 'ENOENT' ? owners : null; // no applications folder: no apps, and that is complete
  }
  const files = names.map((n) => `${APP_DIR}/${n}`);
  if (files.length === 0) return owners;
  const add = (pkg, file) => {
    if (!PKG_NAME.test(pkg)) return;
    if (!owners.has(pkg)) owners.set(pkg, []);
    owners.get(pkg).push(file);
  };
  if (tool === 'dpkg') {
    const r = await runTool(ctx, 'dpkg', ['-S', ...files], { anyExit: true });
    if (!r.ok) return null;
    for (const line of r.out.split(/\r?\n/)) {
      const m = /^(.+): (\/.+)$/.exec(line);
      if (!m || !files.includes(m[2])) continue;
      for (const pkg of m[1].split(', ')) add(pkg.trim().replace(/:[a-z0-9-]+$/i, ''), m[2]);
    }
    return owners;
  }
  // rpm prints one name per file, in order. If the counts do not line up, trust nothing.
  const r = await runTool(ctx, 'rpm', ['-qf', '--qf', '%{NAME}\\n', ...files], { anyExit: true });
  if (!r.ok) return null;
  const lines = r.out.split(/\r?\n/).filter((l) => l.length > 0);
  if (lines.length !== files.length) return null;
  lines.forEach((l, i) => add(l.trim(), files[i]));
  return owners;
}

// Visible launcher? And which binaries does its Exec= line start? (Only these keys are read.)
async function readDesktop(ctx, file) {
  const fs = fsOf(ctx);
  let text;
  try {
    text = typeof fs.promises.readFile === 'function' ? await fs.promises.readFile(file, 'utf8') : null;
  } catch {
    text = null;
  }
  if (text === null) return { visible: true, binaries: [] };
  let inEntry = false;
  let hidden = false;
  let exec = '';
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (line.startsWith('[')) {
      inEntry = line === '[Desktop Entry]';
      continue;
    }
    if (!inEntry) continue;
    if (/^(NoDisplay|Hidden)\s*=\s*true$/i.test(line)) hidden = true;
    const m = /^Exec\s*=\s*(.*)$/.exec(line);
    if (m && !exec) exec = m[1];
  }
  const tokens = (exec.match(/"[^"]*"|\S+/g) || []).map((t) => t.replace(/"/g, ''));
  if (tokens[0] === 'env') {
    tokens.shift();
    while (tokens.length > 0 && (tokens[0].includes('=') || tokens[0].startsWith('-'))) tokens.shift();
  }
  const first = tokens[0] || '';
  const binaries = [];
  if (first && !hasUnsafeChars(first) && first.length <= MAX_PATH) {
    if (first.startsWith('/')) binaries.push(first);
    else if (!first.includes('/')) binaries.push(`/usr/bin/${first}`, `/usr/local/bin/${first}`);
  }
  return { visible: !hidden, binaries };
}

// "120.5 MB", "900 bytes", "12 kB" (decimal, as flatpak prints them) -> bytes.
function parseHumanSize(text) {
  const m = /^([\d.]+)\s*(bytes?|B|kB|KB|KiB|MB|MiB|GB|GiB|TB|TiB)$/i.exec(String(text || '').replace(/\u00a0/g, ' ').trim());
  if (!m || !Number.isFinite(Number(m[1]))) return undefined;
  const u = m[2].toLowerCase();
  const k = u.includes('i') ? 1024 : 1000;
  const pow = { b: 0, byte: 0, bytes: 0, kb: 1, kib: 1, mb: 2, mib: 2, gb: 3, gib: 3, tb: 4, tib: 4 }[u];
  return Math.round(Number(m[1]) * k ** pow);
}

const SNAP_PLATFORM = /^(core\d*|snapd|bare|gtk-common-themes|gnome-[\d-]+|gtk-[\d-]+-themes|kde-frameworks-[\w-]+|mesa-[\w-]+|qt\d+[\w-]*)$/;

async function listFlatpak(ctx, res) {
  const r = await runTool(ctx, 'flatpak', ['list', '--app', '--columns=application,size']);
  if (r.absent) return;
  if (!r.ok) {
    fail(res, 'flatpak');
    return;
  }
  for (const line of r.out.split(/\r?\n/)) {
    const [id, size] = line.split('\t');
    if (!id || !/^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)+$/.test(id.trim())) continue; // skips a header line
    const p = { name: id.trim(), publisher: '', version: '', executables: [], source: 'flatpak', isApp: true };
    const bytes = parseHumanSize(size);
    if (bytes !== undefined) p.sizeBytes = bytes;
    p.uninstall = { kind: 'pkg-manager', id: p.name, command: ['flatpak', 'uninstall', '-y', p.name] };
    res.programs.push(p);
  }
}

async function listSnap(ctx, res) {
  const r = await runTool(ctx, 'snap', ['list']);
  if (r.absent) return;
  if (!r.ok) {
    fail(res, 'snap');
    return;
  }
  for (const line of r.out.split(/\r?\n/)) {
    const f = line.trim().split(/\s+/);
    if (f.length < 5 || f[0] === 'Name' || !PKG_NAME.test(f[0])) continue;
    const notes = f.slice(5);
    if (notes.includes('disabled')) continue; // an old revision kept for rollback
    const platform = SNAP_PLATFORM.test(f[0]) || notes.includes('base') || notes.includes('snapd');
    res.programs.push({
      name: f[0],
      publisher: cleanText(f[4].replace(/[✓*]+$/, '')),
      version: cleanText(f[1]),
      executables: [],
      uninstall: { kind: 'pkg-manager', id: f[0], command: ['snap', 'remove', f[0]] },
      source: 'snap',
      isApp: !platform,
    });
  }
}

async function listLinux(ctx, res) {
  let tool = null;
  let pkgs = null;
  const d = await runTool(ctx, 'dpkg-query', ['-W', '-f', DPKG_FORMAT]);
  if (d.ok) {
    tool = 'dpkg';
    pkgs = parseDpkg(d.out);
  } else {
    const r = await runTool(ctx, 'rpm', ['-qa', '--qf', '%{NAME}\\t%{SIZE}\\t%{VERSION}-%{RELEASE}\\t%{VENDOR}\\n']);
    if (r.ok) {
      tool = 'rpm';
      pkgs = parseRpm(r.out);
    }
  }
  if (pkgs === null) {
    fail(res, 'packages'); // neither package database could be read
    pkgs = [];
  }
  res.programs.push(...pkgs);
  // dpkg and rpm list every library: only a package that owns a visible launcher is a program the user runs.
  if (pkgs.length > 0) {
    const owners = await desktopOwners(ctx, tool);
    if (owners === null) {
      fail(res, 'desktop-owners');
    } else {
      const fs = fsOf(ctx);
      for (const p of pkgs) {
        const files = owners.get(p.name.replace(/:[a-z0-9-]+$/i, ''));
        if (!files) continue;
        const found = new Set();
        let visible = false;
        for (const f of files) {
          const dsk = await readDesktop(ctx, f);
          if (dsk.visible) visible = true;
          for (const b of dsk.binaries) {
            try {
              await fs.promises.lstat(b);
              found.add(b);
            } catch {
              // no such binary
            }
          }
        }
        if (visible) {
          p.isApp = true;
          p.executables = [...found].slice(0, MAX_EXES);
        }
      }
    }
  }
  await listFlatpak(ctx, res);
  await listSnap(ctx, res);
}

// ---------------------------------------------------------------- listPrograms

const LISTS = new WeakMap();

// The installed programs, read once per scan (per ctx object) so scanPrograms and leftover matching
// share one query. Never throws; whatever was collected before a failure is kept.
function listProgramsDetailed(ctx) {
  if (!LISTS.has(ctx)) LISTS.set(ctx, compute(ctx));
  return LISTS.get(ctx);
}

async function compute(ctx) {
  const res = { programs: [], failed: [], matchOnly: [], matchFailed: [] };
  const list = { win32: listWindows, darwin: listDarwin, linux: listLinux }[ctx.platform];
  if (!list) {
    fail(res, 'platform');
  } else {
    try {
      await list(ctx, res);
    } catch (e) {
      fail(res, ctx.platform === 'win32' ? 'registry' : 'list'); // a late throw keeps what was already collected
      if (ctx.log) ctx.log(`program list failed part-way: ${e.message}`);
    }
  }
  registerExecutables(ctx, res.programs);
  if (list) {
    try {
      if (ctx.platform === 'win32') await listWindowsMatchOnly(ctx, res);
      await listRunningMatchOnly(ctx, res);
    } catch (e) {
      failMatch(res, 'matching');
      if (ctx.log) ctx.log(`program matching list failed part-way: ${e.message}`);
    }
  }
  return { programs: res.programs, complete: res.failed.length === 0, failed: res.failed, matchOnly: res.matchOnly, matchComplete: res.failed.length === 0 && res.matchFailed.length === 0, matchFailed: res.matchFailed };
}

async function listPrograms(ctx) {
  return (await listProgramsDetailed(ctx)).programs;
}

// ---------------------------------------------------------------- findings

const MS_RUNTIME = /Visual C\+\+|\.NET|Windows|Edge WebView/i;

// Operating-system parts, drivers and runtimes are not "programs you forgot": never offered.
function isExcluded(p) {
  const name = p.name || '';
  const publisher = p.publisher || '';
  if (/microsoft/i.test(publisher) && MS_RUNTIME.test(name)) return true;
  if (/^apple\b/i.test(publisher) || /^com\.apple\./i.test(p.bundleId || '')) return true;
  if (/^windows\b/i.test(name)) return true;
  if (/\bredistributables?\b/i.test(name) || /\bruntime\b/i.test(name)) return true;
  if (/\b(drivers?|firmware|chipset)\b/i.test(name)) return true;
  return false;
}

function agoText(ms, now) {
  const months = Math.round((now - ms) / DAY_MS / 30.44);
  if (months >= 24) return `~${Math.round(months / 12)} years ago`;
  return months <= 1 ? '~1 month ago' : `~${months} months ago`;
}

const BY_HAND = {
  win32: 'Settings > Apps > Installed apps',
  darwin: 'drag it from Applications to the Trash, or use its own uninstaller',
  linux: 'your software center or package manager',
};

const DESKTOP_ONLY = 'UserAssist only records programs launched from the desktop, Start menu or Explorer, not from a command line, a scheduled task or another program.';

async function exists(ctx, p) {
  try {
    return !(await fsOf(ctx).promises.lstat(p)).isSymbolicLink();
  } catch {
    return false;
  }
}

function needsRoot(p) {
  return !!p.uninstall && p.uninstall.kind === 'pkg-manager' && ['dpkg', 'rpm', 'snap'].includes(p.source);
}

const systemRootOf = (ctx) => (ctx.platform === 'win32' ? `${systemDrive(ctx)}:\\` : '/');

// Would `act` take this program's folder for an uninstall? Same rules, checked now. false = leave it out.
function canUninstall(p, ctx, actions) {
  const platform = ctx.platform;
  const opts = { platform, home: ctx.home, env: ctx.env || {}, scope: ctx.scope };
  if (p.installDir) {
    if (!isInScope(p.installDir, ctx.scope, opts)) return { ok: false, why: 'outside the run scope' };
    const finding = { kind: 'program', tier: 'yours', actions };
    // An uninstall is irreversible, so it only ever runs for an item the user named: judge it that way.
    const r = isProtected(p.installDir, { ...opts, finding, individuallyPicked: true, action: 'uninstall' });
    return r.protected ? { ok: false, why: r.reason } : { ok: true };
  }
  // No known folder: the program lives with the system, so it is only in scope when the system volume is.
  return isInScope(systemRootOf(ctx), ctx.scope, opts) ? { ok: true } : { ok: false, why: 'system volume outside the run scope' };
}

function buildAction(p) {
  const u = p.uninstall;
  if (!u || p.installDirWhy) return null; // a folder with unusual characters is never offered for removal
  return { type: 'uninstall', reversible: false, kind: u.kind, ...(u.id ? { id: u.id } : {}), ...(u.command ? { command: [...u.command] } : {}), ...(u.argLine ? { argLine: u.argLine } : {}), name: p.name };
}

// { findings, complete, failed }: complete/failed are the program list's, so the report can say when
// the list it was built from may be missing programs.
async function scanProgramsDetailed(ctx) {
  const list = await listProgramsDetailed(ctx);
  const now = nowMs(ctx);
  const findings = [];
  let unrecorded = 0; // left out because the UserAssist query failed
  let failures = 0;
  for (const p of list.programs) {
    try {
      if (isExcluded(p) || p.unverified) continue;
      if (ctx.platform === 'linux' && !p.isApp) continue; // dpkg and rpm list every library
      const action = buildAction(p);
      const actions = action ? [action] : [];
      const gate = canUninstall(p, ctx, actions);
      if (!gate.ok) {
        if (ctx.log) ctx.log(`program ${p.name} left out: ${gate.why}`);
        continue;
      }

      const lu = await lastUsed(p, ctx);
      const answered = await answeredSources(ctx);
      // UserAssist is what sees most Windows launches: without it, neither "no record" nor an old record is a fair claim.
      if (ctx.platform === 'win32' && !answered.includes('UserAssist')) {
        if (ctx.log) ctx.log(`program ${p.name} left out: the UserAssist query failed`);
        unrecorded++;
        continue;
      }
      const installedMs = p.installDate ? Date.parse(`${p.installDate}T00:00:00Z`) : NaN;
      let title;
      const reasons = [];
      if (lu.at) {
        if (now - lu.at.getTime() < UNUSED_DAYS * DAY_MS) continue;
        // Some of the program's files could not be checked, so a newer record may exist under a name we never looked up.
        // Only a record that names the program's own path still says something; everything else gives no finding.
        const unchecked = !!p.executablesPartial;
        if (unchecked && !(lu.source === 'userassist' && lu.byPath)) continue;
        const confidence = unchecked ? 'low' : lu.confidence;
        title = `Unused program: ${p.name} (last run ${agoText(lu.at.getTime(), now)}, confidence: ${confidence})`;
        reasons.push(`Last run about ${lu.at.toISOString().slice(0, 10)} (${lu.source}), ${agoText(lu.at.getTime(), now)}; confidence ${confidence}.`);
        if (unchecked) reasons.push("Some of the program's files could not be checked (a folder was unreadable or the search was cut short), so a more recent run may have gone unseen.");
        if (lu.source === 'userassist') reasons.push(DESKTOP_ONLY);
      } else {
        // No record is not proof of disuse: only said about programs installed long enough ago to have one,
        // whose executables were all found, and when at least one source really answered.
        if (!(Number.isFinite(installedMs) && now - installedMs >= UNUSED_DAYS * DAY_MS)) continue;
        if (p.executablesPartial || p.executables.length === 0 || answered.length === 0) continue;
        title = `Program with no usage record found: ${p.name} (installed ${agoText(installedMs, now)}, confidence: low)`;
        reasons.push(`No usage record found (checked: ${answered.join(', ')}). A missing record does not show the program is idle.`);
        if (answered.includes('UserAssist')) reasons.push(DESKTOP_ONLY);
      }
      reasons.push('Programs that run in the background (drivers, VPN, security, sync tools) may be in use without ever being launched.');

      let sizeBytes = p.sizeBytes || 0;
      let partial = false;
      if (!(sizeBytes > 0) && p.installDir) {
        const r = await sizeOf(p.installDir, ctx); // only now: this program will be a finding
        sizeBytes = r.bytes;
        partial = r.partial;
      }
      if (!(sizeBytes > 0)) reasons.push('Its size on disk is unknown, so the space an uninstall frees cannot be estimated.');

      if (action) {
        reasons.push('Removed with its own uninstaller; this cannot be undone.');
      } else {
        const because = p.installDirWhy || p.uninstallWhy;
        const how = because ? `pc-care will not run its uninstaller because ${because}` : 'pc-care found no way to uninstall it';
        reasons.unshift(`Remove it by hand: ${BY_HAND[ctx.platform] || "the system's app list"}; ${how}.`);
      }

      const f = {
        id: findingId('program', [p.source, p.name, p.version, p.installDir || ''].join('|')),
        skill: 'disk-cleanup',
        kind: 'program',
        category: 'programs',
        title,
        paths: p.installDir && (await exists(ctx, p.installDir)) ? [p.installDir] : [],
        sizeBytes,
        tier: 'yours',
        confidence: lu.at && p.executablesPartial ? 'low' : lu.confidence,
        lastUsed: lu.at ? lu.at.toISOString() : null,
        lastUsedSource: lu.source,
        reasons,
        actions,
        evidence: {
          publisher: p.publisher || undefined,
          version: p.version || undefined,
          installDate: p.installDate,
          uninstallKind: p.uninstall ? p.uninstall.kind : undefined,
          installLocation: p.installDir,
        },
      };
      // with no paths, the scope filter judges where the program lives
      if (f.paths.length === 0) f.evidence.location = p.installDir || systemRootOf(ctx);
      if (partial) f.partial = true;
      if (needsRoot(p) && !ctx.isAdmin) f.needsAdmin = true;
      findings.push(f);
    } catch (e) {
      failures++;
      if (ctx.log) ctx.log(`program ${p && p.name} failed: ${e.message}`);
    }
  }
  const notes = [];
  if (unrecorded > 0) notes.push('Unused programs were not fully checked: the record of programs launched from the desktop (UserAssist) could not be read.');
  if (failures > 0) notes.push(`${failures} program${failures === 1 ? '' : 's'} could not be checked because of an error.`);
  return { findings, complete: list.complete, failed: [...list.failed], partial: notes.length > 0 || !list.complete, notes };
}

async function scanPrograms(ctx) {
  return (await scanProgramsDetailed(ctx)).findings;
}

module.exports = { listPrograms, listProgramsDetailed, scanPrograms, scanProgramsDetailed, isExcluded, splitCommand, headOf, argsOf, buildAction, allowFor, serviceExe, REGISTRY_SCRIPT, RUNNING_SCRIPT, STORE_SCRIPT, SERVICES_SCRIPT, UNUSED_DAYS };
