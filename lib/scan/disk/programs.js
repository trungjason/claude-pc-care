'use strict';
// Installed programs (spec 7.3) and the "not used for a long time" findings built from them.
// Read-only: it lists what the OS already records and measures folders. It never runs an uninstaller
// or any command that changes the machine; the uninstall action it offers is executed later, by `act`,
// only from an approved plan. The rule it keeps (as the cache scanner does): a finding never offers
// an action `act` would refuse, and an OS tool that is missing, slow or prints junk never throws.
//   listPrograms(ctx)  every installed program (never filtered by scope; leftover matching uses it)
//   scanPrograms(ctx)  the ones with no sign of use for 180 days or more, as 'yours' findings
const nodeFs = require('fs');
const path = require('path');
const { sizeOf } = require('../walk');
const { findingId } = require('../../findings');
const { isProtected, isInScope } = require('../../protect');
const { systemDrive } = require('./caches');
const {
  lastUsed, registerExecutables, sourcesChecked, isGenericExe, safeRun, safePs, parseJsonRows, PS_HEADER, DAY_MS,
} = require('./lastused');

const UNUSED_DAYS = 180;
const MAX_TEXT = 120;
const MAX_EXES = 25;

const fsOf = (ctx) => ctx.fs || nodeFs;
const nowMs = (ctx) => (ctx.now instanceof Date ? ctx.now.getTime() : Date.now());

// ---------------------------------------------------------------- untrusted text (ruling P7)

// Names, publishers and versions come from the registry, plists and package databases: they end up in
// permission prompts and in Claude's context. No control characters, newlines or bidi tricks; one
// space between words; at most 120 characters.
const UNSAFE_CHARS = /[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2066-\u2069\ufeff]/g;
function clean(v) {
  if (v === null || v === undefined) return '';
  const s = String(v).replace(UNSAFE_CHARS, ' ').replace(/\s+/g, ' ').trim();
  return [...s].slice(0, MAX_TEXT).join('').trim();
}

// A path from untrusted data: kept exactly, or dropped when it holds control characters, is not
// absolute for the platform, or is a bare volume root.
function cleanDir(v, platform) {
  if (typeof v !== 'string') return undefined;
  let s = v.trim();
  if (/[\u0000-\u001f\u007f-\u009f]/.test(s)) return undefined;
  if (s.length > 1 && s.startsWith('"') && s.endsWith('"')) s = s.slice(1, -1).trim();
  if (platform === 'win32') {
    if (!/^([A-Za-z]:[\\/]|\\\\[^\\/]+[\\/][^\\/]+)/.test(s)) return undefined;
    s = s.replace(/[\\/]+$/, '');
    return /^[A-Za-z]:$/.test(s) ? undefined : s;
  }
  if (!s.startsWith('/')) return undefined;
  s = s.replace(/\/+$/, '');
  return s || undefined;
}

// ---------------------------------------------------------------- win32

const REGISTRY_SCRIPT = [
  ...PS_HEADER,
  "$paths = @('HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*', 'HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*', 'HKCU:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*')",
  '$rows = @(Get-ItemProperty -Path $paths | Where-Object { $_.DisplayName } | ForEach-Object { [pscustomobject]@{ key = $_.PSChildName; name = $_.DisplayName; publisher = $_.Publisher; version = $_.DisplayVersion; installDate = $_.InstallDate; installLocation = $_.InstallLocation; estimatedSize = $_.EstimatedSize; uninstallString = $_.UninstallString; quietUninstallString = $_.QuietUninstallString; displayIcon = $_.DisplayIcon; windowsInstaller = $_.WindowsInstaller; systemComponent = $_.SystemComponent; parentKeyName = $_.ParentKeyName; releaseType = $_.ReleaseType } })',
  'ConvertTo-Json -InputObject @($rows) -Compress',
].join('\n');

// Programs that start another shell or run arbitrary code are never an "uninstaller".
const NOT_UNINSTALLERS = new Set(['cmd.exe', 'powershell.exe', 'pwsh.exe', 'wscript.exe', 'cscript.exe', 'mshta.exe', 'rundll32.exe', 'regsvr32.exe', 'msiexec.exe']);
const GUID = '\\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\\}';

// "C:\x\unins000.exe" /SILENT  or  C:\Program Files\x\uninstall.exe -s  ->  [exe, ...args], no shell involved.
// null when it cannot be read with certainty.
function splitCommand(raw) {
  const s = String(raw || '').trim();
  if (!s || /[\u0000-\u001f]/.test(s) || s.includes('%')) return null;
  let exe;
  let rest;
  if (s[0] === '"') {
    const end = s.indexOf('"', 1);
    if (end < 0) return null;
    exe = s.slice(1, end);
    rest = s.slice(end + 1);
  } else {
    const m = /^(.*?\.exe)(?=\s|$)/i.exec(s);
    if (!m) return null;
    exe = m[1];
    rest = s.slice(m[0].length);
  }
  if (!/^([A-Za-z]:[\\/]|\\\\[^\\/]+[\\/][^\\/]+)/.test(exe) || !/\.exe$/i.test(exe)) return null;
  if (NOT_UNINSTALLERS.has(path.win32.basename(exe).toLowerCase())) return null;
  const args = [];
  const re = /(?:[^\s"]+|"[^"]*")+/g;
  let m;
  while ((m = re.exec(rest)) !== null) args.push(m[0].replace(/"/g, ''));
  if ((rest.match(/"/g) || []).length % 2 !== 0) return null;
  return [exe, ...args];
}

function windowsUninstall(row) {
  const us = typeof row.uninstallString === 'string' ? row.uninstallString.trim() : '';
  const guid = new RegExp(`^"?(?:[^"]*[\\\\/])?msiexec(?:\\.exe)?"?\\s+/[IiXx]\\s*(${GUID})`, 'i').exec(us);
  const key = typeof row.key === 'string' && new RegExp(`^${GUID}$`).test(row.key) ? row.key : null;
  const id = guid ? guid[1] : Number(row.windowsInstaller) === 1 ? key : null;
  if (id) {
    const g = id.toUpperCase();
    return { kind: 'msi', id: g, command: ['msiexec.exe', '/x', g] };
  }
  const quiet = typeof row.quietUninstallString === 'string' ? row.quietUninstallString : '';
  const command = splitCommand(us) || (us ? null : splitCommand(quiet));
  return command ? { kind: 'exe', command } : undefined;
}

function parseInstallDate(v) {
  const s = String(v || '').trim();
  const m = /^(\d{4})-?(\d{2})-?(\d{2})$/.exec(s);
  if (!m) return undefined;
  const d = new Date(`${m[1]}-${m[2]}-${m[3]}T00:00:00Z`);
  return Number.isNaN(d.getTime()) || d.toISOString().slice(0, 10) !== `${m[1]}-${m[2]}-${m[3]}` ? undefined : `${m[1]}-${m[2]}-${m[3]}`;
}

async function windowsExecutables(ctx, installDir, displayIcon) {
  const out = [];
  const seen = new Set();
  const add = (p) => {
    const k = p.toLowerCase();
    if (!seen.has(k) && out.length < MAX_EXES) {
      seen.add(k);
      out.push(p);
    }
  };
  if (installDir) {
    try {
      const names = (await fsOf(ctx).promises.readdir(installDir)).filter((n) => /\.exe$/i.test(n) && !isGenericExe(n)).sort();
      for (const n of names) add(path.win32.join(installDir, n));
    } catch {
      // not there or not readable
    }
  }
  const icon = cleanDir(String(displayIcon || '').replace(/,\s*-?\d+\s*$/, ''), 'win32');
  if (icon && /\.exe$/i.test(icon) && !isGenericExe(path.win32.basename(icon))) add(icon);
  return out;
}

async function listWindows(ctx) {
  const rows = parseJsonRows(await safePs(ctx, REGISTRY_SCRIPT));
  if (rows === null) {
    if (ctx.log) ctx.log('program list: the registry query printed something that is not JSON; no programs listed');
    return [];
  }
  const out = [];
  const seen = new Set();
  for (const row of rows) {
    const name = clean(row.name);
    if (!name || Number(row.systemComponent) === 1) continue;
    if (clean(row.parentKeyName) || clean(row.releaseType)) continue; // an update or hotfix, not a program
    const installDir = cleanDir(row.installLocation, 'win32');
    const version = clean(row.version);
    const dedupe = [name.toLowerCase(), version, (installDir || '').toLowerCase()].join('|');
    if (seen.has(dedupe)) continue; // the same program under HKLM, WOW6432Node and HKCU
    seen.add(dedupe);
    const kb = Number(row.estimatedSize);
    const p = {
      name,
      publisher: clean(row.publisher),
      version,
      executables: await windowsExecutables(ctx, installDir, row.displayIcon),
      source: 'registry',
      isApp: true,
    };
    if (installDir) p.installDir = installDir;
    const installDate = parseInstallDate(row.installDate);
    if (installDate) p.installDate = installDate;
    if (Number.isFinite(kb) && kb > 0) p.sizeBytes = Math.round(kb * 1024);
    const uninstall = windowsUninstall(row);
    if (uninstall) p.uninstall = uninstall;
    out.push(p);
  }
  return out;
}

// ---------------------------------------------------------------- darwin

const norm = (s) => String(s).toLowerCase().replace(/[^a-z0-9]/g, '');

function plistValue(text, key) {
  const m = new RegExp(`^ {4}${key}\\s*=\\s*"?([^";\\n]*)"?;`, 'm').exec(text);
  return m ? m[1].trim() : '';
}

async function listDarwin(ctx) {
  const fs = fsOf(ctx);
  const out = [];
  for (const dir of ['/Applications', ctx.home ? path.posix.join(ctx.home, 'Applications') : null]) {
    if (!dir) continue;
    let names;
    try {
      names = (await fs.promises.readdir(dir)).filter((n) => /\.app$/i.test(n)).sort();
    } catch {
      continue;
    }
    for (const n of names) {
      const bundle = path.posix.join(dir, n);
      try {
        if ((await fs.promises.lstat(bundle)).isSymbolicLink()) continue;
      } catch {
        continue;
      }
      const info = (await safeRun(ctx, 'defaults', ['read', path.posix.join(bundle, 'Contents', 'Info')], { timeoutMs: 15000 })) || '';
      const bundleId = clean(plistValue(info, 'CFBundleIdentifier'));
      const exe = clean(plistValue(info, 'CFBundleExecutable'));
      const p = {
        name: clean(n.replace(/\.app$/i, '')) || n,
        publisher: /^com\.apple\./i.test(bundleId) ? 'Apple' : '',
        version: clean(plistValue(info, 'CFBundleShortVersionString')),
        installDir: bundle,
        executables: exe && !/[\\/]/.test(exe) ? [path.posix.join(bundle, 'Contents', 'MacOS', exe)] : [],
        uninstall: { kind: 'app-bundle', ...(bundleId ? { id: bundleId } : {}) },
        source: 'app-bundle',
        isApp: true,
      };
      if (bundleId) p.bundleId = bundleId;
      out.push(p);
    }
  }
  // Homebrew casks: a cask that installed one of these apps is removed with brew; the rest are listed on their own.
  const casks = await safeRun(ctx, 'brew', ['list', '--cask', '--versions'], { timeoutMs: 30000 });
  for (const line of String(casks || '').split(/\r?\n/)) {
    const [token, ...versions] = line.trim().split(/\s+/);
    if (!token || !/^[a-z0-9][a-z0-9@._+-]*$/i.test(token)) continue;
    const uninstall = { kind: 'brew', id: token, command: ['brew', 'uninstall', '--cask', token] };
    const app = out.find((p) => p.source === 'app-bundle' && norm(p.name) === norm(token));
    if (app) {
      app.uninstall = uninstall;
      continue;
    }
    out.push({ name: clean(token), publisher: '', version: clean(versions[0] || ''), executables: [], uninstall, source: 'brew', isApp: true });
  }
  return out;
}

// ---------------------------------------------------------------- linux

const PKG_NAME = /^[a-z0-9][a-z0-9+._-]*$/i;
const APP_DIR = '/usr/share/applications';

async function listDpkg(ctx) {
  const out = await safeRun(ctx, 'dpkg-query', ['-W', '-f', '${Package}\\t${Installed-Size}\\t${Version}\\n']);
  if (out === null) return null;
  const pkgs = [];
  for (const line of out.split(/\r?\n/)) {
    const [name, kb, version] = line.split('\t');
    if (!name || !PKG_NAME.test(name) || !version || !version.trim()) continue;
    const size = Number(kb);
    const p = { name, publisher: '', version: clean(version), executables: [], source: 'dpkg', isApp: false };
    if (Number.isFinite(size) && size > 0) p.sizeBytes = Math.round(size * 1024);
    p.uninstall = { kind: 'pkg-manager', id: name, command: ['apt-get', 'remove', '-y', name] };
    pkgs.push(p);
  }
  return pkgs;
}

async function listRpm(ctx) {
  const out = await safeRun(ctx, 'rpm', ['-qa', '--qf', '%{NAME}\\t%{SIZE}\\t%{VERSION}-%{RELEASE}\\t%{VENDOR}\\n']);
  if (out === null) return null;
  const pkgs = [];
  for (const line of out.split(/\r?\n/)) {
    const [name, size, version, vendor] = line.split('\t');
    if (!name || !PKG_NAME.test(name)) continue;
    const p = { name, publisher: /^\(none\)$/i.test(vendor || '') ? '' : clean(vendor), version: clean(version), executables: [], source: 'rpm', isApp: false };
    if (Number(size) > 0) p.sizeBytes = Math.round(Number(size));
    p.uninstall = { kind: 'pkg-manager', id: name, command: ['rpm', '-e', name] };
    pkgs.push(p);
  }
  return pkgs;
}

// package name -> its .desktop files, from ONE ownership query over everything in /usr/share/applications.
async function desktopOwners(ctx, tool) {
  const owners = new Map();
  let names;
  try {
    names = (await fsOf(ctx).promises.readdir(APP_DIR)).filter((n) => /\.desktop$/.test(n)).sort();
  } catch {
    return owners;
  }
  const files = names.map((n) => `${APP_DIR}/${n}`);
  if (files.length === 0) return owners;
  const add = (pkg, file) => {
    if (!PKG_NAME.test(pkg)) return;
    if (!owners.has(pkg)) owners.set(pkg, []);
    owners.get(pkg).push(file);
  };
  if (tool === 'dpkg') {
    const out = await safeRun(ctx, 'dpkg', ['-S', ...files], { anyExit: true });
    for (const line of String(out || '').split(/\r?\n/)) {
      const m = /^(.+): (\/.+)$/.exec(line);
      if (!m || !files.includes(m[2])) continue;
      for (const pkg of m[1].split(', ')) add(pkg.trim().replace(/:[a-z0-9-]+$/i, ''), m[2]);
    }
  } else {
    // One name per file, in order. If the counts do not line up, trust nothing.
    const out = await safeRun(ctx, 'rpm', ['-qf', '--qf', '%{NAME}\\n', ...files], { anyExit: true });
    const lines = String(out || '').split(/\r?\n/).filter((l) => l.length > 0);
    if (lines.length === files.length) lines.forEach((l, i) => add(l.trim(), files[i]));
  }
  return owners;
}

// Visible launcher? And which binaries does its Exec= line start? (Only these two keys are read.)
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
  if (!/[\u0000-\u001f]/.test(first) && first) {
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
  const bin = u.includes('i');
  const k = bin ? 1024 : 1000;
  const pow = { b: 0, byte: 0, bytes: 0, kb: 1, kib: 1, mb: 2, mib: 2, gb: 3, gib: 3, tb: 4, tib: 4 }[u];
  return Math.round(Number(m[1]) * k ** pow);
}

const SNAP_PLATFORM = /^(core\d*|snapd|bare|gtk-common-themes|gnome-[\d-]+|gtk-[\d-]+-themes|kde-frameworks-[\w-]+|mesa-[\w-]+|qt\d+[\w-]*)$/;

async function listFlatpak(ctx) {
  const out = await safeRun(ctx, 'flatpak', ['list', '--app', '--columns=application,size']);
  const apps = [];
  for (const line of String(out || '').split(/\r?\n/)) {
    const [id, size] = line.split('\t');
    if (!id || !/^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)+$/.test(id.trim())) continue; // skips a header line
    const p = { name: id.trim(), publisher: '', version: '', executables: [], source: 'flatpak', isApp: true };
    const bytes = parseHumanSize(size);
    if (bytes !== undefined) p.sizeBytes = bytes;
    p.uninstall = { kind: 'pkg-manager', id: p.name, command: ['flatpak', 'uninstall', '-y', p.name] };
    apps.push(p);
  }
  return apps;
}

async function listSnap(ctx) {
  const out = await safeRun(ctx, 'snap', ['list']);
  const apps = [];
  for (const line of String(out || '').split(/\r?\n/)) {
    const f = line.trim().split(/\s+/);
    if (f.length < 5 || f[0] === 'Name' || !PKG_NAME.test(f[0])) continue;
    const notes = f.slice(5);
    if (notes.includes('disabled')) continue; // an old revision kept for rollback
    const platform = SNAP_PLATFORM.test(f[0]) || notes.includes('base') || notes.includes('snapd');
    apps.push({
      name: f[0],
      publisher: clean(f[4].replace(/[✓*]+$/, '')),
      version: clean(f[1]),
      executables: [],
      uninstall: { kind: 'pkg-manager', id: f[0], command: ['snap', 'remove', f[0]] },
      source: 'snap',
      isApp: !platform,
    });
  }
  return apps;
}

async function listLinux(ctx) {
  let tool = 'dpkg';
  let pkgs = await listDpkg(ctx);
  if (pkgs === null) {
    tool = 'rpm';
    pkgs = await listRpm(ctx);
  }
  pkgs = pkgs || [];
  // dpkg and rpm list every library: only a package that owns a visible launcher is a program the user runs.
  if (pkgs.length > 0) {
    const owners = await desktopOwners(ctx, tool);
    const fs = fsOf(ctx);
    for (const p of pkgs) {
      const files = owners.get(p.name);
      if (!files) continue;
      const found = new Set();
      let visible = false;
      for (const f of files) {
        const d = await readDesktop(ctx, f);
        if (d.visible) visible = true;
        for (const b of d.binaries) {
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
  return [...pkgs, ...await listFlatpak(ctx), ...await listSnap(ctx)];
}

// ---------------------------------------------------------------- listPrograms

async function listPrograms(ctx) {
  let programs = [];
  try {
    if (ctx.platform === 'win32') programs = await listWindows(ctx);
    else if (ctx.platform === 'darwin') programs = await listDarwin(ctx);
    else if (ctx.platform === 'linux') programs = await listLinux(ctx);
  } catch (e) {
    if (ctx.log) ctx.log(`program list failed: ${e.message}`);
    programs = [];
  }
  registerExecutables(ctx, programs);
  return programs;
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
  const root = platform === 'win32' ? `${systemDrive(ctx)}:\\` : '/';
  return isInScope(root, ctx.scope, opts) ? { ok: true } : { ok: false, why: 'system volume outside the run scope' };
}

function buildAction(p) {
  const u = p.uninstall;
  if (!u) return null;
  return { type: 'uninstall', reversible: false, kind: u.kind, ...(u.id ? { id: u.id } : {}), ...(u.command ? { command: [...u.command] } : {}), name: p.name };
}

async function scanPrograms(ctx) {
  const programs = await listPrograms(ctx);
  const now = nowMs(ctx);
  const findings = [];
  for (const p of programs) {
    try {
      if (isExcluded(p)) continue;
      if (ctx.platform === 'linux' && !p.isApp) continue; // dpkg and rpm list every library
      const action = buildAction(p);
      const actions = action ? [action] : [];
      const gate = canUninstall(p, ctx, actions);
      if (!gate.ok) {
        if (ctx.log) ctx.log(`program ${p.name} left out: ${gate.why}`);
        continue;
      }

      const lu = await lastUsed(p, ctx);
      const installedMs = p.installDate ? Date.parse(`${p.installDate}T00:00:00Z`) : NaN;
      let title;
      const reasons = [];
      if (lu.at) {
        if (now - lu.at.getTime() < UNUSED_DAYS * DAY_MS) continue;
        title = `Unused program: ${p.name} (last run ${agoText(lu.at.getTime(), now)}, confidence: ${lu.confidence})`;
        reasons.push(`Last run about ${lu.at.toISOString().slice(0, 10)} (${lu.source}), ${agoText(lu.at.getTime(), now)}; confidence ${lu.confidence}.`);
      } else {
        // No record is not proof of disuse: only said about programs installed long enough ago to have one.
        if (!(Number.isFinite(installedMs) && now - installedMs >= UNUSED_DAYS * DAY_MS)) continue;
        title = `Program with no usage record found: ${p.name} (installed ${agoText(installedMs, now)}, confidence: low)`;
        reasons.push(`No usage record found (checked: ${sourcesChecked(ctx.platform).join(', ') || 'none available'}). A missing record does not show the program is idle.`);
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
        reasons.unshift(`Remove it by hand: ${BY_HAND[ctx.platform] || "the system's app list"}; pc-care found no way to uninstall it.`);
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
        confidence: lu.confidence,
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
      if (partial) f.partial = true;
      if (needsRoot(p) && !ctx.isAdmin) f.needsAdmin = true;
      findings.push(f);
    } catch (e) {
      if (ctx.log) ctx.log(`program ${p && p.name} failed: ${e.message}`);
    }
  }
  return findings;
}

module.exports = { listPrograms, scanPrograms, isExcluded, splitCommand, REGISTRY_SCRIPT, UNUSED_DAYS };
