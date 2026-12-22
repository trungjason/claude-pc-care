'use strict';
// What starts by itself (spec 8.1). Read-only: it lists what the OS records and never changes, loads or runs an
// entry. A command in an entry can have been written by any program, so no path taken from one is touched here:
// no lstat, hash or realpath. quickHints asks only for signatures, which refuse network and odd paths themselves.
//   listPersistenceDetailed(ctx) -> { items, complete, failed: string[], needsAdmin: string[] }
//   listPersistence(ctx)         -> its items
//   quickHintsDetailed(ctx)      -> { findings, notes, partial }: for the disk scan
//   quickHints(ctx)              -> its findings
// Entry = { kind, name, location, command, path?, target?, enabled, reenable, networkPath? }
//   kind: run-key, startup-folder, scheduled-task, service, wmi, launch-agent, launch-daemon, cron, systemd,
//         autostart-desktop, shell-rc
//   command: secrets masked, cut to 300 characters. path: the program started; target: the script or library a
//   hosting program loads. Both are left out when the command does not say for sure.
//   reenable: what is needed to put the entry back as it was. It holds no command text.
// `complete` is false, and `failed` says what was not checked, whenever a source could not be read: a failed
// query is never "nothing found". needsAdmin names what only an elevated scan can read.
const path = require('path');
const crypto = require('crypto');
const { runPs, runTool, parseJson, envGet, PS_HEADER } = require('../disk/lastused');
const { signatureOfDetailed, pathRefusal } = require('../../signature');
const { findingId } = require('../../findings');
const { cleanText } = require('../../text');
const { maskSecrets, readSmall, fsOf, gone, MAX_FILE } = require('./common');
const { winCommand, targetOf, expandWin, baseName, posixWords, posixProgram } = require('./command');

const MAX_LIST = 16 << 20;
const QUERY_MS = 60000;
const HINT_LIMIT_MS = 60000;
const MAX_HINT_FILES = 100;

// One statement a line: the script is fed to PowerShell on stdin. A section that fails leaves its list null.
const PERSISTENCE_SCRIPT = [
  ...PS_HEADER,
  '$runKeys = $null; $approved = $null; $startup = $null; $tasks = $null; $services = $null; $netDrives = $null; $errors = @()',
  "$cv = 'SOFTWARE\\Microsoft\\Windows\\CurrentVersion'",
  '$keys = @("HKCU:\\$cv\\Run", "HKCU:\\$cv\\RunOnce", "HKLM:\\$cv\\Run", "HKLM:\\$cv\\RunOnce", "HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run", "HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\RunOnce")',
  "try { $runKeys = @(foreach ($k in $keys) { if (Test-Path -LiteralPath $k) { try { $i = Get-Item -LiteralPath $k -ErrorAction Stop; foreach ($n in $i.GetValueNames()) { if ($n) { [pscustomobject]@{ key = $k.Replace(':', ''); name = $n; value = [string]$i.GetValue($n, $null, 'DoNotExpandEnvironmentNames') } } } } catch { $errors += 'Run keys' } } }) } catch { }",
  "try { $approved = @(foreach ($h in 'HKCU', 'HKLM') { foreach ($s in 'Run', 'Run32', 'StartupFolder') { $k = \"${h}:\\$cv\\Explorer\\StartupApproved\\$s\"; if (Test-Path -LiteralPath $k) { try { $i = Get-Item -LiteralPath $k -ErrorAction Stop; foreach ($n in $i.GetValueNames()) { $v = $i.GetValue($n); if ($v -is [byte[]]) { [pscustomobject]@{ key = \"$h\\$s\"; name = $n; data = [Convert]::ToBase64String($v) } } } } catch { $errors += 'StartupApproved (enabled state)' } } } }) } catch { }",
  "try { $shell = New-Object -ComObject WScript.Shell; $startup = @(foreach ($pair in @(@('user', 'Startup'), @('common', 'CommonStartup'))) { $dir = [Environment]::GetFolderPath($pair[1]); if (-not $dir -or $dir.StartsWith('\\\\')) { $errors += 'Startup folders' } elseif (Test-Path -LiteralPath $dir) { try { foreach ($f in @(Get-ChildItem -LiteralPath $dir -File -Force -ErrorAction Stop | Where-Object { $_.Name -ne 'desktop.ini' })) { $t = $null; $a = $null; if ($f.Extension -eq '.lnk') { try { $l = $shell.CreateShortcut($f.FullName); $t = [string]$l.TargetPath; $a = [string]$l.Arguments } catch { $errors += 'Startup shortcuts' } } [pscustomobject]@{ folder = $dir; scope = $pair[0]; file = $f.Name; target = $t; args = $a } } } catch { $errors += 'Startup folders' } } }) } catch { }",
  "try { $tasks = @(foreach ($t in @(Get-ScheduledTask -ErrorAction Stop)) { foreach ($a in @($t.Actions)) { [pscustomobject]@{ name = $t.TaskName; folder = $t.TaskPath; state = [string]$t.State; execute = $a.Execute; args = $a.Arguments; classId = $a.ClassId } } }) } catch { }",
  "try { $services = @(Get-CimInstance -ClassName Win32_Service -ErrorAction Stop | ForEach-Object { [pscustomobject]@{ name = $_.Name; display = $_.DisplayName; path = $_.PathName; start = $_.StartMode; delayed = $_.DelayedAutoStart; state = $_.State } }) } catch { }",
  "try { $netDrives = @([System.IO.DriveInfo]::GetDrives() | Where-Object { $_.DriveType -eq 'Network' } | ForEach-Object { $_.Name }) } catch { }",
  'ConvertTo-Json -InputObject ([pscustomobject]@{ runKeys = $runKeys; approved = $approved; startup = $startup; tasks = $tasks; services = $services; netDrives = $netDrives; errors = @($errors) }) -Compress -Depth 4',
].join('\n');

// Needs an elevated PowerShell.
const WMI_SCRIPT = [
  ...PS_HEADER,
  '$consumers = $null',
  "try { $consumers = @(Get-CimInstance -Namespace 'root/subscription' -ClassName __EventConsumer -ErrorAction Stop | ForEach-Object { $c = if ($_.CommandLineTemplate) { $_.CommandLineTemplate } elseif ($_.ExecutablePath) { $_.ExecutablePath } elseif ($_.ScriptFileName) { $_.ScriptFileName } else { [string]$_.ScriptText }; [pscustomobject]@{ name = $_.Name; type = $_.CimClass.CimClassName; command = $c } }) } catch { }",
  'ConvertTo-Json -InputObject ([pscustomobject]@{ consumers = $consumers }) -Compress -Depth 3',
].join('\n');

function collector() {
  const out = { items: [], failed: [], needsAdmin: [] };
  out.fail = (what) => {
    if (!out.failed.includes(what)) out.failed.push(what);
  };
  return out;
}

function entry({ kind, name, location, command, path: program, target, enabled, reenable }) {
  return {
    kind, name, location, command: maskSecrets(command || ''),
    ...(program ? { path: program } : {}), ...(target ? { target } : {}),
    enabled, reenable: { kind, name, location, ...reenable },
  };
}

// ---------------------------------------------------------------- win32

// The file is on another computer: by its form, or on a mapped drive.
function onNetwork(p, drives) {
  if (!p) return false;
  return pathRefusal(p, 'win32') === 'network' || drives.has(p.replace(/^[\\/]{2}\?[\\/]/, '').slice(0, 2).toUpperCase());
}

const SHELLS = new Set(['cmd', 'powershell', 'pwsh', 'conhost', 'forfiles', 'bash', 'wsl', 'svchost', 'java', 'javaw', 'python', 'pythonw', 'mshta', 'msiexec', 'msbuild', 'installutil', 'regasm', 'explorer', 'pcalua']);
const LOADERS = new Set(['rundll32', 'regsvr32', 'wscript', 'cscript']);

function inSystemFolder(p, env) {
  const under = (child, root) => child.startsWith(`${path.win32.normalize(root).toLowerCase()}\\`);
  const n = path.win32.normalize(p).toLowerCase();
  const root = envGet(env, 'SystemRoot') || 'C:\\Windows';
  const system32 = path.win32.join(root, 'System32');
  // folders inside System32 that users can write to
  if (['spool', 'Tasks'].some((d) => under(n, path.win32.join(system32, d)))) return false;
  if (path.win32.dirname(n) === path.win32.normalize(root).toLowerCase()) return true;
  const roots = [system32, path.win32.join(root, 'SysWOW64'), envGet(env, 'ProgramFiles') || 'C:\\Program Files', envGet(env, 'ProgramFiles(x86)') || 'C:\\Program Files (x86)'];
  return roots.some((r) => under(n, r));
}

// A task under \Microsoft\ is Windows' own only when everything it runs can be seen to be in a system folder:
// the folder name alone is anyone's to use.
function windowsOwnTask(folder, run, env) {
  if (!String(folder).toLowerCase().startsWith('\\microsoft\\') || !run.path || !inSystemFolder(run.path, env)) return false;
  const name = baseName(run.path);
  if (SHELLS.has(name)) return false;
  return !LOADERS.has(name) || (!!run.target && inSystemFolder(run.target, env));
}

// StartupApproved: the low bit of the first byte means switched off.
const switchedOff = (data) => (Buffer.from(data, 'base64')[0] & 1) === 1;

async function readWin(ctx, out) {
  const env = ctx.env || {};
  const r = await runPs(ctx, PERSISTENCE_SCRIPT, QUERY_MS, { maxOutput: MAX_LIST });
  const j = r.ok ? parseJson(r.out) : { ok: false };
  if (!j.ok || !j.value || typeof j.value !== 'object') {
    out.fail(`autostart query: ${r.why || 'query failed'}`);
    return;
  }
  const v = j.value;
  const list = (key, label, { never = false } = {}) => {
    const rows = v[key];
    // Windows always has tasks and services: an empty list is a failed query
    if (!Array.isArray(rows) || (never && rows.length === 0)) {
      out.fail(label);
      return [];
    }
    return rows.filter((x) => x !== null && x !== undefined);
  };
  const runKeys = list('runKeys', 'Run keys');
  const approved = new Map(list('approved', 'StartupApproved (enabled state)').map((a) => [`${a.key}\0${String(a.name).toLowerCase()}`, a.data]));
  const startup = list('startup', 'Startup folders');
  const tasks = list('tasks', 'scheduled tasks', { never: true });
  const services = list('services', 'services', { never: true });
  const drives = new Set(list('netDrives', 'network drives').map((d) => String(d).slice(0, 2).toUpperCase()));
  for (const e of [].concat(v.errors || [])) out.fail(String(e));

  const add = (row) => {
    const e = entry(row);
    if (onNetwork(e.path, drives) || onNetwork(e.target, drives)) e.networkPath = true;
    out.items.push(e);
  };
  const state = (key, name) => {
    const data = approved.get(`${key}\0${String(name).toLowerCase()}`);
    return { enabled: !data || !switchedOff(data), reenable: { approvedKey: key, approved: data || null } };
  };

  for (const k of runKeys) {
    const location = String(k.key);
    const hive = location.slice(0, 4);
    const once = /\\RunOnce$/i.test(location);
    const s = once ? { enabled: true, reenable: {} } : state(`${hive}\\${/\\WOW6432Node\\/i.test(location) ? 'Run32' : 'Run'}`, k.name);
    const cmd = winCommand(k.value, env);
    add({ kind: 'run-key', name: String(k.name), location, command: k.value, path: cmd.path, target: cmd.target, ...s });
  }

  for (const f of startup) {
    const full = path.win32.join(String(f.folder), String(f.file));
    let command = full;
    let program;
    let target;
    if (/\.lnk$/i.test(f.file)) {
      if (f.target) {
        const linked = expandWin(f.target, env);
        const args = expandWin(f.args || '', env);
        command = `"${linked}" ${args}`.trim();
        program = linked;
        target = targetOf(linked, args);
      }
    } else if (/\.(exe|com|scr|pif|bat|cmd|vbs|vbe|js|ps1|wsf|hta)$/i.test(f.file)) {
      program = full;
    }
    const s = state(`${f.scope === 'common' ? 'HKLM' : 'HKCU'}\\StartupFolder`, f.file);
    add({ kind: 'startup-folder', name: String(f.file), location: String(f.folder), command, path: program, target, ...s });
  }

  for (const t of tasks) {
    let run = {};
    let command = t.classId ? `COM handler ${t.classId}` : '';
    if (t.execute) {
      // the program and its arguments arrive apart: the program is one path, spaces and all
      const program = expandWin(t.execute, env).trim().replace(/^"(.*)"$/, '$1');
      const args = expandWin(t.args || '', env);
      run = { path: /^([A-Za-z]:[\\/]|\\\\|\/\/)/.test(program) ? program : undefined, target: targetOf(program, args) };
      command = `${program} ${args}`.trim();
    }
    if (windowsOwnTask(t.folder, run, env)) continue;
    add({
      kind: 'scheduled-task', name: String(t.name), location: String(t.folder), command, path: run.path, target: run.target,
      enabled: t.state !== 'Disabled', reenable: { state: String(t.state) },
    });
  }

  for (const s of services) {
    const cmd = winCommand(s.path || '', env);
    add({
      kind: 'service', name: String(s.name), location: 'Win32_Service', command: s.path || '', path: cmd.path, target: cmd.target,
      enabled: s.start !== 'Disabled', reenable: { startType: String(s.start), delayed: s.delayed === true },
    });
  }

  if (!ctx.isAdmin) {
    out.needsAdmin.push('WMI event subscriptions');
    return;
  }
  const w = await runPs(ctx, WMI_SCRIPT, QUERY_MS, { maxOutput: MAX_LIST });
  const k = w.ok ? parseJson(w.out) : { ok: false };
  if (!k.ok || !k.value || !Array.isArray(k.value.consumers)) {
    out.fail('WMI event subscriptions');
    return;
  }
  for (const c of k.value.consumers) {
    // a script consumer's text is code, not a command line
    const cmd = c.type === 'ActiveScriptEventConsumer' ? {} : winCommand(c.command || '', env);
    add({
      kind: 'wmi', name: String(c.name), location: 'root/subscription', command: c.command || '', path: cmd.path, target: cmd.target,
      enabled: true, reenable: { consumerType: String(c.type) },
    });
  }
}

// ---------------------------------------------------------------- darwin and linux

const lineHash = (line) => crypto.createHash('sha256').update(line).digest('hex');

async function namesIn(ctx, dir, label, out) {
  try {
    return (await fsOf(ctx).promises.readdir(dir)).map(String).sort();
  } catch (e) {
    if (!gone(e)) out.fail(`${label}: could not be read`);
    return [];
  }
}

async function readCrontab(ctx, out) {
  const r = await runTool(ctx, 'crontab', ['-l']);
  if (!r.ok) {
    if (!r.absent && !/no crontab for/i.test(r.stderr || '')) out.fail(`crontab: ${r.why}`);
    return;
  }
  r.out.split(/\r?\n/).forEach((line, i) => {
    const m = /^\s*(@\w+|(?:[\d*/,-]+|[A-Za-z]{3}(?:[,-][A-Za-z]{3})*)(?:\s+(?:[\d*/,-]+|[A-Za-z]{3}(?:[,-][A-Za-z]{3})*)){4})\s+(.*\S)\s*$/.exec(line);
    if (!m) return; // a comment, a setting or a blank line
    const run = posixProgram(posixWords(m[2]));
    out.items.push(entry({
      kind: 'cron', name: `crontab line ${i + 1}`, location: 'crontab', command: line.trim(), path: run.path, target: run.target,
      enabled: true, reenable: { line: i + 1, sha256: lineHash(line) },
    }));
  });
}

// ---- plists

const ENTITIES = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'" };
const unescapeXml = (s) => s.replace(/&(#x?[0-9a-fA-F]+|\w+);/g, (all, e) => {
  if (e[0] !== '#') return ENTITIES[e] || all;
  const code = e[1] === 'x' ? parseInt(e.slice(2), 16) : Number(e.slice(1));
  return code <= 0x10ffff ? String.fromCodePoint(code) : all;
});

// The XML plist plutil prints -> its value; null when it is not one.
function parsePlist(xml) {
  const tokens = String(xml).match(/<[^>]*>|[^<]+/g) || [];
  let at = tokens.findIndex((t) => /^<plist[\s>]/.test(t)) + 1;
  if (at === 0) return null;
  const next = () => {
    while (at < tokens.length && !tokens[at].startsWith('<') && !tokens[at].trim()) at++;
    return tokens[at++];
  };
  const textUntil = (tag) => {
    let s = '';
    while (at < tokens.length && tokens[at] !== `</${tag}>`) s += tokens[at++];
    at++;
    return unescapeXml(s);
  };
  const value = (token, depth) => {
    const m = /^<(\w+)[^>]*?(\/?)>$/.exec(token || '');
    if (!m || depth > 20) throw new Error('not a plist');
    const [, tag, empty] = m;
    if (tag === 'true' || tag === 'false') return tag === 'true';
    if (tag === 'dict' || tag === 'array') {
      const box = tag === 'dict' ? Object.create(null) : [];
      if (empty) return box;
      for (let t = next(); t !== `</${tag}>`; t = next()) {
        if (tag === 'array') box.push(value(t, depth + 1));
        else if (t === '<key>') {
          const key = textUntil('key');
          box[key] = value(next(), depth + 1);
        } else throw new Error('not a plist');
      }
      return box;
    }
    return empty ? '' : textUntil(tag);
  };
  try {
    return value(next(), 0);
  } catch {
    return null;
  }
}

// Labels switched off by `launchctl disable`, which the plist does not show. null when the list cannot be read.
async function disabledLabels(ctx, domain) {
  const r = await runTool(ctx, 'launchctl', ['print-disabled', domain]);
  if (!r.ok || !r.out.includes('{')) return null;
  const out = new Map();
  for (const m of r.out.matchAll(/"([^"]+)"\s*=>\s*(disabled|enabled|true|false)/g)) out.set(m[1], m[2] === 'disabled' || m[2] === 'true');
  return out;
}

async function readDarwin(ctx, out) {
  const home = ctx.home;
  const uid = ctx.uid !== undefined ? ctx.uid : typeof process.getuid === 'function' ? process.getuid() : null;
  const places = [
    ...(home ? [['launch-agent', path.posix.join(home, 'Library', 'LaunchAgents'), `user/${uid}`, '~/Library/LaunchAgents']] : []),
    ['launch-agent', '/Library/LaunchAgents', `user/${uid}`, '/Library/LaunchAgents'],
    ['launch-daemon', '/Library/LaunchDaemons', 'system', '/Library/LaunchDaemons'],
  ];
  if (!home) out.fail('~/Library/LaunchAgents: home folder unknown');
  const overrides = new Map();
  for (const [kind, dir, domain, label] of places) {
    for (const n of await namesIn(ctx, dir, label, out)) {
      if (!n.endsWith('.plist')) continue;
      const location = path.posix.join(dir, n);
      try {
        if ((await fsOf(ctx).promises.stat(location)).size > MAX_FILE) {
          out.fail(`${cleanText(n)}: larger than 1 MB, not read`);
          continue;
        }
      } catch {
        out.fail(`${cleanText(n)}: could not be read`);
        continue;
      }
      // to standard output: the file itself is not converted
      const r = await runTool(ctx, 'plutil', ['-convert', 'xml1', '-o', '-', '--', location]);
      const plist = r.ok ? parsePlist(r.out) : null;
      if (!plist || typeof plist !== 'object') {
        out.fail(`${cleanText(n)}: could not be read`);
        continue;
      }
      const args = Array.isArray(plist.ProgramArguments) ? plist.ProgramArguments.filter((a) => typeof a === 'string') : [];
      const words = args.length ? args : typeof plist.Program === 'string' ? [plist.Program] : [];
      if (typeof plist.Program === 'string' && words.length) words[0] = plist.Program; // Program is what runs
      const run = posixProgram(words);
      const name = typeof plist.Label === 'string' ? plist.Label : n.slice(0, -'.plist'.length);
      if (!overrides.has(domain)) overrides.set(domain, await disabledLabels(ctx, domain));
      const off = overrides.get(domain);
      if (!off) out.fail('launchctl disabled list (enabled state)');
      const override = off && off.has(name) ? off.get(name) : null;
      const disabledKey = plist.Disabled === true;
      out.items.push(entry({
        kind, name, location, command: words.join(' '), path: run.path, target: run.target,
        enabled: override === null ? !disabledKey : !override, reenable: { disabledKey, override },
      }));
    }
  }
  await readCrontab(ctx, out);
  out.fail('login items: not read');
}

const UNIT = /^(\S+\.(?:service|timer|socket|path|mount|automount|target))\s+\S/;

async function readUnits(ctx, out, scope) {
  const user = scope === 'user' ? ['--user'] : [];
  const label = `systemd ${scope} units`;
  const r = await runTool(ctx, 'systemctl', [...user, 'list-unit-files', '--state=enabled', '--no-pager']);
  if (!r.ok) {
    if (!r.absent) out.fail(`${label}: ${r.why}`);
    return;
  }
  const units = r.out.split(/\r?\n/).map((l) => UNIT.exec(l)).filter(Boolean).map((m) => m[1]).filter((u) => !u.startsWith('-'));
  // a running system always has enabled units; a user may have none
  if (units.length === 0 && scope === 'system') out.fail(`${label}: nothing returned`);
  const services = units.filter((u) => u.endsWith('.service') && !u.includes('@.'));
  const shown = new Map();
  if (services.length > 0) {
    const s = await runTool(ctx, 'systemctl', [...user, 'show', '--property=Id,FragmentPath,ExecStart', '--no-pager', '--', ...services], { maxOutput: MAX_LIST });
    if (!s.ok) out.fail(`${label} (commands): ${s.why}`);
    for (const block of s.out.split(/\r?\n\r?\n/)) {
      const id = /^Id=(.*)$/m.exec(block);
      const exec = /^ExecStart=\{ path=(.*?) ; argv\[\]=(.*?) ; ignore_errors=/m.exec(block);
      const fragment = /^FragmentPath=(.*)$/m.exec(block);
      if (id) shown.set(id[1], { program: exec && exec[1], command: exec && exec[2], fragment: fragment && fragment[1] });
    }
  }
  for (const name of units) {
    const s = shown.get(name) || {};
    const run = s.program ? posixProgram([s.program, ...(posixWords(s.command) || []).slice(1)]) : {};
    out.items.push(entry({
      kind: 'systemd', name, location: s.fragment || label, command: s.command || '', path: run.path, target: run.target,
      enabled: true, reenable: { scope },
    }));
  }
}

async function readDesktopFiles(ctx, out) {
  if (!ctx.home) return;
  const dir = path.posix.join(envGet(ctx.env, 'XDG_CONFIG_HOME') || path.posix.join(ctx.home, '.config'), 'autostart');
  for (const n of await namesIn(ctx, dir, '~/.config/autostart', out)) {
    if (!n.endsWith('.desktop')) continue;
    const location = path.posix.join(dir, n);
    const r = await readSmall(ctx, location);
    if (r.text === undefined) {
      if (r.why) out.fail(`${cleanText(n)}: ${r.why}`);
      continue;
    }
    const keys = {};
    let inEntry = false;
    for (const raw of r.text.split(/\r?\n/)) {
      const line = raw.trim();
      if (line.startsWith('[')) inEntry = line === '[Desktop Entry]';
      const m = inEntry && /^(Name|Exec|Hidden|X-GNOME-Autostart-enabled)\s*=\s*(.*)$/.exec(line);
      if (m && keys[m[1]] === undefined) keys[m[1]] = m[2];
    }
    const run = posixProgram(posixWords(keys.Exec || ''));
    const hidden = keys.Hidden === 'true';
    const gnomeOff = keys['X-GNOME-Autostart-enabled'] === 'false';
    out.items.push(entry({
      kind: 'autostart-desktop', name: maskSecrets(keys.Name || n), location, command: keys.Exec || '', path: run.path, target: run.target,
      enabled: !hidden && !gnomeOff, reenable: { hidden: keys.Hidden || null, gnomeEnabled: keys['X-GNOME-Autostart-enabled'] || null },
    }));
  }
}

// Lines of a shell start-up file that fetch from the network or decode a hidden payload.
const FETCHES = /(?<![\w-])(curl|wget|nc|ncat)(?![\w-])|(?<![\w-])base64\s+(?:-\w*[dD]\w*|--decode)/;

async function readShellFiles(ctx, out) {
  if (!ctx.home) {
    out.fail('shell start-up files: home folder unknown');
    return;
  }
  for (const n of ['.bashrc', '.zshrc', '.profile']) {
    const location = path.posix.join(ctx.home, n);
    const r = await readSmall(ctx, location);
    if (r.text === undefined) {
      if (r.why) out.fail(`${n}: ${r.why}`);
      continue;
    }
    r.text.split('\n').forEach((raw, i) => {
      const line = raw.replace(/\r$/, '');
      if (line.trim().startsWith('#') || !FETCHES.test(line)) return;
      out.items.push(entry({
        kind: 'shell-rc', name: `${n} line ${i + 1}`, location, command: line.trim(), enabled: true, reenable: { line: i + 1, sha256: lineHash(line) },
      }));
    });
  }
}

async function readLinux(ctx, out) {
  await readUnits(ctx, out, 'system');
  await readUnits(ctx, out, 'user');
  await readCrontab(ctx, out);
  await readDesktopFiles(ctx, out);
  await readShellFiles(ctx, out);
}

async function listPersistenceDetailed(ctx) {
  const out = collector();
  const read = { win32: readWin, darwin: readDarwin, linux: readLinux }[ctx.platform];
  if (read) await read(ctx, out);
  else out.fail(`unsupported platform: ${ctx.platform}`);
  return { items: out.items, complete: out.failed.length === 0, failed: out.failed, needsAdmin: out.needsAdmin };
}

const listPersistence = async (ctx) => (await listPersistenceDetailed(ctx)).items;

// ---------------------------------------------------------------- hints for the disk scan

function writableRoots(ctx) {
  const env = ctx.env || {};
  if (ctx.platform !== 'win32') return [ctx.home, '/tmp', '/private/tmp', '/var/tmp', '/dev/shm', '/Users/Shared'].filter(Boolean);
  const drive = envGet(env, 'SystemDrive') || 'C:';
  const root = envGet(env, 'SystemRoot') || 'C:\\Windows';
  return [
    ctx.home, envGet(env, 'APPDATA'), envGet(env, 'LOCALAPPDATA'), envGet(env, 'TEMP'), envGet(env, 'ProgramData') || `${drive}\\ProgramData`,
    `${drive}\\Users`, path.win32.join(root, 'Temp'),
  ].filter(Boolean);
}

function userWritable(p, ctx) {
  const P = ctx.platform === 'win32' ? path.win32 : path.posix;
  const fold = (s) => (ctx.platform === 'win32' ? P.normalize(s).toLowerCase() : P.normalize(s));
  const n = fold(p.replace(/^[\\/]{2}\?[\\/]/, ''));
  return writableRoots(ctx).some((r) => n.startsWith(`${fold(r).replace(/[\\/]$/, '')}${P.sep}`));
}

// ctx with every command held to what is left of the limit; once it is spent nothing more is started.
function limited(ctx, limitMs) {
  const clock = () => (typeof ctx.clock === 'function' ? ctx.clock() : Date.now());
  const deadline = clock() + limitMs;
  const spent = { code: -1, stdout: '', stderr: '', timedOut: true };
  const within = (call) => (first, ...rest) => {
    const left = deadline - clock();
    if (left <= 0) return Promise.resolve({ ...spent });
    const opts = rest.pop() || {};
    return call(first, ...rest, { ...opts, timeoutMs: Math.min(opts.timeoutMs || left, left) });
  };
  return {
    ...ctx,
    exec: {
      run: within((cmd, args, opts) => ctx.exec.run(cmd, args, opts)),
      ps: within((script, opts) => ctx.exec.ps(script, opts)),
    },
  };
}

function hint(e) {
  return {
    id: findingId('suspicious-hint', [e.kind, e.location, e.name, e.path].join('|')),
    skill: 'disk-cleanup',
    kind: 'suspicious-hint',
    category: 'suspicious-hint',
    title: `Starts automatically and is not signed: ${cleanText(e.name)} (${cleanText(e.path, 200)})`,
    paths: [e.path],
    sizeBytes: 0,
    reasons: ['It starts by itself, its file has no signature, and it sits in a folder any program can write to. This alone does not make it harmful.'],
    actions: [],
  };
}

// Autostart entries whose program is unsigned and in a folder the user can write to. Never more than a minute.
async function quickHintsDetailed(ctx, { limitMs = HINT_LIMIT_MS } = {}) {
  // on linux a signature only says which package owns a file: there is no "unsigned" to find
  if (ctx.platform !== 'win32' && ctx.platform !== 'darwin') return { findings: [], notes: [], partial: false };
  const bounded = limited(ctx, Math.min(limitMs, HINT_LIMIT_MS));
  const list = await listPersistenceDetailed(bounded);
  const all = list.items.filter((e) => e.enabled && e.path && !e.networkPath && userWritable(e.path, ctx));
  const files = [...new Set(all.map((e) => e.path))];
  const signed = await signatureOfDetailed(files.slice(0, MAX_HINT_FILES), bounded);
  // only an explicit 'unsigned': not knowing is not the same
  const findings = all.filter((e) => (signed.map.get(e.path) || {}).status === 'unsigned').map(hint);
  const missed = [...list.failed.filter((f) => f !== 'login items: not read'), ...signed.failed];
  if (files.length > MAX_HINT_FILES) missed.push(`${files.length - MAX_HINT_FILES} files over the limit`);
  const notes = missed.length ? [`The quick look for suspicious programs that start automatically was not complete (${missed.join(', ')}).`] : [];
  return { findings: [...new Map(findings.map((f) => [f.id, f])).values()], notes, partial: notes.length > 0 };
}

const quickHints = async (ctx, options) => (await quickHintsDetailed(ctx, options)).findings;

module.exports = { listPersistence, listPersistenceDetailed, quickHints, quickHintsDetailed, parsePlist, PERSISTENCE_SCRIPT, WMI_SCRIPT };
