'use strict';
// What starts by itself (spec 8.1). Read-only: it lists what the OS records and never changes, loads or runs an
// entry. A command in an entry can have been written by any program, so no path taken from one is touched here:
// no lstat, hash or realpath. quickHints asks only for signatures, which refuse network and odd paths themselves.
//   listPersistenceDetailed(ctx) -> { items, complete, failed: string[], needsAdmin: string[] }
//   listPersistence(ctx)         -> its items
//   quickHintsDetailed(ctx)      -> { findings, notes, partial }: for the disk scan
//   quickHints(ctx)              -> its findings
// Entry = { kind, name, location, command, path?, target?, enabled, reenable, networkPath?, chained?, uncertain?,
//           userClass?, mentions?, suspect?, overlong?, hiddenCommand?, networkFiles?, started?, behind?, unlisted?,
//           windowsActions? }
//   kind: run-key, startup-folder, scheduled-task, service, wmi, launch-agent, launch-daemon, cron, systemd,
//         autostart-desktop, shell-rc
//   command: as written (variables not filled in), shown by the allow-list of lib/mask.js, cut to 300 characters with a mark.
//   path: the program started; target: the script or library a hosting program loads. Each is one clean file path, or left out.
//   chained (runs more than one thing), uncertain (not understood, see command.js): never clear such an entry, or
//   one with userClass (a COM class the user's own registry overrides), by the signature of its path alone.
//   suspect: the command is encoded or downloads what it runs (suspect.js, judged before masking). overlong: it is
//   too long for that to be judged whole. hiddenCommand: it held characters that cannot be seen.
//   windowsActions: how many further actions a task has that are Windows' own and have no row.
//   mentions: up to five further clean paths the command names, to be looked at. networkFiles: those of path, target
//   and mentions that are on another computer. behind: files the command names behind the cut, for display only,
//   and started those of all of them that are what it starts;
//   unlisted: how many more files there are than mentions and behind hold.
//   enabled: null when the previous state could not be read or is not a known one (reenable.stateKnown false);
//   such an entry must not be switched off.
//   reenable: what is needed to put the entry back as it was. It holds no command text. reenable.internal is for
//   matching a line again only: never printed, never part of an evidence bundle.
// `complete` is false, and `failed` says what was not checked, whenever a source could not be read: a failed
// query is never "nothing found". needsAdmin names what only an elevated scan can read.
const path = require('path');
const crypto = require('crypto');
const { runPs, runTool, parseJson, envGet, PS_HEADER } = require('../disk/lastused');
const { signatureOfDetailed, pathRefusal } = require('../../signature');
const { findingId } = require('../../findings');
const { cleanText, holdsHidden } = require('../../text');
const { suspect, overlong } = require('./suspect');
const { maskText, maskCommand, maskList, joinMasked, shownLine, readSmall, fsOf, gone, MAX_FILE } = require('./common');
const { winCommand, winParts, expandWin, cleanWin, inSystemFolder, baseName, posixWords, posixProgram, posixLine } = require('./command');

const MAX_LIST = 16 << 20;
const QUERY_MS = 60000;
const HINT_LIMIT_MS = 60000;
const MAX_HINT_FILES = 100;

// One statement a line: the script is fed to PowerShell on stdin. A section that fails leaves its list null.
const PERSISTENCE_SCRIPT = [
  ...PS_HEADER,
  '$runKeys = $null; $approved = $null; $startup = $null; $tasks = $null; $classes = $null; $services = $null; $netDrives = $null; $errors = @()',
  "$cv = 'SOFTWARE\\Microsoft\\Windows\\CurrentVersion'",
  '$keys = @("HKCU:\\$cv\\Run", "HKCU:\\$cv\\RunOnce", "HKLM:\\$cv\\Run", "HKLM:\\$cv\\RunOnce", "HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run", "HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\RunOnce")',
  "try { $runKeys = @(foreach ($k in $keys) { if (Test-Path -LiteralPath $k) { try { $i = Get-Item -LiteralPath $k -ErrorAction Stop; foreach ($n in $i.GetValueNames()) { [pscustomobject]@{ key = $k.Replace(':', ''); name = [string]$n; value = [string]$i.GetValue($n, $null, 'DoNotExpandEnvironmentNames') } } } catch { $errors += 'Run keys' } } }) } catch { }",
  "try { $approved = @(foreach ($h in 'HKCU', 'HKLM') { foreach ($s in 'Run', 'Run32', 'StartupFolder') { $k = \"${h}:\\$cv\\Explorer\\StartupApproved\\$s\"; if (Test-Path -LiteralPath $k) { try { $i = Get-Item -LiteralPath $k -ErrorAction Stop; foreach ($n in $i.GetValueNames()) { $v = $i.GetValue($n); if ($v -is [byte[]]) { [pscustomobject]@{ key = \"$h\\$s\"; name = $n; data = [Convert]::ToBase64String($v) } } } } catch { $errors += 'StartupApproved (enabled state)' } } } }) } catch { }",
  "try { $shell = New-Object -ComObject WScript.Shell; $startup = @(foreach ($pair in @(@('user', 'Startup'), @('common', 'CommonStartup'))) { $dir = [Environment]::GetFolderPath($pair[1]); if (-not $dir -or $dir.StartsWith('\\\\')) { $errors += 'Startup folders' } elseif (Test-Path -LiteralPath $dir) { try { foreach ($f in @(Get-ChildItem -LiteralPath $dir -File -Force -ErrorAction Stop | Where-Object { $_.Name -ne 'desktop.ini' })) { $t = $null; $a = $null; if ($f.Extension -eq '.lnk') { try { $l = $shell.CreateShortcut($f.FullName); $t = [string]$l.TargetPath; $a = [string]$l.Arguments } catch { $errors += 'Startup shortcuts' } } [pscustomobject]@{ folder = $dir; scope = $pair[0]; file = $f.Name; target = $t; args = $a } } } catch { $errors += 'Startup folders' } } }) } catch { }",
  "try { $tasks = @(foreach ($t in @(Get-ScheduledTask -ErrorAction Stop)) { foreach ($a in @($t.Actions)) { [pscustomobject]@{ name = $t.TaskName; folder = $t.TaskPath; state = [string]$t.State; execute = $a.Execute; args = $a.Arguments; classId = $a.ClassId } } }) } catch { }",
  // the class of a COM handler task: what the user's own registry says first, then the machine's, in both views
  // .NET, not the registry provider: resolving a path under CLSID with cmdlets takes seconds each
  "if ($null -ne $tasks) { try { $classes = @(foreach ($id in @($tasks | Where-Object { $_.classId } | ForEach-Object { [string]$_.classId } | Sort-Object -Unique)) { if ($id -match '^\\{[0-9A-Fa-f-]{36}\\}$') { $userKey = $false; $user = @(); $machine = @(); $bad = $false; $scriptlet = $false; $treatAs = $false; foreach ($base in 'HKCU:Software\\Classes\\CLSID', 'HKCU:Software\\Classes\\WOW6432Node\\CLSID', 'HKLM:SOFTWARE\\Classes\\CLSID', 'HKLM:SOFTWARE\\Classes\\WOW6432Node\\CLSID') { try { $own = $base.StartsWith('HKCU'); $hive = $(if ($own) { [Microsoft.Win32.Registry]::CurrentUser } else { [Microsoft.Win32.Registry]::LocalMachine }); $key = $hive.OpenSubKey($base.Substring(5) + \"\\$id\"); if ($key) { if ($own) { $userKey = $true }; if ($key.OpenSubKey('ScriptletURL')) { $scriptlet = $true }; if ($key.OpenSubKey('TreatAs')) { $treatAs = $true }; foreach ($kind in 'InprocServer32', 'LocalServer32') { $server = $key.OpenSubKey($kind); if ($server) { $row = [pscustomobject]@{ kind = $kind; value = [string]$server.GetValue('', $null, 'DoNotExpandEnvironmentNames'); codeBase = [string]$server.GetValue('CodeBase') }; if ($own) { $user += $row } else { $machine += $row } } } } } catch { $bad = $true; $errors += 'COM handler classes' } }; [pscustomobject]@{ id = $id; userKey = $userKey; user = @($user); machine = @($machine); failed = $bad; scriptlet = $scriptlet; treatAs = $treatAs } } }) } catch { } }",
  "try { $services = @(foreach ($s in @(Get-CimInstance -ClassName Win32_Service -ErrorAction Stop)) { $dll = $null; if ($s.PathName -match 'svchost') { foreach ($sub in \"$($s.Name)\\Parameters\", $s.Name) { if (-not $dll) { try { $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey(\"SYSTEM\\CurrentControlSet\\Services\\$sub\"); if ($key) { $dll = [string]$key.GetValue('ServiceDll', $null, 'DoNotExpandEnvironmentNames') } } catch { $errors += 'service libraries' } } } }; [pscustomobject]@{ name = $s.Name; display = $s.DisplayName; path = $s.PathName; start = $s.StartMode; delayed = $s.DelayedAutoStart; state = $s.State; serviceDll = $dll } }) } catch { }",
  "try { $netDrives = @([System.IO.DriveInfo]::GetDrives() | Where-Object { $_.DriveType -eq 'Network' } | ForEach-Object { $_.Name }) } catch { }",
  'ConvertTo-Json -InputObject ([pscustomobject]@{ runKeys = $runKeys; approved = $approved; startup = $startup; tasks = $tasks; classes = $classes; services = $services; netDrives = $netDrives; errors = @($errors) }) -Compress -Depth 4',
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

// entry -> what its command was, as a hash. Kept beside the rows and not in them, so that it is never printed.
const RAW = new WeakMap();
const fingerprintOf = (e) => RAW.get(e);

// entry -> the rows of all actions of its task, itself included.
const GROUPS = new WeakMap();
const actionsOfTask = (e) => GROUPS.get(e) || [e];

// A task can have several actions, and each is a row: all of them together are what the entry runs.
function fingerprintGroups(items) {
  const groups = new Map();
  for (const e of items) {
    const key = [e.kind, e.location, e.name].join('\0');
    groups.set(key, [...(groups.get(key) || []), e]);
  }
  for (const group of groups.values()) {
    const all = crypto.createHash('sha256').update(group.map((e) => RAW.get(e)).sort().join('\n')).digest('hex');
    for (const e of group) {
      RAW.set(e, all);
      GROUPS.set(e, group);
    }
  }
}

const MAX_BEHIND = 10;

// `masked`: the command as maskCommand and the like give it, where masking the text of `command` is not enough.
function entry({ kind, name, location, command, masked, path: program, target, enabled, reenable, chained, uncertain, userClass, mentions, unlisted = 0, further = [] }) {
  // judged here, where the command is still as written: only the label of what was seen is kept
  const odd = kind !== 'shell-rc' && suspect(command);
  const { text, files, started, unnamed, variable, unread, beyond } = shownLine(masked || maskCommand(command || '', { shell: kind === 'shell-rc' }));
  const named = [program, target, ...(mentions || [])];
  const all = files.filter((f) => !named.includes(f));
  const behind = all.slice(0, MAX_BEHIND);
  // started ones are never among "more files": what is not named is said by itself
  const startedMore = unnamed + Math.max(0, started.length - MAX_BEHIND);
  // each file once, whichever of the two readers found it
  const others = new Set([...further, ...all.slice(MAX_BEHIND), ...beyond].filter((f) => !named.includes(f) && !behind.includes(f) && !started.includes(f)));
  const more = others.size + Math.max(0, unlisted - further.length);
  const row = {
    ...(odd ? { suspect: odd } : {}), ...(kind !== 'shell-rc' && overlong(command) ? { overlong: true } : {}),
    ...(holdsHidden(String(command || '').replace(/[\t\r\n]/g, ' ')) ? { hiddenCommand: true } : {}),
    kind, name, location, command: text,
    ...(program ? { path: program } : {}), ...(target ? { target } : {}),
    enabled, reenable: { kind, name, location, ...reenable },
    ...(chained ? { chained: true } : {}), ...(uncertain ? { uncertain: true } : {}), ...(userClass ? { userClass: true } : {}),
    ...(mentions && mentions.length ? { mentions } : {}),
    ...(started.length ? { started: started.slice(0, MAX_BEHIND) } : {}), ...(startedMore ? { startedMore } : {}),
    ...(variable ? { startedVariable: true } : {}), ...(unread ? { startedUnread: true } : {}),
    ...(behind.length ? { behind } : {}), ...(more ? { unlisted: more } : {}),
  };
  RAW.set(row, crypto.createHash('sha256').update(JSON.stringify([command || text, program || '', target || ''])).digest('hex'));
  return row;
}

// ---------------------------------------------------------------- win32

// The file is on another computer: by its form, or on a mapped drive.
function onNetwork(p, drives) {
  if (!p) return false;
  return pathRefusal(p, 'win32') === 'network' || drives.has(p.replace(/^[\\/]{2}\?[\\/]/, '').slice(0, 2).toUpperCase());
}

// The same for a whole command line, so that it is said even when no path can be told from it.
function mentionsNetwork(text, drives) {
  if (/(^|[\s"'=,;])(\\\\(?![?.]\\[A-Za-z]:)[^\\\s"']+\\|\\\\\?\\UNC\\|\\\?\?\\UNC\\|\/\/[^/\s"']+\/[^\s"'])/i.test(text)) return true;
  return [...text.matchAll(/(^|[\s"'=,;])([A-Za-z]:)/g)].some((m) => drives.has(m[2].toUpperCase()));
}

const ALWAYS_LISTED = new Set(['cmd', 'powershell', 'pwsh', 'conhost', 'forfiles', 'bash', 'wsl', 'svchost', 'java', 'javaw', 'python', 'pythonw', 'mshta', 'msiexec', 'msbuild', 'installutil', 'regasm', 'explorer', 'pcalua']);
const LOADERS = new Set(['rundll32', 'regsvr32', 'wscript', 'cscript']);

const underMicrosoft = (folder) => String(folder).toLowerCase().startsWith('\\microsoft\\');

// Understood, and everything it runs and names lies in a system folder.
function allSystem(run, env) {
  if (!run.path || run.chained || run.uncertain || !inSystemFolder(run.path, env)) return false;
  return !run.target || inSystemFolder(run.target, env);
}

// A task under \Microsoft\ is Windows' own only when all of it can be seen to be: the folder of the task is
// anyone's to use.
function windowsOwnTask(folder, run, env) {
  if (!underMicrosoft(folder) || !allSystem(run, env)) return false;
  const name = baseName(run.path);
  return !ALWAYS_LISTED.has(name) && (!LOADERS.has(name) || !!run.target);
}

// What one server registration of a COM class runs.
function serverRun(server, env) {
  const value = String(server.value || '').trim();
  if (server.kind === 'LocalServer32') return winCommand(value, env);
  let dll = expandWin(value, env).replace(/^"(.*)"$/, '$1');
  // a bare name is looked for in System32 first by the process that hosts task handlers, which lives there
  if (/^[\w.-]+\.dll$/i.test(dll)) dll = path.win32.join(envGet(env, 'SystemRoot') || 'C:\\Windows', 'System32', dll);
  return { path: cleanWin(dll) };
}

// What a COM handler task runs. The user's own registration wins over the machine's; `own` says Windows' own,
// which only a plain machine class is whose every server is understood and in a system folder.
function comHandler(info, env) {
  const userClass = !!(info && info.userKey);
  const rows = info ? [].concat((userClass ? info.user : info.machine) || []).filter(Boolean) : [];
  const servers = rows.map((s) => ({ ...serverRun(s, env), codeBase: !!s.codeBase }));
  // another way in than the server: a script, another class, or a key that could not be read
  const redirected = !!(info && (info.failed || info.scriptlet || info.treatAs));
  const foreign = servers.find((s) => (s.path || s.target) && (s.codeBase || !allSystem(s, env)));
  const shown = foreign || servers.find((s) => s.path);
  const resolved = servers.length > 0 && servers.every((s) => s.path);
  const chained = servers.some((s) => s.chained);
  return {
    target: shown && (shown.target && !inSystemFolder(shown.target, env) ? shown.target : shown.path),
    chained,
    uncertain: !chained && (redirected || !resolved || servers.some((s) => s.codeBase || s.uncertain)),
    mentions: [...new Set(servers.flatMap((s) => s.mentions || []))].slice(0, 5),
    userClass,
    own: !userClass && !redirected && resolved && !foreign,
  };
}

// the start types and task states whose meaning is known; anything else is not guessed at
const START_TYPES = new Set(['Auto', 'Manual', 'Disabled', 'Boot', 'System']);
const TASK_STATES = new Set(['Ready', 'Running', 'Queued', 'Disabled']);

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
  const approvedRows = list('approved', 'StartupApproved (enabled state)');
  const approved = new Map(approvedRows.map((a) => [`${a.key}\0${String(a.name).toLowerCase()}`, a.data]));
  const errors = [].concat(v.errors || []).map(String);
  const approvedKnown = Array.isArray(v.approved) && !errors.includes('StartupApproved (enabled state)');
  const startup = list('startup', 'Startup folders');
  const tasks = list('tasks', 'scheduled tasks', { never: true });
  const classes = tasks.some((t) => t.classId) ? list('classes', 'COM handler classes') : [];
  const classOf = new Map(classes.map((c) => [String(c.id).toLowerCase(), c]));
  const services = list('services', 'services', { never: true });
  const drives = new Set(list('netDrives', 'network drives').map((d) => String(d).slice(0, 2).toUpperCase()));
  const unread = errors.filter((e) => e === 'service libraries').length;
  if (unread) out.fail(`service libraries: ${unread} could not be read`);
  for (const e of errors) if (e !== 'service libraries') out.fail(e);

  // `text` is the command with its variables filled in: looked at for network paths, never stored
  const add = (row, text = expandWin(row.command || '', env)) => {
    const e = entry(row);
    const remote = [...new Set([e.path, e.target, ...(e.mentions || [])])].filter((p) => onNetwork(p, drives));
    if (remote.length) e.networkFiles = remote;
    if (onNetwork(e.path, drives) || onNetwork(e.target, drives) || mentionsNetwork(text, drives)) e.networkPath = true;
    out.items.push(e);
  };
  const state = (key, name) => {
    if (!approvedKnown) return { enabled: null, reenable: { approvedKey: key, approved: null, stateKnown: false } };
    const data = approved.get(`${key}\0${String(name).toLowerCase()}`);
    return { enabled: !data || !switchedOff(data), reenable: { approvedKey: key, approved: data || null, stateKnown: true } };
  };

  for (const k of runKeys) {
    const location = String(k.key);
    const hive = location.slice(0, 4);
    const once = /\\RunOnce$/i.test(location);
    const s = once ? { enabled: true, reenable: { stateKnown: true } } : state(`${hive}\\${/\\WOW6432Node\\/i.test(location) ? 'Run32' : 'Run'}`, k.name);
    const cmd = winCommand(k.value, env);
    const unnamed = !k.name;
    add({
      ...cmd, ...s, kind: 'run-key', name: unnamed ? '(Default)' : String(k.name), location, command: k.value,
      reenable: { ...s.reenable, ...(unnamed ? { unnamed: true } : {}) },
    });
  }

  for (const f of startup) {
    const full = path.win32.join(String(f.folder), String(f.file));
    let command = full;
    let run = {};
    if (/\.lnk$/i.test(f.file)) {
      if (f.target) {
        command = `"${f.target}" ${f.args || ''}`.trim();
        run = winParts(expandWin(f.target, env), expandWin(f.args || '', env), env);
      } else {
        run = { uncertain: true };
      }
    } else if (/\.(exe|com|scr|pif|bat|cmd|vbs|vbe|js|ps1|wsf|hta)$/i.test(f.file)) {
      run = cleanWin(full) ? { path: full } : { uncertain: true };
    } else {
      run = { uncertain: true };
    }
    const s = state(`${f.scope === 'common' ? 'HKLM' : 'HKCU'}\\StartupFolder`, f.file);
    add({ ...run, ...s, kind: 'startup-folder', name: String(f.file), location: String(f.folder), command, ...(command === full ? { masked: maskList([full]) } : {}) });
  }

  const windowsOwn = new Map(); // task -> how many of its actions are Windows' own
  const taskKey = (folder, name) => `${folder}\0${name}`;
  for (const t of tasks) {
    const skip = () => windowsOwn.set(taskKey(t.folder, t.name), (windowsOwn.get(taskKey(t.folder, t.name)) || 0) + 1);
    const known = TASK_STATES.has(t.state);
    const base = {
      kind: 'scheduled-task', name: String(t.name), location: String(t.folder), enabled: known ? t.state !== 'Disabled' : null,
      reenable: { state: String(t.state), stateKnown: known },
    };
    if (t.execute) {
      // the program and its arguments arrive apart: the program is one path, spaces and all
      const program = expandWin(t.execute, env).trim().replace(/^"(.*)"$/, '$1');
      const args = expandWin(t.args || '', env);
      const run = winParts(program, args, env);
      if (windowsOwnTask(t.folder, run, env)) {
        skip();
        continue;
      }
      add({ ...base, ...run, command: `${t.execute} ${t.args || ''}`.trim() }, `"${program}" ${args}`);
    } else if (t.classId) {
      const { own, ...com } = comHandler(classOf.get(String(t.classId).toLowerCase()), env);
      if (own && underMicrosoft(t.folder)) {
        skip();
        continue;
      }
      add({ ...base, ...com, masked: joinMasked([`COM handler ${cleanText(t.classId)}`], '') }, com.target || '');
    } else {
      add({ ...base, uncertain: true, command: '' });
    }
  }
  for (const e of out.items.filter((x) => x.kind === 'scheduled-task')) {
    const n = windowsOwn.get(taskKey(e.location, e.name));
    if (n) e.windowsActions = n;
  }

  for (const s of services) {
    const cmd = winCommand(s.path || '', env);
    if (cmd.path && baseName(cmd.path) === 'svchost') {
      const dll = cleanWin(expandWin(s.serviceDll || '', env).trim().replace(/^"(.*)"$/, '$1'));
      if (dll) cmd.target = dll;
      else cmd.uncertain = true;
    }
    const known = START_TYPES.has(s.start) && typeof s.delayed === 'boolean';
    add({
      ...cmd, kind: 'service', name: String(s.name), location: 'Win32_Service', command: s.path || '',
      enabled: known ? s.start !== 'Disabled' : null,
      reenable: { startType: s.start ? String(s.start) : null, delayed: typeof s.delayed === 'boolean' ? s.delayed : null, stateKnown: known },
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
      ...cmd, kind: 'wmi', name: String(c.name), location: 'root/subscription', command: c.command || '',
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

// The leading time fields of a crontab line in any form, and the command after them. Only digits, stars and month
// or day names count, so nothing of a command is kept unmasked.
const CRON_FIELD = /^(?:@[a-z]+|(?:\*|\d{1,4}|jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec|mon|tue|wed|thu|fri|sat|sun)(?:[,/~-](?:\*|\d{1,4}|jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec|mon|tue|wed|thu|fri|sat|sun))*)$/i;

function splitSchedule(line) {
  const words = line.split(/\s+/);
  let n = 0;
  while (n < 5 && n < words.length && CRON_FIELD.test(words[n]) && (n > 0 || /^[@*\d]/.test(words[n]))) n++;
  return [words.slice(0, n).join(' '), words.slice(n).join(' ')];
}

async function readCrontab(ctx, out) {
  const r = await runTool(ctx, 'crontab', ['-l']);
  if (!r.ok) {
    if (!r.absent && !/no crontab for/i.test(r.stderr || '')) out.fail(`crontab: ${r.why}`);
    return;
  }
  r.out.split(/\r?\n/).forEach((line, i) => {
    if (!line.trim() || /^\s*(#|[A-Za-z_]\w*\s*=)/.test(line)) return; // a blank line, a comment or a setting
    const field = '(?:[\\d*/,-]+|[A-Za-z]{3}(?:[,-][A-Za-z]{3})*)';
    const m = new RegExp(`^\\s*(@\\w+|${field}(?:\\s+${field}){4})\\s+(.*\\S)\\s*$`).exec(line);
    // a line in a form this does not know is still listed, with no program
    const run = m ? posixLine(m[2]) : { uncertain: true };
    const [schedule, command] = m ? [m[1], m[2]] : splitSchedule(line.trim());
    out.items.push(entry({
      ...run, kind: 'cron', name: `crontab line ${i + 1}`, location: 'crontab', command, masked: joinMasked([schedule, ...(command ? [maskCommand(command, { shell: true })] : [])], ' '),
      enabled: true, reenable: { line: i + 1, internal: { sha256: lineHash(line) } },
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
      // without the list an override could say either thing
      const enabled = !off ? null : override === null ? !disabledKey : !override;
      out.items.push(entry({
        ...run, kind, name, location, command: words.join(' '), masked: maskList(words), enabled, reenable: { disabledKey, override, stateKnown: !!off },
      }));
    }
  }
  await readCrontab(ctx, out);
  out.fail('login items: not read');
  out.fail('configuration profiles: not read');
}

const UNIT = /^(\S+\.(?:service|timer|socket|path|mount|automount|target))\s+\S/;

// The answer of `systemctl show` -> Map of name -> { execs, fragment, running, known }
function shownUnits(text) {
  const shown = new Map();
  for (const block of text.split(/\r?\n\r?\n/)) {
    const id = /^Id=(.*)$/m.exec(block);
    const execs = [...block.matchAll(/^ExecStart(?:Pre|Post)?=\{ path=(.*?) ; argv\[\]=(.*?) ; ignore_errors=/gm)];
    const fragment = /^FragmentPath=(.*)$/m.exec(block);
    const active = /^ActiveState=(.*)$/m.exec(block);
    if (id) {
      shown.set(id[1], {
        execs: execs.map((e) => ({ program: e[1], command: e[2] })), fragment: fragment && fragment[1],
        running: active ? /^(active|activating|reloading)$/.test(active[1].trim()) : null, known: /^LoadState=loaded\s*$/m.test(block),
      });
    }
  }
  return shown;
}

function unitEntry(name, s, { scope, label }) {
  const runs = s.execs.map((e) => posixProgram([e.program, ...(posixWords(e.command) || []).slice(1)], { flat: true }));
  let run = runs[0] || {};
  if (runs.length > 1) {
    // every command of the unit counts: the ones outside system folders are named
    const named = [...new Set([...runs.map((r) => r.target || r.path), ...runs.flatMap((r) => [r.path, ...(r.mentions || [])])])].filter((p) => p && !/^\/(usr\/(bin|sbin|lib|lib64|libexec)|bin|sbin|lib|lib64)\//.test(p));
    const further = [...new Set([...named.slice(5), ...runs.flatMap((r) => r.further || [])])];
    run = { chained: true, mentions: named.slice(0, 5), unlisted: further.length, further };
  }
  return entry({
    ...run, kind: 'systemd', name, location: s.fragment || label, command: s.execs.map((e) => e.command).join(' ; '), masked: joinMasked(s.execs.map((e) => maskCommand(e.command, { flat: true })), ' ; '),
    enabled: true, reenable: { scope, running: s.running },
  });
}

const SHOWN = 'Id,FragmentPath,ActiveState,ExecStartPre,ExecStart,ExecStartPost';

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
  // templates cannot be shown
  let shown = new Map();
  const real = units.filter((u) => !u.includes('@.'));
  if (real.length > 0) {
    const s = await runTool(ctx, 'systemctl', [...user, 'show', `--property=${SHOWN}`, '--no-pager', '--', ...real], { maxOutput: MAX_LIST });
    if (!s.ok) out.fail(`${label} (commands): ${s.why}`);
    shown = shownUnits(s.out);
  }
  for (const name of units) out.items.push(unitEntry(name, shown.get(name) || { execs: [], running: null }, { scope, label }));
}

// One user unit as it is now, enabled or not -> { known, location, fingerprint }, or null when it cannot be read.
async function userUnit(ctx, name) {
  const r = await runTool(ctx, 'systemctl', ['--user', 'show', `--property=LoadState,${SHOWN}`, '--no-pager', '--', name]);
  const s = r.ok ? shownUnits(r.out).get(name) : null;
  if (!s) return null;
  const e = unitEntry(name, s, { scope: 'user', label: '' });
  fingerprintGroups([e]);
  return { known: s.known, location: e.location, fingerprint: fingerprintOf(e) };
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
    const run = keys.Exec ? posixLine(keys.Exec) : {};
    const hidden = keys.Hidden === 'true';
    const gnomeOff = keys['X-GNOME-Autostart-enabled'] === 'false';
    out.items.push(entry({
      ...run, kind: 'autostart-desktop', name: maskText(keys.Name || n), location, command: keys.Exec || '',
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
        kind: 'shell-rc', name: `${n} line ${i + 1}`, location, command: line.trim(), enabled: true,
        reenable: { line: i + 1, internal: { sha256: lineHash(line) } },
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
  fingerprintGroups(out.items);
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
    // the run's scope does not limit this: what starts by itself is looked at wherever it is
    title: `Starts automatically and is not signed (startup items are checked on the whole PC): ${cleanText(e.name)} (${cleanText(e.path, 200)})`,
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
  const all = list.items.filter((e) => e.enabled !== false && e.path && !e.networkPath && userWritable(e.path, ctx));
  const files = [...new Set(all.map((e) => e.path))];
  const signed = await signatureOfDetailed(files.slice(0, MAX_HINT_FILES), bounded);
  // only an explicit 'unsigned': not knowing is not the same
  const findings = all.filter((e) => (signed.map.get(e.path) || {}).status === 'unsigned').map(hint);
  // a service library is not what the quick look checks: it checks the program an entry starts
  const irrelevant = (f) => f.endsWith(': not read') || f.startsWith('service libraries');
  const missed = [...list.failed.filter((f) => !irrelevant(f)), ...signed.failed];
  if (files.length > MAX_HINT_FILES) missed.push(`${files.length - MAX_HINT_FILES} files over the limit`);
  const notes = missed.length ? [`The quick look for suspicious programs that start automatically was not complete (${missed.join(', ')}).`] : [];
  return { findings: [...new Map(findings.map((f) => [f.id, f])).values()], notes, partial: notes.length > 0 };
}

const quickHints = async (ctx, options) => (await quickHintsDetailed(ctx, options)).findings;

module.exports = { userUnit, listPersistence, listPersistenceDetailed, fingerprintOf, actionsOfTask, quickHints, quickHintsDetailed, parsePlist, PERSISTENCE_SCRIPT, WMI_SCRIPT };
