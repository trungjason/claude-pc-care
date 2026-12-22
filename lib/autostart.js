'use strict';
// How each kind of startup entry is switched off and put back as it was. Only the changes are here: whether an entry
// may be switched off is decided in actions/disable-autostart.js, and what is recorded and when in lib/reenable.js.
//   KINDS[kind] = {
//     blocked(entry, ctx)      -> throws when it cannot be done here (administrator rights, an unsafe name)
//     before(entry, ctx)       -> what is needed to put it back, written to disk before `off`
//     off(record, ctx)         -> { note?, before? }: `before` is what became known by doing it
//     on(record, live, ctx)    -> { note? }; `live`: the entry as it is listed now (Windows), or undefined
//     live                     -> true when `on` needs the entry listed first
//   }
// A change that did not happen throws; `unsure: true` on the error says that it may have happened.
const nodeFs = require('fs');
const path = require('path');
const { quarantineItem } = require('./quarantine');
const { runPs, parseJson, PS_HEADER } = require('./scan/disk/lastused');
const { refuse, needsAdmin, system32, plainName, psQuote, shQuote, adminOf, uidOf } = require('./actions/_security');

const fsOf = (ctx) => ctx.fs || nodeFs;

// Runs a tool that changes something; anything but exit 0 throws. `partly`: a failed exit can have changed something.
async function change(ctx, cmd, args, { partly = false } = {}) {
  const r = await ctx.exec.run(cmd, args);
  if (r.code === 0 && !r.timedOut && !r.error) return;
  const tool = path.win32.basename(cmd);
  const e = refuse(r.timedOut ? 'E_TIMEOUT' : 'E_NATIVE_FAILED', r.error ? `${tool} could not be started (${r.error})` : r.timedOut ? `${tool} did not finish in time` : `${tool} answered with exit code ${r.code}`);
  e.unsure = !r.error && (r.timedOut || partly);
  throw e;
}

// ---------------------------------------------------------------- Windows: the switch Task Manager uses

const APPROVED = 'Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\';
const OFF = Buffer.from([3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).toString('base64');
const APPROVED_KEY = /^(HKCU|HKLM)\\(Run|Run32|StartupFolder)$/;

// One statement a line. The names come as base64 JSON, so they are data and never part of the script. The value is
// changed only when it still is what is expected, and read again afterwards. '' stands for "no such value".
function approvedScript({ approvedKey, name, expect, data }) {
  const [, hive, list] = APPROVED_KEY.exec(approvedKey);
  const input = Buffer.from(JSON.stringify({ hive, key: APPROVED + list, name, expect, data }), 'utf8').toString('base64');
  return [
    ...PS_HEADER,
    "$ErrorActionPreference = 'Stop'",
    "$result = 'failed'",
    `$in = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('${input}')) | ConvertFrom-Json`,
    "function Read-Approved($key) { $v = $null; if ($null -ne $key) { $v = $key.GetValue([string]$in.name) }; if ($null -eq $v) { '' } elseif ($v -is [byte[]]) { [Convert]::ToBase64String($v) } else { '?' } }",
    "try { $hive = $(if ($in.hive -eq 'HKLM') { [Microsoft.Win32.Registry]::LocalMachine } else { [Microsoft.Win32.Registry]::CurrentUser }); if ((Read-Approved $hive.OpenSubKey([string]$in.key)) -cne [string]$in.expect) { $result = 'changed' } else { $key = $hive.CreateSubKey([string]$in.key); if ($in.data) { $key.SetValue([string]$in.name, [Convert]::FromBase64String([string]$in.data), [Microsoft.Win32.RegistryValueKind]::Binary) } else { $key.DeleteValue([string]$in.name, $false) }; $result = $(if ((Read-Approved $key) -ceq [string]$in.data) { 'ok' } else { 'failed' }) } } catch [System.UnauthorizedAccessException] { $result = 'denied' } catch [System.Security.SecurityException] { $result = 'denied' } catch { $result = 'failed' }",
    'ConvertTo-Json -InputObject ([pscustomobject]@{ result = $result }) -Compress',
  ].join('\n');
}

async function setApproved(ctx, change_) {
  const r = await runPs(ctx, approvedScript(change_), 60000);
  const j = r.ok ? parseJson(r.out) : { ok: false };
  const result = j.ok && j.value ? j.value.result : null;
  if (result === 'ok') return;
  if (result === 'changed') throw refuse('E_CHANGED', 'its on/off setting was changed by something else in the meantime, so it was left as it is');
  if (result === 'denied') throw needsAdmin('Changing this entry', approvedCommand(change_));
  throw Object.assign(refuse('E_NATIVE_FAILED', 'Windows did not take the change'), { unsure: true });
}

// The same change for the user to run in PowerShell.
function approvedCommand({ approvedKey, name, data }) {
  const [, hive, list] = APPROVED_KEY.exec(approvedKey);
  const key = `[Microsoft.Win32.Registry]::${hive === 'HKLM' ? 'LocalMachine' : 'CurrentUser'}.CreateSubKey(${psQuote(APPROVED + list)})`;
  const does = data ? `SetValue(${psQuote(name)}, [byte[]](${[...Buffer.from(data, 'base64')].join(',')}), 'Binary')` : `DeleteValue(${psQuote(name)}, $false)`;
  return `${key}.${does} (in PowerShell as administrator)`;
}

const approvedNeeds = async (ctx, key) => key.startsWith('HKLM\\') && !(await adminOf(ctx));

const runKey = {
  live: true,
  async blocked(e, ctx) {
    if (!APPROVED_KEY.test(e.reenable.approvedKey)) throw refuse('E_UNSAFE_NAME', 'its on/off setting is not in a known place');
    // the value name is data in the script; it is only unsafe in a command that is shown
    plainName(e.name, 'name', /\0/);
    if (await approvedNeeds(ctx, e.reenable.approvedKey)) throw needsAdmin('Switching off an entry for all users', approvedCommand({ approvedKey: e.reenable.approvedKey, name: e.name, data: OFF }));
  },
  before: async (e) => ({ approvedKey: e.reenable.approvedKey, approved: e.reenable.approved, wrote: OFF }),
  async off({ entry, before }, ctx) {
    await setApproved(ctx, { approvedKey: before.approvedKey, name: entry.name, expect: before.approved || '', data: OFF });
    return {};
  },
  async on({ entry, before }, live, ctx) {
    const back = { approvedKey: before.approvedKey, name: entry.name, expect: before.wrote, data: before.approved || '' };
    if (await approvedNeeds(ctx, before.approvedKey)) throw needsAdmin('Switching on an entry for all users', approvedCommand(back));
    await setApproved(ctx, back);
    return {};
  },
};

// ---------------------------------------------------------------- entries that are a file

// The file goes to quarantine under the finding's id, and restore moves it back before `on` is asked.
const aside = ({ findingId, before }, ctx) => quarantineItem({ src: before.file, runId: ctx.runId, findingId, ctx, security: true });

const startupFolder = {
  async blocked(e, ctx) {
    if (path.win32.basename(e.name) !== e.name) throw refuse('E_UNSAFE_NAME', 'its file name is not a plain one');
    plainName(e.name, 'name');
    if (await approvedNeeds(ctx, String(e.reenable.approvedKey))) {
      throw needsAdmin('Switching off an entry for all users', approvedCommand({ approvedKey: 'HKLM\\StartupFolder', name: e.name, data: OFF }));
    }
  },
  before: async (e) => ({ file: path.win32.join(e.location, e.name) }),
  async off(record, ctx) {
    aside(record, ctx);
    return { note: 'its shortcut was moved to quarantine' };
  },
  on: async () => ({}),
};

const launchAgent = {
  async blocked(e, ctx) {
    const label = plainName(e.name, 'label', /["/]/);
    const uid = uidOf(ctx);
    if (!Number.isInteger(uid)) throw refuse('E_NOT_CHECKED', 'the user id is not known');
    if (!ctx.home || path.posix.dirname(e.location) !== path.posix.join(ctx.home, 'Library', 'LaunchAgents')) {
      const service = shQuote(`gui/${uid}/${label}`);
      throw needsAdmin('Its file belongs to the system administrator. Switching it off', `launchctl disable ${service}; sudo launchctl bootout ${service}`);
    }
  },
  before: async (e, ctx) => ({ file: e.location, domain: `gui/${uidOf(ctx)}`, loaded: null }),
  async off(record, ctx) {
    const { file, domain } = record.before;
    // 3: it was not loaded. 36: it is being unloaded.
    const r = await ctx.exec.run('launchctl', ['bootout', domain, file]);
    const loaded = r.code === 0 || r.code === 36 ? true : r.code === 3 ? false : null;
    try {
      aside(record, ctx);
    } catch (e) {
      if (loaded) await ctx.exec.run('launchctl', ['bootstrap', domain, file]); // as it was
      throw e;
    }
    return { before: { ...record.before, loaded }, note: `its file was moved to quarantine${loaded === null ? '; it could not be unloaded, so it may run until you log out' : ''}` };
  },
  async on({ before }, live, ctx) {
    if (before.loaded === false) return {};
    try {
      await change(ctx, 'launchctl', ['bootstrap', before.domain, before.file]);
      return {};
    } catch {
      return { note: 'its file is back, but it could not be started now; it starts at the next login' };
    }
  },
};

const launchDaemon = {
  async blocked(e) {
    const service = shQuote(`system/${plainName(e.name, 'label', /["/]/)}`);
    throw needsAdmin('Switching off a system daemon', `sudo launchctl disable ${service}; sudo launchctl bootout ${service}`);
  },
};

// ---------------------------------------------------------------- tasks, services, units

const taskPath = (e) => {
  const full = plainName(`${e.location}${e.name}`, 'name');
  if (!/^\\/.test(full)) throw refuse('E_UNSAFE_NAME', 'its folder is not a plain one');
  return full;
};
const taskCommand = (tn, what) => `schtasks.exe /Change /TN ${psQuote(tn)} ${what} (in PowerShell as administrator)`;

async function changeTask(ctx, tn, what) {
  try {
    await change(ctx, system32(ctx, 'schtasks.exe'), ['/Change', '/TN', tn, what]);
  } catch (e) {
    if (e.code === 'E_NATIVE_FAILED' && !(await adminOf(ctx))) throw needsAdmin('Windows refused the change. Changing this task probably', taskCommand(tn, what));
    throw e;
  }
}

const scheduledTask = {
  live: true,
  blocked: async (e) => { taskPath(e); },
  before: async (e) => ({ state: e.reenable.state }),
  async off({ entry }, ctx) {
    await changeTask(ctx, taskPath(entry), '/DISABLE');
    return { note: 'if it is running now, it runs to its end' };
  },
  async on({ entry }, live, ctx) {
    await changeTask(ctx, taskPath(entry), '/ENABLE');
    return {};
  },
};

const START = { Auto: 'auto', Manual: 'demand' };
const startOf = ({ startType, delayed }) => (startType === 'Auto' && delayed ? 'delayed-auto' : START[startType]);
const serviceName = (e) => plainName(e.name, 'name', /[\\/"=]/);
const serviceCommand = (name, start) => `sc.exe config ${psQuote(name)} start= ${start} (in PowerShell as administrator)`;

const service = {
  live: true,
  async blocked(e, ctx) {
    const name = serviceName(e);
    if (!Object.hasOwn(START, e.reenable.startType)) throw refuse('E_SYSTEM_ENTRY', 'it is started by Windows itself while it boots');
    if (!(await adminOf(ctx))) throw needsAdmin('Switching off a service', serviceCommand(name, 'disabled'));
  },
  before: async (e) => ({ startType: e.reenable.startType, delayed: e.reenable.delayed }),
  async off({ entry }, ctx) {
    await change(ctx, system32(ctx, 'sc.exe'), ['config', serviceName(entry), 'start=', 'disabled']);
    return { note: 'if it is running now, it runs until the PC restarts' };
  },
  async on({ entry, before }, live, ctx) {
    const name = serviceName(entry);
    const start = startOf(before);
    if (!start) throw refuse('E_NOT_CHECKED', 'its earlier start type is not a known one');
    if (!(await adminOf(ctx))) throw needsAdmin('Switching on a service', serviceCommand(name, start));
    await change(ctx, system32(ctx, 'sc.exe'), ['config', name, 'start=', start]);
    return {};
  },
};

const unitName = (e) => plainName(e.name, 'name', /["/\s]|^-/);

const systemd = {
  async blocked(e) {
    const name = unitName(e);
    if (e.reenable.scope !== 'user') throw needsAdmin('Switching off a system unit', `sudo systemctl disable --now ${shQuote(name)}`);
    if (typeof e.reenable.running !== 'boolean') throw refuse('E_STATE_UNKNOWN', 'whether it is running could not be read, so it could not be put back exactly as it is');
  },
  async before(e, ctx) {
    // a unit linked in from elsewhere is only found again by its own path
    let file = null;
    try {
      if (path.posix.isAbsolute(e.location)) file = await fsOf(ctx).promises.realpath(e.location);
    } catch {
      // its name has to do
    }
    return { running: e.reenable.running, file };
  },
  async off({ entry }, ctx) {
    await change(ctx, 'systemctl', ['--user', 'disable', '--now', '--', unitName(entry)], { partly: true });
    return {};
  },
  async on({ entry, before }, live, ctx) {
    const name = unitName(entry);
    const enable = (what) => change(ctx, 'systemctl', ['--user', 'enable', '--', what]);
    try {
      await enable(name);
    } catch (e) {
      if (!before.file) throw e;
      await enable(before.file);
    }
    if (!before.running) return {};
    try {
      await change(ctx, 'systemctl', ['--user', 'start', '--', name]);
      return {};
    } catch {
      return { note: 'it is switched on again, but could not be started now' };
    }
  },
};

const KINDS = {
  'run-key': runKey, 'startup-folder': startupFolder, 'scheduled-task': scheduledTask, service,
  'launch-agent': launchAgent, 'launch-daemon': launchDaemon, systemd,
};

module.exports = { KINDS, approvedScript };
