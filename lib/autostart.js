'use strict';
// How each kind of startup entry is switched off and put back as it was. Only the changes are here: whether an entry
// may be switched off is decided in actions/disable-autostart.js, and what is recorded and when in lib/reenable.js.
//   KINDS[kind] = {
//     blocked(entry, ctx)      -> throws when it cannot be done here (administrator rights, an unsafe name)
//     before(entry, ctx)       -> what is needed to put it back, written to disk before `off`
//     off(record, ctx)         -> { note?, before? }: `before` is what became known by doing it
//     confirm(record, live, ctx) -> { off: true | false | null, note?, still? }: read back afterwards; null when that
//                                 cannot be told. `live`: the entries as they are listed now. `still`: why it is on.
//     byHand(entry)            -> the command with which the user can switch it off, or null
//     on(record, live, ctx)    -> { note? }; `live`: the entry as it is listed now (Windows), or undefined
//     live                     -> true when `confirm` and `on` go by the list
//     fileOf(entry)            -> the file the entry is, for the kinds that are one
//   }
// A change that did not happen throws; `unsure: true` on the error says that it may have happened.
const nodeFs = require('fs');
const path = require('path');
const { quarantineItem, sha256File } = require('./quarantine');
const { pathRefusal } = require('./signature');
const { hasUnsafeChars } = require('./text');
const { userUnit } = require('./scan/security/persistence');
const { runPs, parseJson, PS_HEADER } = require('./scan/disk/lastused');
const { refuse, needsAdmin, system32, plainName, psQuote, shQuote, adminOf, uidOf, AS_ADMIN } = require('./actions/_security');

const MAX_VALUE_NAME = 16383; // of a registry value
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
  if (result === 'denied') throw needsAdmin('Changing this entry', approvedCommand(change_), AS_ADMIN);
  throw Object.assign(refuse('E_NATIVE_FAILED', 'Windows did not take the change'), { unsure: true });
}

// The same change for the user to run in PowerShell.
function approvedCommand({ approvedKey, name, data }) {
  const [, hive, list] = APPROVED_KEY.exec(approvedKey);
  plainName(name, 'name', /\0/); // as it would be read off the screen
  const key = `[Microsoft.Win32.Registry]::${hive === 'HKLM' ? 'LocalMachine' : 'CurrentUser'}.CreateSubKey(${psQuote(APPROVED + list)})`;
  const does = data ? `SetValue(${psQuote(name)}, [byte[]](${[...Buffer.from(data, 'base64')].join(',')}), 'Binary')` : `DeleteValue(${psQuote(name)}, $false)`;
  return `${key}.${does}`;
}

const approvedNeeds = async (ctx, key) => key.startsWith('HKLM\\') && !(await adminOf(ctx));

// Off, by what the entry is listed as now: true, false, or null when that cannot be told.
const offByList = async ({ entry }, live) => {
  const now = live.find(entry);
  return { off: now && typeof now.entry.enabled === 'boolean' ? !now.entry.enabled : null };
};

const runKey = {
  live: true,
  async blocked(e, ctx) {
    if (!APPROVED_KEY.test(e.reenable.approvedKey)) throw refuse('E_UNSAFE_NAME', 'its on/off setting is not in a known place');
    // the value name is data in the script, so any will do there; it is only checked for a command that is shown
    if (typeof e.name !== 'string' || !e.name || e.name.length > MAX_VALUE_NAME || e.name.includes('\0')) throw refuse('E_UNSAFE_NAME', 'its name cannot be passed on safely');
    if (await approvedNeeds(ctx, e.reenable.approvedKey)) throw needsAdmin('Switching off an entry for all users', runKey.byHand(e), AS_ADMIN);
  },
  before: async (e) => ({ approvedKey: e.reenable.approvedKey, approved: e.reenable.approved, wrote: OFF }),
  async off({ entry, before }, ctx) {
    await setApproved(ctx, { approvedKey: before.approvedKey, name: entry.name, expect: before.approved || '', data: OFF });
    return hasUnsafeChars(entry.name) ? { note: 'its real name holds hidden characters, which are left out here' } : {};
  },
  confirm: offByList,
  byHand: (e) => approvedCommand({ approvedKey: e.reenable.approvedKey, name: e.name, data: OFF }),
  async on({ entry, before }, live, ctx) {
    if (before.approvedKey !== live.reenable.approvedKey) throw refuse('E_CHANGED', 'its on/off setting is in another place now');
    const back = { approvedKey: before.approvedKey, name: entry.name, expect: before.wrote, data: before.approved || '' };
    if (await approvedNeeds(ctx, before.approvedKey)) throw needsAdmin('Switching on an entry for all users', approvedCommand(back), AS_ADMIN);
    await setApproved(ctx, back);
    return {};
  },
};

// ---------------------------------------------------------------- entries that are a file

// The hash of an ordinary file on this computer, or null. Nothing on another computer is opened.
function hashOf(file, ctx) {
  try {
    if (pathRefusal(file, ctx.platform) || !fsOf(ctx).lstatSync(file).isFile()) return null;
    return sha256File(fsOf(ctx), file);
  } catch {
    return null;
  }
}

// The file goes to quarantine under the finding's id, and restore moves it back before `on` is asked. Which file that
// is follows from the entry (fileOf), never from the record alone.
const aside = ({ findingId, before }, ctx) => quarantineItem({ src: before.file, runId: ctx.runId, findingId, ctx, security: true });

const startupFolder = {
  fileOf: (e) => path.win32.join(e.location, e.name),
  async blocked(e, ctx) {
    if (path.win32.basename(e.name) !== e.name) throw refuse('E_UNSAFE_NAME', 'its file name is not a plain one');
    plainName(e.name, 'name');
    if (pathRefusal(startupFolder.fileOf(e), 'win32')) throw refuse('E_NOT_CHECKED', 'its folder is on another computer or written in an unusual way');
    if (await approvedNeeds(ctx, String(e.reenable.approvedKey))) {
      throw needsAdmin('Switching off an entry for all users', approvedCommand({ approvedKey: 'HKLM\\StartupFolder', name: e.name, data: OFF }), AS_ADMIN);
    }
  },
  before: async (e, ctx) => ({ file: startupFolder.fileOf(e), sha256: hashOf(startupFolder.fileOf(e), ctx) }),
  async off(record, ctx) {
    aside(record, ctx);
    return { note: 'its shortcut was moved to quarantine' };
  },
  confirm: async ({ before }, live, ctx) => ({ off: !fsOf(ctx).existsSync(before.file) }),
  byHand: () => null,
  on: async () => ({}),
};

// Is the service loaded? Of the exit codes only 0 is documented, so "no" is taken from launchctl's own words and
// from no code: true, false, or null for any other answer and for none.
async function agentLoaded(ctx, target) {
  const r = await ctx.exec.run('launchctl', ['print', target]);
  if (r.error || r.timedOut) return null;
  if (r.code === 0) return true;
  return /could not find service/i.test(`${r.stderr || ''}\n${r.stdout || ''}`) ? false : null;
}

const launchAgent = {
  fileOf: (e) => e.location,
  domain: (ctx) => `gui/${uidOf(ctx)}`,
  async blocked(e, ctx) {
    const label = plainName(e.name, 'label', /["/]/);
    if (!Number.isInteger(uidOf(ctx))) throw refuse('E_NOT_CHECKED', 'the user id is not known');
    if (!ctx.home || path.posix.dirname(e.location) !== path.posix.join(ctx.home, 'Library', 'LaunchAgents')) {
      const service = shQuote(`${launchAgent.domain(ctx)}/${label}`);
      throw needsAdmin('Its file belongs to the system administrator. Switching it off', `launchctl disable ${service}; sudo launchctl bootout ${service}`);
    }
  },
  before: async (e, ctx) => ({ file: e.location, sha256: hashOf(e.location, ctx), loaded: await agentLoaded(ctx, `${launchAgent.domain(ctx)}/${e.name}`) }),
  async off(record, ctx) {
    const { file, loaded } = record.before;
    const domain = launchAgent.domain(ctx);
    // always, whatever `print` said; `confirm` looks at what came of it
    const out = await ctx.exec.run('launchctl', ['bootout', domain, file]);
    const was = loaded === true || (out.code === 0 && !out.error && !out.timedOut);
    try {
      aside(record, ctx);
    } catch (e) {
      if (was) await ctx.exec.run('launchctl', ['bootstrap', domain, file]); // as it was
      throw e;
    }
    return { note: 'its file was moved to quarantine' };
  },
  async confirm({ entry, before }, live, ctx) {
    const loaded = await agentLoaded(ctx, `${launchAgent.domain(ctx)}/${entry.name}`);
    const note = loaded ? 'it is still loaded, so it can run until you log out' : loaded === null ? 'whether it is still loaded could not be read, so it may still run' : undefined;
    return { off: !fsOf(ctx).existsSync(before.file), note };
  },
  byHand: () => null,
  async on({ entry, before }, live, ctx) {
    await launchAgent.blocked(entry, ctx);
    const domain = launchAgent.domain(ctx);
    if (before.loaded === false || (await agentLoaded(ctx, `${domain}/${entry.name}`))) return {};
    try {
      await change(ctx, 'launchctl', ['bootstrap', domain, entry.location]);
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
const taskCommand = (tn, what) => `schtasks.exe /Change /TN ${psQuote(tn)} ${what}`;

async function changeTask(ctx, tn, what) {
  try {
    await change(ctx, system32(ctx, 'schtasks.exe'), ['/Change', '/TN', tn, what]);
  } catch (e) {
    if (e.code === 'E_NATIVE_FAILED' && !(await adminOf(ctx))) throw needsAdmin('Windows refused the change. Changing this task probably', taskCommand(tn, what), AS_ADMIN);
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
  confirm: offByList,
  byHand: (e) => taskCommand(taskPath(e), '/DISABLE'),
  async on({ entry }, live, ctx) {
    await changeTask(ctx, taskPath(entry), '/ENABLE');
    return {};
  },
};

const START = { Auto: 'auto', Manual: 'demand' };
const startOf = ({ startType, delayed }) => (startType === 'Auto' && delayed ? 'delayed-auto' : START[startType]);
const serviceName = (e) => plainName(e.name, 'name', /[\\/"=]/);
const serviceCommand = (name, start) => `sc.exe config ${psQuote(name)} start= ${start}`;

const service = {
  live: true,
  async blocked(e, ctx) {
    const name = serviceName(e);
    if (!Object.hasOwn(START, e.reenable.startType)) throw refuse('E_SYSTEM_ENTRY', 'it is started by Windows itself while it boots');
    if (!(await adminOf(ctx))) throw needsAdmin('Switching off a service', serviceCommand(name, 'disabled'), AS_ADMIN);
  },
  before: async (e) => ({ startType: e.reenable.startType, delayed: e.reenable.delayed }),
  async off({ entry }, ctx) {
    await change(ctx, system32(ctx, 'sc.exe'), ['config', serviceName(entry), 'start=', 'disabled']);
    return { note: 'if it is running now, it runs until the PC restarts' };
  },
  confirm: offByList,
  byHand: (e) => serviceCommand(serviceName(e), 'disabled'),
  async on({ entry, before }, live, ctx) {
    const name = serviceName(entry);
    const start = startOf(before);
    if (!start) throw refuse('E_NOT_CHECKED', 'its earlier start type is not a known one');
    if (!(await adminOf(ctx))) throw needsAdmin('Switching on a service', serviceCommand(name, start), AS_ADMIN);
    await change(ctx, system32(ctx, 'sc.exe'), ['config', name, 'start=', start]);
    return {};
  },
};

const unitName = (e) => plainName(e.name, 'name', /["/\s]|^-/);
const UNIT_ON = new Set(['enabled', 'enabled-runtime', 'alias']);
const UNIT_OFF = new Set(['disabled', 'not-found', 'linked', 'linked-runtime', 'masked', 'masked-runtime']);

// By systemd's own answer, which also counts a unit that is enabled for all users: true, false, or null for neither.
async function unitEnabled(ctx, name) {
  const r = await ctx.exec.run('systemctl', ['--user', 'is-enabled', '--', name]);
  const state = String(r.stdout || '').trim();
  return UNIT_ON.has(state) ? true : UNIT_OFF.has(state) ? false : null;
}

// The real unit file, when it is one on this computer; a unit can be a link to a file elsewhere.
async function unitFile(ctx, location) {
  if (typeof location !== 'string' || pathRefusal(location, 'linux')) return null;
  try {
    return await fsOf(ctx).promises.realpath(location);
  } catch {
    return null;
  }
}

const systemd = {
  async blocked(e) {
    const name = unitName(e);
    if (e.reenable.scope !== 'user') throw needsAdmin('Switching off a system unit', `sudo systemctl disable --now ${shQuote(name)}`);
    if (typeof e.reenable.running !== 'boolean') throw refuse('E_STATE_UNKNOWN', 'whether it is running could not be read, so it could not be put back exactly as it is');
  },
  async before(e, ctx) {
    const file = await unitFile(ctx, e.location);
    return { running: e.reenable.running, file, sha256: file && hashOf(file, ctx) };
  },
  async off({ entry }, ctx) {
    await change(ctx, 'systemctl', ['--user', 'disable', '--now', '--', unitName(entry)], { partly: true });
    return {};
  },
  async confirm({ entry }, live, ctx) {
    const on = await unitEnabled(ctx, unitName(entry));
    return { off: on === null ? null : !on, still: 'it was stopped, but it is still enabled, most likely for all users of this PC, and starts again at the next login. The command switches it off for all of them' };
  },
  byHand: (e) => `sudo systemctl --global disable ${shQuote(unitName(e))}`,
  async on(record, live, ctx) {
    const { entry, before, fingerprint } = record;
    const name = unitName(entry);
    const run = (...args) => change(ctx, 'systemctl', ['--user', ...args]);
    const read = async () => {
      const u = await userUnit(ctx, name);
      if (!u) throw refuse('E_NOT_CHECKED', 'the unit could not be read, so it was not switched on');
      return u;
    };
    let now = await read();
    let linked = false;
    if (!now.known) {
      // disable also removed the link to a unit file elsewhere. Only the very file that was there is linked again.
      const { file, sha256 } = before;
      if (typeof file !== 'string' || path.posix.basename(file) !== name || !sha256 || hashOf(file, ctx) !== sha256) throw refuse('E_GONE', 'the unit is not there any more, or its file was changed');
      await run('link', '--', file);
      linked = true;
    }
    try {
      if (linked) now = await read();
      const file = await unitFile(ctx, now.location);
      if (!now.known || now.fingerprint !== fingerprint || (before.sha256 && (!file || hashOf(file, ctx) !== before.sha256))) {
        throw refuse('E_CHANGED', 'the unit runs something else now or its file was changed, so it was not switched on');
      }
    } catch (e) {
      if (linked) await run('disable', '--', name).catch(() => {}); // as it was
      throw e;
    }
    // one that is enabled for all users was never off
    if (!(await unitEnabled(ctx, name))) await run('enable', '--', name);
    if (!before.running) return {};
    try {
      await run('start', '--', name);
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

module.exports = { KINDS, approvedScript, hashOf };
