'use strict';
// What a security finding can have done about it, and which installed program a file belongs to. Nothing is done
// here: the actions are only offered.
const H = require('./heuristics');
const { keyOf, libOf } = require('./files');
const { buildAction } = require('../disk/programs');
const { fingerprintOf, actionsOfTask } = require('./persistence');
const { isProtected } = require('../../protect');

const MAX_PROCESSES = 50;

// -> (file) => the installed programs whose folder holds it most closely; two of them when two claim that folder.
// A shared folder (Program Files, Windows, a drive, AppData, the home folder, Downloads and the like) is never
// anyone's install folder.
function programsHolding(ctx, programs) {
  const where = { platform: ctx.platform, env: ctx.env || {}, home: ctx.home };
  const trimmed = (dir) => keyOf(dir, ctx.platform).replace(/[\\/]$/, '');
  const broad = new Set(['neverInstallDirs', 'dropDirs', 'installDirs']
    .flatMap((list) => H.DATA[list][ctx.platform] || []).map((d) => H.expandDir(d, where)).filter(Boolean).map(trimmed));
  const list = programs.filter((p) => p.installDir)
    .map((p) => ({ program: p, dir: trimmed(p.installDir) }))
    // one part is a drive; a folder of Windows itself is the system's
    .filter((x) => !broad.has(x.dir) && x.dir.split(/[\\/]/).filter(Boolean).length > 1
      && !(ctx.platform === 'win32' && H.isSystemPath(`${x.dir}\\x`, ctx)));
  const sep = libOf(ctx.platform).sep;
  return (file) => {
    const holding = list.filter((x) => keyOf(file, ctx.platform).startsWith(`${x.dir}${sep}`));
    const deepest = Math.max(0, ...holding.map((x) => x.dir.length));
    return holding.filter((x) => x.dir.length === deepest).map((x) => x.program);
  };
}

const sameProgram = (a, b) => a.name === b.name && (a.installDir || '') === (b.installDir || '');

// What Task 18 can switch off, and knows how to put back.
function canDisable(entry) {
  if (entry.enabled !== true) return false;
  if (entry.kind === 'run-key') return !!entry.reenable.approvedKey && !entry.reenable.unnamed;
  return ['startup-folder', 'scheduled-task', 'service', 'launch-agent', 'launch-daemon', 'systemd'].includes(entry.kind);
}

// An entry as it is kept: what reenable.internal matches a line with is for act's own use and goes nowhere.
function shownEntry(e) {
  const { internal, ...reenable } = e.reenable || {};
  return { ...e, reenable };
}

// What one more action of a task runs: only what a plan shows of it.
const RUNS = ['command', 'path', 'target', 'started', 'startedMore', 'mentions', 'behind', 'unlisted', 'hiddenCommand'];
const runsOf = (e) => Object.fromEntries(RUNS.filter((k) => e[k] !== undefined).map((k) => [k, e[k]]));

function disableAction(entries) {
  // a task with several actions is one entry to switch off, and all of them stop: `also` are the others, also those
  // that run another file than the one the finding is about
  // the fingerprint is how act sees that the entry still runs the same command
  const tasks = new Map();
  for (const e of entries.filter(canDisable)) {
    const key = `${e.kind}|${e.location}|${e.name}`;
    tasks.set(key, new Set([...(tasks.get(key) || []), e]));
  }
  const kept = ([e, ...rows]) => {
    const also = [...new Set([...rows, ...actionsOfTask(e)])].filter((x) => x !== e).map(runsOf);
    return { ...shownEntry(e), ...(fingerprintOf(e) ? { fingerprint: fingerprintOf(e) } : {}), ...(also.length ? { also } : {}) };
  };
  const can = [...tasks.values()].map((rows) => kept([...rows]));
  return can.length ? [{ type: 'disable-autostart', reversible: true, entries: can }] : [];
}

// `shown` are the processes the finding lists: nothing else is stopped. They are processes of the file itself, or
// script hosts running it as their script (`scriptHost`: the one case in which a program of Windows is stopped).
// `signature` is what may still clear the file. `onlyStarted`: the one thing said is who started it, so the file
// and its program are left alone. `uninstall`: whether the finding says enough to offer removing a program.
function actionsOf(ctx, s, { shown, owners, signature, onlyStarted, uninstall: mayUninstall }) {
  // nothing of the system is ever acted on
  if (!s.path || H.isSystemPath(s.path, ctx) || H.isOsVendor(signature)) return [];
  const out = disableAction(s.entries);
  const mismatch = s.procs.some((p) => p.pathMismatch);
  if (!mismatch && !s.gone && !onlyStarted) {
    const refused = isProtected(s.path, {
      platform: ctx.platform, home: ctx.home, env: ctx.env || {}, scope: ctx.scope, finding: { kind: 'autostart', actions: [] }, individuallyPicked: true, action: 'quarantine-file',
    });
    if (!refused.protected) out.push({ type: 'quarantine-file', reversible: true, path: s.path });
  }
  const own = (p) => !mismatch && s.procs.includes(p);
  const host = (p) => s.scriptHosts.includes(p) && !!p.path && !p.pathMismatch;
  const running = shown.filter((p) => (own(p) || host(p)) && p.pid > 4 && p.startedAt);
  if (running.length) {
    const scriptHost = running.some(host);
    // of a host, its own program is named too: that is what runs under the pid
    const processes = running.map((p) => ({ pid: p.pid, startedAt: p.startedAt, ...(scriptHost ? { path: p.path } : {}) }));
    const [{ pid, startedAt }] = processes;
    out.push({ type: 'stop-process', reversible: false, ...(scriptHost ? { scriptHost: true } : {}), path: s.path, pid, startedAt, processes });
  }
  const uninstall = mayUninstall && owners.length === 1 && !onlyStarted && buildAction(owners[0]);
  if (uninstall) out.push(uninstall);
  return out;
}

module.exports = { MAX_PROCESSES, canDisable, programsHolding, sameProgram, shownEntry, disableAction, actionsOf };
