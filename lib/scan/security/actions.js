'use strict';
// What a security finding can have done about it, and which installed program a file belongs to. Nothing is done
// here: the actions are only offered.
const H = require('./heuristics');
const { keyOf, libOf } = require('./files');
const { buildAction } = require('../disk/programs');
const { isProtected } = require('../../protect');

const MAX_PROCESSES = 50;

// The folder of an installed program that holds a file. A program that claims a whole user or shared folder as
// its own accounts for nothing.
function programsHolding(ctx, programs) {
  const where = { platform: ctx.platform, env: ctx.env || {}, home: ctx.home };
  const broad = new Set([...H.DATA.dropDirs[ctx.platform] || [], ...H.DATA.installDirs[ctx.platform] || [], '~']
    .map((d) => H.expandDir(d, where)).filter(Boolean).map((d) => keyOf(d, ctx.platform).replace(/[\\/]$/, '')));
  const list = programs.filter((p) => p.installDir)
    .map((p) => ({ program: p, dir: keyOf(p.installDir, ctx.platform).replace(/[\\/]$/, '') }))
    .filter((x) => !broad.has(x.dir) && x.dir.split(/[\\/]/).filter(Boolean).length > 1);
  const sep = libOf(ctx.platform).sep;
  return (file) => list.filter((x) => keyOf(file, ctx.platform).startsWith(`${x.dir}${sep}`)).map((x) => x.program);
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

function actionsOf(ctx, s, programs) {
  // nothing of the system is ever acted on
  if (!s.path || H.isSystemPath(s.path, ctx) || H.isOsVendor(s.signature)) return [];
  const out = [];
  const entries = s.entries.filter(canDisable).map(shownEntry);
  if (entries.length) out.push({ type: 'disable-autostart', reversible: true, entries });
  const mismatch = s.procs.some((p) => p.pathMismatch);
  if (!mismatch && !s.gone) {
    const refused = isProtected(s.path, {
      platform: ctx.platform, home: ctx.home, env: ctx.env || {}, scope: ctx.scope, finding: { kind: 'autostart', actions: [] }, individuallyPicked: true, action: 'quarantine-file',
    });
    if (!refused.protected) out.push({ type: 'quarantine-file', reversible: true, path: s.path });
  }
  const running = s.procs.filter((p) => !mismatch && p.pid > 4 && p.startedAt).slice(0, MAX_PROCESSES);
  if (running.length) {
    const processes = running.map((p) => ({ pid: p.pid, startedAt: p.startedAt }));
    out.push({ type: 'stop-process', reversible: false, path: s.path, ...processes[0], processes });
  }
  const uninstall = programs.map(buildAction).find(Boolean);
  if (uninstall) out.push(uninstall);
  return out;
}

module.exports = { MAX_PROCESSES, programsHolding, sameProgram, shownEntry, actionsOf };
