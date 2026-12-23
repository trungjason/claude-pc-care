'use strict';
// stop-process: end the processes the finding lists, and no others (children are not included). An id is reused as
// soon as a process ends, so right before every signal, the forced one too, the process is read again: same id,
// same program, same start time. Never stopped: the first processes of the system, pc-care itself and whatever
// started it (Claude Code, the terminal), and programs of the system. One exception: a Windows script host that
// runs the script of the finding, and still names it in its command line at that moment.
const { listProcessesDetailed } = require('../scan/security/processes');
const { winCommand, baseName } = require('../scan/security/command');
const { keyOf } = require('../scan/security/files');
const { signatureOfDetailed } = require('../signature');
const H = require('../scan/security/heuristics');
const { AS_ADMIN, refuse, needsAdmin, system32, psQuote, adminOf } = require('./_security');

const GRACE_MS = 5000;
const SETTLE_MS = 500;
const ONLY_NOW = 'only right away, as the number can be given to another program';
// ps works the start time out from the time since boot, and can be a second off from one call to the next
const START_SLACK_MS = { linux: 1000 };

const wait = (ctx, ms) => (ctx.wait ? ctx.wait(ms) : new Promise((r) => { setTimeout(r, ms); }));
const same = (ctx, a, b) => typeof a === 'string' && typeof b === 'string' && keyOf(a, ctx.platform) === keyOf(b, ctx.platform);

// pc-care's own process and everything above it.
function ownLine(ctx, byPid) {
  const self = ctx.selfPid || process.pid;
  if (!byPid.has(self)) throw refuse('E_NOT_CHECKED', 'the list of running programs could not be read, so nothing was stopped');
  const line = new Set();
  for (let pid = self; Number.isInteger(pid) && !line.has(pid); pid = (byPid.get(pid) || {}).ppid) line.add(pid);
  if (!ctx.selfPid) line.add(process.ppid);
  return line;
}

// Signal 0 sends nothing: it only asks whether there is such a process.
function idIsFree(pid, ctx) {
  try {
    (ctx.kill || process.kill)(pid, 0);
    return false;
  } catch (e) {
    return e.code === 'ESRCH';
  }
}

const reused = () => refuse('E_PID_REUSED', 'the process id now belongs to another program');

// Reads the process again. -> true when it is still the approved one and may be stopped, false when it has ended;
// throws when it is another one or must not be stopped. `ended` decides what a reused id means: before the first
// signal it is a refusal, after it the approved process has ended.
async function check(want, action, ctx, { ended = false } = {}) {
  const { pid } = want;
  if (!Number.isInteger(pid) || pid <= 4) throw refuse('E_SYSTEM_PROCESS', 'that process belongs to the system');
  // of a script's hosts each has its own program; of anything else the program is the finding's file
  const program = action.scriptHost ? want.path : action.path;
  if (typeof program !== 'string' || !program || typeof want.startedAt !== 'string') throw refuse('E_NOT_CHECKED', 'the approved process has no program or start time to compare with');

  const list = await listProcessesDetailed(ctx);
  const byPid = new Map(list.items.map((p) => [p.pid, p]));
  const own = ownLine(ctx, byPid);
  if (own.has(pid)) throw refuse('E_OWN_PROCESS', 'it is pc-care itself or a program that pc-care runs in (Claude Code, the terminal)');
  const now = byPid.get(pid);
  if (!now) {
    // a list with gaps does not show that it has ended; its id, when it is free, does
    if (list.complete || idIsFree(pid, ctx)) return false;
    throw refuse('E_NOT_CHECKED', 'the list of running programs has gaps, so it could not be told whether the process has ended');
  }
  const apart = Math.abs(Date.parse(now.startedAt) - Date.parse(want.startedAt));
  if (!Number.isFinite(apart)) throw refuse('E_NOT_CHECKED', 'its start time cannot be read');
  if (apart > (START_SLACK_MS[ctx.platform] || 0)) {
    if (ended) return false;
    throw reused();
  }
  if (!now.path || now.pathMismatch) throw refuse('E_NOT_CHECKED', 'its program cannot be read, so it cannot be told whether it is the same one');
  if (!same(ctx, now.path, program)) throw reused();
  // the windows of an editor or a terminal can belong together. Hosts are told apart by their script instead.
  if (!action.scriptHost && [...own].some((id) => id !== (ctx.selfPid || process.pid) && same(ctx, (byPid.get(id) || {}).path, now.path))) {
    throw refuse('E_OWN_PROCESS', 'it runs the same program that pc-care was started from (a terminal or an editor), and closing it could close that too');
  }

  if (action.scriptHost && !same(ctx, now.path, action.path)) {
    const script = ctx.platform === 'win32' && H.DATA.scriptHosts.includes(baseName(now.path)) && now.commandLine
      ? winCommand(now.commandLine, ctx.env || {}).target : null;
    if (!same(ctx, script, action.path)) throw refuse('E_PID_REUSED', 'it no longer runs the script of this finding');
  } else if (H.isSystemPath(now.path, ctx)) {
    throw refuse('E_SYSTEM_PROCESS', 'its program belongs to the system');
  }
  return true;
}

// Windows: taskkill, without /T. Its answer is not used: a program without a window refuses the polite request, and
// whether the process is gone is looked up. Elsewhere: a signal.
async function signal(pid, ctx, force) {
  if (ctx.platform === 'win32') {
    await ctx.exec.run(system32(ctx, 'taskkill.exe'), ['/PID', String(pid), ...(force ? ['/F'] : [])], { timeoutMs: 15000 });
    return;
  }
  try {
    (ctx.kill || process.kill)(pid, force ? 'SIGKILL' : 'SIGTERM');
  } catch (e) {
    if (e.code === 'ESRCH') return; // it has just ended
    if (e.code === 'EPERM') throw needsAdmin('Stopping this process', `sudo kill ${pid}`, ONLY_NOW);
    throw e;
  }
}

async function execute(item, ctx) {
  const { action } = item;
  const wanted = Array.isArray(action.processes) ? action.processes : [];
  if (wanted.length === 0) throw refuse('E_NOT_CHECKED', 'the approved action names no process');
  if (!action.scriptHost && typeof action.path === 'string') {
    // a check that could not run is no refusal: the program file may be gone while the program still runs
    const signature = (await signatureOfDetailed([action.path], ctx)).map.get(action.path);
    if (H.isOsVendor(signature)) throw refuse('E_SYSTEM_PROCESS', 'its program is signed by the maker of the system');
  }

  const failed = [];
  const fail = (want, error) => failed.push({ path: `process ${want && want.pid}`, error });
  const asked = [];
  for (const want of wanted) {
    try {
      if (!(await check(want || {}, action, ctx))) throw Object.assign(new Error('not running any more'), { code: 'ENOENT' });
      await signal(want.pid, ctx, false);
      asked.push(want);
    } catch (error) {
      fail(want, error);
    }
  }
  if (asked.length > 0) await wait(ctx, GRACE_MS);

  let stopped = 0;
  let forced = 0;
  for (const want of asked) {
    try {
      if (await check(want, action, ctx, { ended: true })) {
        await signal(want.pid, ctx, true);
        await wait(ctx, SETTLE_MS);
        if (await check(want, action, ctx, { ended: true })) {
          if (ctx.platform === 'win32' && !(await adminOf(ctx))) {
            throw needsAdmin('It is still running. Stopping it probably', `& ${psQuote(system32(ctx, 'taskkill.exe'))} /PID ${want.pid} /F`, `${AS_ADMIN}, ${ONLY_NOW}`);
          }
          throw refuse('E_STILL_RUNNING', 'it is still running');
        }
        forced++;
      }
      stopped++;
    } catch (error) {
      fail(want, error);
    }
  }
  if (stopped === 0) throw failed[0].error;
  const note = `stopped ${stopped} of ${wanted.length} process${wanted.length === 1 ? '' : 'es'}${forced ? ` (${forced} by force)` : ''}; whatever started it can start it again`;
  // one that had ended by itself is not left running
  const partial = failed.some((f) => f.error.code !== 'ENOENT');
  return { freedBytes: 0, heldBytes: 0, note, ...(partial ? { partial } : {}), ...(failed.length ? { failed } : {}) };
}

module.exports = { execute };
