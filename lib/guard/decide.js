'use strict';
// Guard decision (spec 6.2): turns one PreToolUse hook input into a permission decision.
//   decide(input, { env, now, userHome, platform }) -> null | { hookSpecificOutput }
// The guard only acts while the input's session has an open run, with these exceptions: starting the antivirus, act,
// restore and quarantine purge are always asked about. The prompt describes the state before the line runs, so the last
// three have to stand alone, written out in full: next to `plan approve` they would do something else than it says.
// Precedence: deny > ask > null.
// For shell tools every finding of the classifier is collected first, so a harmless pc-care
// subcommand never hides a destructive segment on the same line.
const fs = require('fs');
const os = require('os');
const path = require('path');
const { activeRun } = require('../runs');
const { home } = require('../home');
const { isSensitive } = require('../protect');
const { readPlan, summarizePlan } = require('../plan');
const { listQuarantine, listOld } = require('../quarantine');
const { openRecords } = require('../reenable');
const { showText } = require('../text');
const { formatBytes } = require('../report');
const { parseArgs } = require('../cli/args');
const { classify } = require('./classify');

const SHELLS = new Set(['Bash', 'PowerShell']);
const WRITERS = { Write: 'file_path', Edit: 'file_path', NotebookEdit: 'notebook_path' };

const out = (permissionDecision, permissionDecisionReason) => ({
  hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision, permissionDecisionReason },
});

const plural = (n, word) => `${n} ${word}${n === 1 ? '' : word.endsWith('ch') ? 'es' : 's'}`;
const day = (iso) => String(iso).slice(0, 10);

// ---- pc-care subcommand descriptions ----

function describeAct(args, o) {
  const sessionId = parseArgs(args).flags.session;
  if (typeof sessionId !== 'string') return 'pc-care act: no session id is written in the command, so it will refuse.';
  let run = null;
  try {
    run = activeRun({ env: o.env, sessionId, now: o.now });
  } catch {
    // an unusable session id: the CLI will refuse it
  }
  if (!run) return 'pc-care act: there is no open run for this session, so it will refuse. Approve a plan first.';
  let plan;
  try {
    plan = readPlan(o.env, run.id);
  } catch {
    return 'pc-care act: the plan file cannot be read, so it will refuse.';
  }
  if (!plan) return 'pc-care act: no approved plan exists for this run, so it will refuse. Approve one first with plan approve.';
  if (plan.executedAt) return 'pc-care act: this plan was already executed, so it will refuse. Approve a new plan first.';
  return `pc-care will do the following:\n${summarizePlan(plan)}`;
}

function batchLine(b) {
  return `${b.runId} (${formatBytes(b.sizeBytes)}, moved ${day(b.movedAt)})`;
}

function describeRestore(args, qctx) {
  const [runId, ...ids] = parseArgs(args)._;
  if (!runId) return 'pc-care restore: no run id is given, so it will refuse.';
  const lines = [];
  const batch = listQuarantine(qctx).find((b) => b.runId === runId);
  const what = ids.length ? `${plural(ids.length, 'item')} (${ids.join(', ')}) of ` : '';
  const entries = openRecords(qctx.env, runId).open.map(({ r }) => r).filter((r) => ids.includes(r.findingId));
  for (const { entry } of entries) lines.push(`pc-care restore: will switch the startup entry ${showText(entry.name, 150)} (${showText(entry.kind, 40)}) on again.`);
  if (!batch && entries.length) return lines.join('\n');
  if (!ids.length) lines.push('pc-care restore: what a security check took away stays away unless its id is named.');
  lines.push(batch
    ? `pc-care restore: will put ${what}quarantine batch ${batchLine(batch)} back at the original locations.`
    : `pc-care restore: no quarantine batch ${runId} was found, so it will refuse.`);
  return lines.join('\n');
}

function describePurge(args, qctx) {
  const { flags } = parseArgs(args);
  if (typeof flags.run === 'string') {
    const batch = listQuarantine(qctx).find((b) => b.runId === flags.run);
    return batch
      ? `pc-care quarantine purge: will permanently delete batch ${batchLine(batch)}. This cannot be undone.`
      : `pc-care quarantine purge: no quarantine batch ${flags.run} was found, so it will refuse.`;
  }
  const days = typeof flags['older-than'] === 'string' && /^(\d+)d$/.exec(flags['older-than']);
  if (!days) return 'pc-care quarantine purge: will permanently delete quarantined items. This cannot be undone.';
  const old = listOld(qctx, Number(days[1]));
  const total = old.reduce((s, b) => s + b.sizeBytes, 0);
  return `pc-care quarantine purge: will permanently delete ${plural(old.length, 'batch')} older than ${days[1]} days` +
    `${old.length ? ` (${formatBytes(total)}: ${old.map((b) => b.runId).join(', ')})` : ''}. This cannot be undone.`;
}

// ---- shell tools ----

const AV_SCAN = "pc-care scan security --av-scan: will also start the quick scan of the installed antivirus. That can take up to 15 minutes, and the antivirus may act on what it finds by its own settings.";

const ALWAYS_ASK = new Set(['act', 'restore', 'quarantine purge']);
// Could this pc-care command be one of those, with a name only the shell knows?
const unnamed = (c) => /[$`%{}@*]/.test(c.sub) || (c.appended && ['', 'quarantine'].includes(c.sub));
// Moves the folder the plan and the quarantine are read from.
const OTHER_DATA = /\b(PC_CARE_HOME|HOME|USERPROFILE)\b["']?\s*=/i;

const FULL = 'It has to be written out in full: no variables, no arguments from another command, no other data folder.';

// A program or script named by a variable, on a line that names pc-care and one of the commands that always ask.
const maybeCli = (command, c) => c.variableCommand && /pc-care/i.test(command) && /\b(act|restore|purge)\b|--av-scan/i.test(command);

// Why the prompt could not say what these commands will do; null when it can.
function notDescribable(command, c, locked) {
  if (maybeCli(command, c)) return `This may run a pc-care command through a variable. ${FULL}`;
  if (locked.length === 0) return null;
  const own = `pc-care ${locked[0].sub}: run it on its own, so that the prompt can list the items.`;
  if (c.pcCareCalls.length > 1 || c.interpreter.length) return `${own} Another command on this line can change what it does.`;
  if (unnamed(locked[0]) || locked[0].appended || locked[0].args.some((a) => /[$`]/.test(a)) || OTHER_DATA.test(command)) {
    return `${own} ${FULL}`;
  }
  return null;
}

function decideShell(input, o, open) {
  const command = input.tool_input && input.tool_input.command;
  // without a run only a line with the CLI in it is read at all
  if (!open && !/pc-care/i.test(String(command))) return null;
  const c = classify(command, {
    tool: input.tool_name,
    home: home(o.env),
    userHome: o.userHome,
    env: o.env,
    platform: o.platform,
  });
  const scans = !!c.pcCare && !!c.pcCare.avScan;
  const locked = c.pcCareCalls.filter((x) => ALWAYS_ASK.has(x.sub) || unnamed(x));
  // code that cannot be read, with one of the three in its text
  const hidden = c.interpreter.length > 0 && /pc-care[\s\S]*\b(act|restore|purge)\b/i.test(String(command));
  const blind = notDescribable(String(command), c, locked);
  if (!open && !locked.length && !hidden && !blind) return scans ? out('ask', AV_SCAN) : null;

  const deny = [];
  if (c.destructive.length) {
    deny.push(`Destructive command blocked during a pc-care run: ${c.destructive.join(', ')}. ` +
      "Use pc-care's plan approve + act instead (see the skill).");
  }
  if (c.dataDirWrite) deny.push("Writing pc-care's own files is not allowed during a run.");
  if (blind) deny.push(blind);
  if (deny.length) return out('deny', deny.join('\n\n'));

  const ask = [];
  if (c.elevation.length) ask.push(`Elevation requested: ${c.elevation.join(', ')}. Claude should have told you why.`);
  const named = c.interpreter.filter((x) => x !== 'unparseable');
  if (c.interpreter.includes('unparseable')) ask.push('pc-care could not parse this command, so it cannot tell what it would do.');
  if (named.length) ask.push(`This runs code the guard cannot inspect (${named.join(', ')}).`);
  if (c.sensitive.length) ask.push(`This reads sensitive locations: ${c.sensitive.join(', ')}.`);
  if (scans) ask.push(AV_SCAN);
  for (const { sub, args } of locked) {
    const qctx = { env: o.env, platform: o.platform, home: o.userHome, now: o.now, fs: o.fs };
    try {
      ask.push(sub === 'act' ? describeAct(args, o) : sub === 'restore' ? describeRestore(args, qctx) : describePurge(args, qctx));
    } catch {
      // a describer that fails must not lose the ask or the other reasons
      ask.push(`pc-care ${sub}: could not describe this action; check before allowing.`);
    }
  }
  return ask.length ? out('ask', ask.join('\n\n')) : null;
}

// ---- file tools ----

// Absolute with `..` resolved; with `links`, also with links in the existing part of the path followed.
function resolveFile(p, input, platform, links) {
  const P = platform === 'win32' ? path.win32 : path.posix;
  const abs = P.resolve(typeof input.cwd === 'string' && input.cwd ? input.cwd : process.cwd(), p);
  if (!links || platform !== process.platform) return abs; // link resolution only makes sense on the host OS
  let dir = abs;
  const tail = [];
  for (;;) {
    try {
      return P.join(fs.realpathSync.native(dir), ...tail);
    } catch {
      const parent = P.dirname(dir);
      if (parent === dir) return abs;
      tail.unshift(P.basename(dir));
      dir = parent;
    }
  }
}

function underDir(platform, dir, file) {
  const P = platform === 'win32' ? path.win32 : path.posix;
  const fold = platform === 'win32' || platform === 'darwin';
  const norm = (s) => (fold ? s.toLowerCase() : s);
  const rel = P.relative(norm(P.resolve(dir)), norm(file));
  return rel === '' || (rel !== '..' && !rel.startsWith('..' + P.sep) && !P.isAbsolute(rel));
}

function decideFile(input, o) {
  const tool = input.tool_name;
  const ti = input.tool_input || {};
  const p = tool === 'Read' ? ti.file_path : ti[WRITERS[tool]];
  if (typeof p !== 'string' || !p) return null;
  if (tool === 'Read') {
    const file = resolveFile(p, input, o.platform, false); // isSensitive follows links itself
    if (isSensitive(file, { platform: o.platform, home: o.userHome, env: o.env })) {
      return out('ask', `This reads a sensitive file: ${p}.`);
    }
    return null;
  }
  const data = home(o.env);
  const files = [resolveFile(p, input, o.platform, false), resolveFile(p, input, o.platform, true)];
  const dirs = [resolveFile(data, input, o.platform, false), resolveFile(data, input, o.platform, true)];
  if (dirs.some((d) => files.some((f) => underDir(o.platform, d, f)))) {
    return out('deny', "Writing pc-care's own files is not allowed during a run.");
  }
  return null;
}

function decide(input, options) {
  const opts = options || {};
  const o = {
    env: opts.env || process.env,
    now: opts.now || new Date(),
    userHome: opts.userHome || os.homedir(),
    platform: opts.platform || process.platform,
    fs: opts.fs || fs,
  };
  if (!input || typeof input !== 'object') return null;
  const tool = input.tool_name;
  if (!SHELLS.has(tool) && tool !== 'Read' && !Object.hasOwn(WRITERS, tool)) return null;
  let run = null;
  try {
    run = activeRun({ env: o.env, sessionId: input.session_id, now: o.now });
  } catch {
    // a session id that cannot name a run has none open
  }
  if (SHELLS.has(tool)) return decideShell(input, o, !!run);
  return run ? decideFile(input, o) : null;
}

module.exports = { decide };
