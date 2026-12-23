'use strict';
// Guard decision (spec 6.2): turns one PreToolUse hook input into a permission decision.
//   decide(input, { env, now, pluginRoot, userHome, platform }) -> null | { hookSpecificOutput }
// The guard only acts while the input's session has an open run, with one exception: starting the antivirus is always
// asked about, as one line can open the run and scan. Precedence: deny > ask > null.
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

// The argument lists of every pc-care invocation on the line whose subcommand is `sub`.
function invocations(command, sub) {
  const found = [];
  const re = /pc-care\.js["']?([^;&|\n]*)/gi;
  let m;
  while ((m = re.exec(command))) {
    const toks = (m[1].match(/"[^"]*"|'[^']*'|\S+/g) || []).map((t) => t.replace(/^["']|["']$/g, ''));
    const two = ['run', 'quarantine', 'plan'].includes(toks[0]) && toks[1] && !toks[1].startsWith('-');
    const name = two ? `${toks[0]} ${toks[1]}` : toks[0];
    if (name === sub) found.push(toks.slice(two ? 2 : 1));
  }
  return found;
}

function describeAct(command, input, o) {
  let sessionId = input.session_id;
  const [args] = invocations(command, 'act');
  if (args) {
    const s = parseArgs(args).flags.session;
    if (typeof s === 'string') sessionId = s;
  }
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

function describeRestore(command, qctx) {
  const lines = [];
  for (const args of invocations(command, 'restore')) {
    const [runId, ...ids] = parseArgs(args)._;
    if (!runId) continue;
    const batch = listQuarantine(qctx).find((b) => b.runId === runId);
    const what = ids.length ? `${plural(ids.length, 'item')} (${ids.join(', ')}) of ` : '';
    const entries = openRecords(qctx.env, runId).open.map(({ r }) => r).filter((r) => ids.includes(r.findingId));
    for (const { entry } of entries) lines.push(`pc-care restore: will switch the startup entry ${showText(entry.name, 150)} (${showText(entry.kind, 40)}) on again.`);
    if (!batch && entries.length) continue;
    if (!ids.length) lines.push('pc-care restore: what a security check took away stays away unless its id is named.');
    lines.push(batch
      ? `pc-care restore: will put ${what}quarantine batch ${batchLine(batch)} back at the original locations.`
      : `pc-care restore: no quarantine batch ${runId} was found, so it will refuse.`);
  }
  return lines.length ? lines.join('\n') : 'pc-care restore: will put quarantined items back at their original locations.';
}

function describePurge(command, qctx) {
  const lines = [];
  for (const args of invocations(command, 'quarantine purge')) {
    const { flags } = parseArgs(args);
    if (typeof flags.run === 'string') {
      const batch = listQuarantine(qctx).find((b) => b.runId === flags.run);
      lines.push(batch
        ? `pc-care quarantine purge: will permanently delete batch ${batchLine(batch)}. This cannot be undone.`
        : `pc-care quarantine purge: no quarantine batch ${flags.run} was found, so it will refuse.`);
    } else if (typeof flags['older-than'] === 'string') {
      const days = /^(\d+)d$/.exec(flags['older-than']);
      if (!days) continue;
      const old = listOld(qctx, Number(days[1]));
      const total = old.reduce((s, b) => s + b.sizeBytes, 0);
      lines.push(`pc-care quarantine purge: will permanently delete ${plural(old.length, 'batch')} older than ${days[1]} days` +
        `${old.length ? ` (${formatBytes(total)}: ${old.map((b) => b.runId).join(', ')})` : ''}. This cannot be undone.`);
    }
  }
  return lines.length ? lines.join('\n') : 'pc-care quarantine purge: will permanently delete quarantined items. This cannot be undone.';
}

// ---- shell tools ----

const AV_SCAN = "pc-care scan security --av-scan: will also start the quick scan of the installed antivirus. That can take up to 15 minutes, and the antivirus may act on what it finds by its own settings.";

function decideShell(input, o, open) {
  const command = input.tool_input && input.tool_input.command;
  // without a run only a line with the CLI in it is read at all
  if (!open && !/pc-care\.js/i.test(String(command))) return null;
  const c = classify(command, {
    tool: input.tool_name,
    pluginRoot: o.pluginRoot,
    home: home(o.env),
    userHome: o.userHome,
    env: o.env,
    platform: o.platform,
  });
  const scans = !!c.pcCare && !!c.pcCare.avScan;
  if (!open) return scans ? out('ask', AV_SCAN) : null;

  const deny = [];
  if (c.destructive.length) {
    deny.push(`Destructive command blocked during a pc-care run: ${c.destructive.join(', ')}. ` +
      "Use pc-care's plan approve + act instead (see the skill).");
  }
  if (c.dataDirWrite) deny.push("Writing pc-care's own files is not allowed during a run.");
  if (deny.length) return out('deny', deny.join('\n\n'));

  const ask = [];
  if (c.elevation.length) ask.push(`Elevation requested: ${c.elevation.join(', ')}. Claude should have told you why.`);
  const named = c.interpreter.filter((x) => x !== 'unparseable');
  if (c.interpreter.includes('unparseable')) ask.push('pc-care could not parse this command, so it cannot tell what it would do.');
  if (named.length) ask.push(`This runs code the guard cannot inspect (${named.join(', ')}).`);
  if (c.sensitive.length) ask.push(`This reads sensitive locations: ${c.sensitive.join(', ')}.`);
  if (scans) ask.push(AV_SCAN);
  if (c.pcCare) {
    // classify names only the riskiest pc-care subcommand, so describe every risky one on the line:
    // `quarantine purge ...; act` must still put the plan in the prompt.
    const qctx = { env: o.env, platform: o.platform, home: o.userHome, now: o.now, fs: o.fs };
    const describers = {
      act: () => describeAct(command, input, o),
      restore: () => describeRestore(command, qctx),
      'quarantine purge': () => describePurge(command, qctx),
    };
    const subs = Object.keys(describers).filter((s) => s === c.pcCare.sub || invocations(command, s).length);
    for (const sub of subs) {
      try {
        ask.push(describers[sub]());
      } catch {
        // a describer that fails must not lose the ask or the other reasons
        ask.push(`pc-care ${sub}: could not describe this action; check before allowing.`);
      }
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
    pluginRoot: opts.pluginRoot !== undefined ? opts.pluginRoot : (opts.env || process.env).CLAUDE_PLUGIN_ROOT,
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
    return null; // a session id that cannot name a run has none open
  }
  if (SHELLS.has(tool)) return decideShell(input, o, !!run);
  return run ? decideFile(input, o) : null;
}

module.exports = { decide };
