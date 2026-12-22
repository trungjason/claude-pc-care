'use strict';
// scan disk --session <id> [--budget-s 900]: scans the open disk-cleanup run's scope, writes the run's
// findings.json and prints the report. Progress goes to stderr, so stdout is the report alone.
const path = require('path');
const { parseArgs, single } = require('./args');
const { scanCtx } = require('./ctx');
const { openRun } = require('../plan');
const { runDir, writeAtomic } = require('../runs');
const { scanDisk } = require('../scan/disk');
const { renderDisk } = require('../report');
const { cleanText } = require('../text');

const USAGE = 'usage: scan disk --session <id> [--budget-s <seconds>]';
const DEFAULT_BUDGET_S = 900;

const fail = (io, msg) => {
  io.stderr.write(`pc-care scan: ${cleanText(msg, 500)}\n`);
  return 1;
};

// --budget-s as a positive number of seconds; anything else is a usage error.
function budgetSeconds(flags) {
  if (!('budget-s' in flags)) return DEFAULT_BUDGET_S;
  const raw = single(flags, 'budget-s');
  const n = raw && raw.trim() ? Number(raw) : NaN;
  if (!(Number.isFinite(n) && n > 0)) throw new Error(`--budget-s needs a positive number of seconds; ${USAGE}`);
  return n;
}

// io.scanCtx replaces the real scan context (tests).
async function scanCommand(args, io) {
  const { _: pos, flags } = parseArgs(args);
  try {
    if (pos[0] !== 'disk' || pos.length > 1) return fail(io, USAGE);
    const sessionId = single(flags, 'session');
    if (!sessionId) return fail(io, `--session <id> is required; ${USAGE}`);
    const budgetMs = budgetSeconds(flags) * 1000;
    const run = openRun({ env: io.env, sessionId, now: new Date() });
    if (run.skill !== 'disk-cleanup') return fail(io, `The open run is a ${run.skill} run: start a disk-cleanup run before scan disk`);

    const ctx = await (io.scanCtx || scanCtx)(io, run, { budgetMs });
    const result = await scanDisk(ctx, { progress: (step) => io.stderr.write(`Scanning: ${step}...\n`) });
    const doc = { ...result, scannedAt: new Date().toISOString() };
    writeAtomic(path.join(runDir(io.env, run.id), 'findings.json'), JSON.stringify(doc, null, 2));
    io.stdout.write(renderDisk({ scope: run.scope, ...doc }) + '\n');
    return 0;
  } catch (e) {
    return fail(io, e.message);
  }
}

module.exports = scanCommand;
