'use strict';
// scan disk --session <id> [--budget-s 900]: scans the open disk-cleanup run's scope.
// scan security --session <id> [--av-scan]: looks over the whole PC for the open security-scan run; the antivirus
// quick scan is started only with --av-scan.
// Both write the run's findings.json and print the report. Progress goes to stderr, so stdout is the report alone.
const path = require('path');
const { parseArgs, single } = require('./args');
const { scanCtx } = require('./ctx');
const { openRun } = require('../plan');
const { runDir, writeAtomic } = require('../runs');
const { scanDisk } = require('../scan/disk');
const { renderDisk, renderSecurity } = require('../report');
const { scanSecurity } = require('../scan/security');
const { cleanText } = require('../text');

const USAGE = 'usage: scan disk --session <id> [--budget-s <seconds>] | scan security --session <id> [--av-scan]';
const SKILL_OF = { disk: 'disk-cleanup', security: 'security-scan' };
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
    const what = pos[0];
    if (!Object.hasOwn(SKILL_OF, what) || pos.length > 1) return fail(io, USAGE);
    // a flag that takes no value: anything after it is a mistake, not a yes
    if ('av-scan' in flags && (what !== 'security' || flags['av-scan'] !== true)) return fail(io, USAGE);
    const sessionId = single(flags, 'session');
    if (!sessionId) return fail(io, `--session <id> is required; ${USAGE}`);
    const budgetMs = what === 'disk' ? budgetSeconds(flags) * 1000 : undefined;
    const run = openRun({ env: io.env, sessionId, now: new Date() });
    if (run.skill !== SKILL_OF[what]) return fail(io, `The open run is a ${run.skill} run: start a ${SKILL_OF[what]} run before scan ${what}`);

    const ctx = await (io.scanCtx || scanCtx)(io, run, { budgetMs });
    const progress = (step) => io.stderr.write(`Scanning: ${step}...\n`);
    const result = what === 'disk' ? await scanDisk(ctx, { progress }) : await scanSecurity(ctx, { progress, avScan: flags['av-scan'] === true });
    const doc = { ...result, scannedAt: new Date().toISOString() };
    writeAtomic(path.join(runDir(io.env, run.id), 'findings.json'), JSON.stringify(doc, null, 2));
    io.stdout.write((what === 'disk' ? renderDisk({ scope: run.scope, ...doc }) : renderSecurity(doc)) + '\n');
    return 0;
  } catch (e) {
    return fail(io, e.message);
  }
}

module.exports = scanCommand;
