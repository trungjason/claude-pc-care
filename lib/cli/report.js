'use strict';
// report --session <id> [--json]: prints the open run's findings.json again, without scanning.
const { parseArgs, single } = require('./args');
const { openRun, readFindings } = require('../plan');
const { runDir } = require('../runs');
const { renderDisk, renderSecurity } = require('../report');
const { cleanText, escapeUnsafe } = require('../text');
const fs = require('fs');
const path = require('path');

// the hash of a startup entry's command is for act's own comparison, never printed
const FINGERPRINT = /,\s*"fingerprint":\s*"[0-9a-f]{64}"/g;

const fail = (io, msg) => {
  io.stderr.write(`pc-care report: ${cleanText(msg, 500)}\n`);
  return 1;
};

async function reportCommand(args, io) {
  const { flags } = parseArgs(args);
  try {
    const sessionId = single(flags, 'session');
    if (!sessionId) return fail(io, '--session <id> is required');
    const run = openRun({ env: io.env, sessionId, now: new Date() });
    const findings = readFindings(io.env, run.id); // says so when nothing was scanned
    const raw = fs.readFileSync(path.join(runDir(io.env, run.id), 'findings.json'), 'utf8');
    if (flags.json) io.stdout.write(escapeUnsafe(raw.replace(FINGERPRINT, '')) + '\n');
    else if (run.skill === 'security-scan') io.stdout.write(renderSecurity({ ...JSON.parse(raw), findings }) + '\n');
    else io.stdout.write(renderDisk({ ...JSON.parse(raw), scope: run.scope, findings }) + '\n');
    return 0;
  } catch (e) {
    return fail(io, e.message);
  }
}

module.exports = reportCommand;
