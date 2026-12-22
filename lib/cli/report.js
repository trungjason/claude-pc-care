'use strict';
// report --session <id> [--json]: prints the open run's findings.json again, without scanning.
const { parseArgs, single } = require('./args');
const { openRun, readFindings } = require('../plan');
const { runDir } = require('../runs');
const { renderDisk, renderSecurity } = require('../report');
const { cleanText } = require('../text');
const fs = require('fs');
const path = require('path');

// Stored paths are exact and may hold characters a terminal acts on. Written as \u escapes they are inert, and the
// JSON still parses to the same values (JSON.stringify has already escaped the C0 controls).
const UNSAFE = /[\u007f-\u009f\p{Cf}\p{Co}\p{Zl}\p{Zp}]/gu;
const escapeUnits = (c) => c.split('').map((u) => `\\u${u.charCodeAt(0).toString(16).padStart(4, '0')}`).join('');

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
    if (flags.json) io.stdout.write(raw.replace(FINGERPRINT, '').replace(UNSAFE, escapeUnits) + '\n');
    else if (run.skill === 'security-scan') io.stdout.write(renderSecurity({ ...JSON.parse(raw), findings }) + '\n');
    else io.stdout.write(renderDisk({ ...JSON.parse(raw), scope: run.scope, findings }) + '\n');
    return 0;
  } catch (e) {
    return fail(io, e.message);
  }
}

module.exports = reportCommand;
