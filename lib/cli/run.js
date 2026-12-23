'use strict';
const { parseArgs } = require('./args');
const { startRun, activeRun, endRun } = require('../runs');
const { listOld } = require('../quarantine');
const { formatBytes } = require('../report');
const { cliCtx } = require('./ctx');

const SKILLS = ['disk-cleanup', 'security-scan'];

const fail = (io, msg) => {
  io.stderr.write(`pc-care run: ${msg}\n`);
  return 1;
};

// A flag the caller must give exactly once with a value. Throws a user-facing message otherwise.
function single(flags, name) {
  const v = flags[name];
  if (Array.isArray(v)) throw new Error(`--${name} given more than once`);
  return typeof v === 'string' ? v : null;
}

// --scope: one or more non-empty string values. An empty scope would make every path protected.
function scopeList(flags) {
  const list = [].concat(flags.scope === undefined ? [] : flags.scope);
  if (list.length === 0 || list.some((s) => typeof s !== 'string' || !s.trim())) {
    throw new Error('--scope <path> is required (give at least one, each with a value)');
  }
  return list;
}

// Batches in quarantine for 30+ days. A problem reading them must not stop a run from starting.
function oldBatches(io) {
  try {
    return listOld(cliCtx(io));
  } catch {
    return [];
  }
}

async function runCommand(args, io) {
  const { _: pos, flags } = parseArgs(args);
  const [sub] = pos;
  const now = new Date();
  try {
    if (!['start', 'end', 'status'].includes(sub)) return fail(io, 'expected start, end or status');
    const sessionId = single(flags, 'session');
    if (!sessionId) return fail(io, '--session <id> is required');

    if (sub === 'start') {
      const skill = single(flags, 'skill');
      if (!SKILLS.includes(skill)) return fail(io, `--skill must be one of: ${SKILLS.join(', ')}`);
      const scope = scopeList(flags);
      const run = startRun({ env: io.env, sessionId, skill, scope, now });
      io.stdout.write(`run ${run.id} started\n`);
      for (const b of oldBatches(io)) {
        io.stdout.write(`Old quarantine: ${b.runId} ${formatBytes(b.sizeBytes)} (moved ${b.movedAt.slice(0, 10)})${b.security ? ' (from a security check)' : ''} \u2014 offer to empty it${b.security ? ', which cannot be undone' : ''}\n`);
      }
      return 0;
    }
    if (sub === 'end') {
      const run = endRun({ env: io.env, sessionId, now });
      io.stdout.write(run ? `run ${run.id} ended\n` : 'no active run\n');
      return 0;
    }
    const run = activeRun({ env: io.env, sessionId, now });
    io.stdout.write(run ? `run ${run.id} active (${run.skill}, started ${run.startedAt})\n` : 'no active run\n');
    return 0;
  } catch (e) {
    return fail(io, e.message);
  }
}

module.exports = runCommand;
