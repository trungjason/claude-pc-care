'use strict';
const { parseArgs } = require('./args');
const { startRun, activeRun, endRun } = require('../runs');

const SKILLS = ['disk-cleanup', 'security-scan'];

const fail = (io, msg) => {
  io.stderr.write(`pc-care run: ${msg}\n`);
  return 1;
};

// A flag the caller must give exactly once with a value.
const single = (v) => (typeof v === 'string' ? v : null);

async function runCommand(args, io) {
  const { _: pos, flags } = parseArgs(args);
  const [sub] = pos;
  const now = new Date();
  const sessionId = single(flags.session);
  try {
    if (!['start', 'end', 'status'].includes(sub)) return fail(io, 'expected start, end or status');
    if (!sessionId) return fail(io, '--session <id> is required');

    if (sub === 'start') {
      const skill = single(flags.skill);
      if (!SKILLS.includes(skill)) return fail(io, `--skill must be one of: ${SKILLS.join(', ')}`);
      const scope = [].concat(flags.scope === undefined || flags.scope === true ? [] : flags.scope);
      const run = startRun({ env: io.env, sessionId, skill, scope, now });
      io.stdout.write(`run ${run.id} started\n`);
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
