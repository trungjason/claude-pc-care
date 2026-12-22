'use strict';
const { parseArgs, single } = require('./args');
const { approvePlanDetailed, loadPlan, summarizePlan } = require('../plan');

const fail = (io, msg) => {
  io.stderr.write(`pc-care plan: ${msg}\n`);
  return 1;
};

// plan approve --session <id> <finding-id | <id>@<action> | tier:<tier> | severity:<sev> ...>
//   <id>@<action> names a finding and picks one of its other actions, e.g. <id>@delete-permanent for an item
//   act skipped with `no-quarantine`.
// plan show --session <id>
async function planCommand(args, io) {
  const { _: pos, flags } = parseArgs(args);
  const [sub, ...selectors] = pos;
  const now = new Date();
  try {
    if (!['approve', 'show'].includes(sub)) return fail(io, 'expected approve or show');
    const sessionId = single(flags, 'session');
    if (!sessionId) return fail(io, '--session <id> is required');
    if (sub === 'approve') {
      const { plan, leftOut } = approvePlanDetailed({ env: io.env, sessionId, selectors, now });
      io.stdout.write(summarizePlan(plan) + '\n');
      for (const l of leftOut) io.stdout.write(`Left out: ${l.title} [${l.findingId}] (${l.reason})\n`);
      return 0;
    }
    const plan = loadPlan({ env: io.env, sessionId, now });
    if (!plan) return fail(io, 'No approved plan for this run');
    io.stdout.write(summarizePlan(plan) + '\n');
    if (plan.executedAt) io.stdout.write(`(already executed ${plan.executedAt})\n`);
    return 0;
  } catch (e) {
    return fail(io, e.message);
  }
}

module.exports = planCommand;
