'use strict';
const { parseArgs, single } = require('./args');
const { cliCtx } = require('./ctx');
const { act } = require('../act');
const { renderActSummary } = require('../report');

const fail = (io, msg) => {
  io.stderr.write(`pc-care act: ${msg}\n`);
  return 1;
};

// act --session <id>: runs the approved plan.
async function actCommand(args, io) {
  const { flags } = parseArgs(args);
  try {
    const sessionId = single(flags, 'session');
    if (!sessionId) return fail(io, '--session <id> is required');
    const result = await act({ env: io.env, sessionId, ctx: cliCtx(io) });
    io.stdout.write(renderActSummary(result) + '\n');
    return 0;
  } catch (e) {
    return fail(io, e.message);
  }
}

module.exports = actCommand;
