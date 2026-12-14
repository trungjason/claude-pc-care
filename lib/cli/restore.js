'use strict';
const { parseArgs } = require('./args');
const { cliCtx } = require('./ctx');
const { restore } = require('../quarantine');

const fail = (io, msg) => {
  io.stderr.write(`pc-care restore: ${msg}\n`);
  return 1;
};

// restore <run-id> [finding-id ...]
async function restoreCommand(args, io) {
  const { _: pos } = parseArgs(args);
  const [runId, ...ids] = pos;
  if (!runId) return fail(io, 'usage: restore <run-id> [finding-id ...]');
  try {
    const r = restore({ runId, ids, ctx: cliCtx(io) });
    if (r.restored.length + r.renamed.length + r.failed.length === 0) return fail(io, `nothing quarantined for run ${runId}`);
    for (const p of r.restored) io.stdout.write(`restored ${p}\n`);
    for (const x of r.renamed) io.stdout.write(`renamed ${x.from} -> ${x.to}\n`);
    for (const f of r.failed) io.stdout.write(`failed ${f.id}: ${f.reason}\n`);
    io.stdout.write(`${r.restored.length} restored, ${r.renamed.length} renamed, ${r.failed.length} failed\n`);
    return r.failed.length ? 1 : 0;
  } catch (e) {
    return fail(io, e.message);
  }
}

module.exports = restoreCommand;
