'use strict';
const { parseArgs } = require('./args');
const { cliCtx } = require('./ctx');
const { restoreRun } = require('../reenable');
const { stripUnsafe } = require('../text');
const { block } = require('../report');

const fail = (io, msg) => {
  io.stderr.write(`pc-care restore: ${msg}\n`);
  return 1;
};

// restore <run-id> [finding-id ...]: puts quarantined items back and switches startup entries on again. Without ids,
// what a security run took away stays away: each of those has to be named.
// io.ctx is added to the context (tests).
async function restoreCommand(args, io) {
  const { _: pos } = parseArgs(args);
  const [runId, ...ids] = pos;
  if (!runId) return fail(io, 'usage: restore <run-id> [finding-id ...]');
  try {
    const r = await restoreRun({ runId, ids, ctx: { ...cliCtx(io), ...io.ctx } });
    const say = (line) => io.stdout.write(`${stripUnsafe(line)}\n`);
    const back = r.restored.length + r.renamed.length + r.enabled.length;
    if (back + r.failed.length + r.held.length === 0) return fail(io, `nothing quarantined or switched off for run ${runId}`);
    for (const p of r.restored) say(`restored ${p}`);
    for (const x of r.renamed) say(`renamed ${x.from} -> ${x.to}`);
    for (const name of r.enabled) say(`switched on ${name}`);
    for (const note of r.notes) say(`note ${note}`);
    for (const id of r.held) say(`left as it is ${id}: from a security check, so name it to put it back: restore ${runId} ${id}`);
    for (const f of r.failed) io.stdout.write(`${stripUnsafe(`failed ${f.id}: `)}${block(f.reason, '   ')}\n`);
    say(`${r.restored.length} restored, ${r.renamed.length} renamed, ${r.enabled.length ? `${r.enabled.length} switched on, ` : ''}${r.failed.length} failed`);
    return r.failed.length || back === 0 ? 1 : 0;
  } catch (e) {
    return fail(io, e.message);
  }
}

module.exports = restoreCommand;
