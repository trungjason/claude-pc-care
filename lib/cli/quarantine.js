'use strict';
const { parseArgs } = require('./args');
const { cliCtx } = require('./ctx');
const { listQuarantine, purge } = require('../quarantine');
const { formatBytes } = require('../report');

const fail = (io, msg) => {
  io.stderr.write(`pc-care quarantine: ${msg}\n`);
  return 1;
};

const single = (v) => (typeof v === 'string' ? v : null);
const date = (iso) => iso.slice(0, 10);

async function quarantineCommand(args, io) {
  const { _: pos, flags } = parseArgs(args);
  const [sub] = pos;
  try {
    if (sub === 'list') {
      const batches = listQuarantine(cliCtx(io));
      if (batches.length === 0) io.stdout.write('Quarantine is empty\n');
      for (const b of batches) io.stdout.write(`${b.runId}  ${formatBytes(b.sizeBytes)}  ${b.root}  moved ${date(b.movedAt)}${b.security ? '  (from a security check)' : ''}\n`);
      return 0;
    }
    if (sub === 'purge') {
      const runId = single(flags.run);
      const older = single(flags['older-than']);
      if (('run' in flags) === ('older-than' in flags)) return fail(io, 'give exactly one of --run <run-id> or --older-than <n>d');
      let res;
      if ('run' in flags) {
        if (!runId) return fail(io, '--run needs a run id');
        res = purge({ runId, ctx: cliCtx(io) });
        if (res.purged.length === 0 && res.failed.length === 0) return fail(io, `no quarantine batch for run ${runId}`);
      } else {
        const m = /^(\d+)d$/.exec(older || '');
        if (!m || Number(m[1]) < 1) return fail(io, '--older-than needs a number of days such as 30d');
        res = purge({ olderThanDays: Number(m[1]), ctx: cliCtx(io) });
      }
      for (const f of res.failed) io.stderr.write(`pc-care quarantine: could not purge ${f.runId}: ${f.reason}\n`);
      io.stdout.write(`Purged ${res.purged.length} batch${res.purged.length === 1 ? '' : 'es'}, freed ${formatBytes(res.freedBytes)}\n`);
      return res.failed.length ? 1 : 0;
    }
    return fail(io, 'expected list or purge');
  } catch (e) {
    return fail(io, e.message);
  }
}

module.exports = quarantineCommand;
