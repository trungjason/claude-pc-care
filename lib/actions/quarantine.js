'use strict';
// quarantine: move each path to the quarantine folder on its own volume (lib/quarantine.js).
// Nothing is freed: the bytes are held until the user purges the batch.
const { quarantineItem } = require('../quarantine');

async function execute(item, ctx) {
  let held = 0;
  let moved = 0;
  const failed = [];
  for (const p of item.paths) {
    try {
      held += quarantineItem({ src: p, runId: ctx.runId, findingId: item.findingId, ctx }).sizeBytes;
      moved++;
    } catch (e) {
      failed.push({ path: p, error: e });
    }
  }
  if (moved === 0) {
    // `no-quarantine` unlocks permanent deletion, so it is the answer only when every path failed that way.
    const other = failed.find((f) => f.error.code !== 'E_NO_QUARANTINE') || failed[0];
    throw (other && other.error) || Object.assign(new Error('nothing to quarantine'), { code: 'E_NO_PATHS' });
  }
  const res = { freedBytes: 0, heldBytes: held };
  if (failed.length > 0) {
    res.note = `moved ${moved} of ${item.paths.length} paths; ${failed.length} failed`;
    res.failed = failed;
  }
  return res;
}

module.exports = { execute };
