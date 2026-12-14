'use strict';
// quarantine: move each path to the quarantine folder on its own volume (lib/quarantine.js).
// Nothing is freed: the bytes are held until the user purges the batch.
const { quarantineItem } = require('../quarantine');

async function execute(item, ctx) {
  let held = 0;
  let moved = 0;
  const failures = [];
  for (const p of item.paths) {
    try {
      held += quarantineItem({ src: p, runId: ctx.runId, findingId: item.findingId, ctx }).sizeBytes;
      moved++;
    } catch (e) {
      failures.push(e);
    }
  }
  if (moved === 0) {
    throw failures[0] || Object.assign(new Error('nothing to quarantine'), { code: 'E_NO_PATHS' });
  }
  const res = { freedBytes: 0, heldBytes: held };
  if (failures.length > 0) res.note = `moved ${moved} of ${item.paths.length} paths; ${failures.length} failed (${failures[0].code || failures[0].message})`;
  return res;
}

module.exports = { execute };
