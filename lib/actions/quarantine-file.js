'use strict';
// quarantine-file: move one suspicious file aside, under a name nothing opens and (off Windows) without permissions.
// act has checked the path with isProtected. A restore needs the finding's id.
const nodeFs = require('fs');
const { quarantineItem } = require('../quarantine');
const { refuse } = require('./_security');

async function execute(item, ctx) {
  const [file, ...more] = item.paths;
  if (!file || more.length > 0) throw refuse('E_NOT_A_FILE', 'quarantine-file moves exactly one file');
  if (!(ctx.fs || nodeFs).lstatSync(file).isFile()) throw refuse('E_NOT_A_FILE', 'it is a folder or a link, not a file');
  const r = quarantineItem({ src: file, runId: ctx.runId, findingId: item.findingId, ctx, security: true, seal: true });
  const note = [
    `moved to quarantine; to put it back: restore ${ctx.runId} ${item.findingId}`,
    'if it was running it keeps running until it is ended in the task manager or the PC restarts (stop it first next time: its stop-process action)',
    ...(r.unlocked ? ['its permissions could not be taken away'] : []),
  ].join('; ');
  return { freedBytes: 0, heldBytes: r.sizeBytes, note };
}

module.exports = { execute };
