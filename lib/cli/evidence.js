'use strict';
// evidence <finding-id> --session <id>: writes the evidence bundle of a security finding and prints its folder and
// the redacted report. Nothing is sent. io.ctx is added to the context (tests).
const { parseArgs, single } = require('./args');
const { cliCtx } = require('./ctx');
const { buildEvidence } = require('../evidence');
const { cleanText } = require('../text');

const USAGE = 'usage: evidence <finding-id> --session <id>';

const fail = (io, msg) => {
  io.stderr.write(`pc-care evidence: ${cleanText(msg, 500)}\n`);
  return 1;
};

async function evidenceCommand(args, io) {
  const { _: pos, flags } = parseArgs(args);
  try {
    const sessionId = single(flags, 'session');
    if (pos.length !== 1 || !sessionId) return fail(io, USAGE);
    const r = buildEvidence({ env: io.env, sessionId, findingId: pos[0], ctx: { ...cliCtx(io), ...io.ctx } });
    const say = (line) => io.stdout.write(`${line}\n`);
    say(`Evidence folder: ${r.dir}`);
    say(`Files: ${r.files.join(', ')}`);
    say('evidence.json and report.md are private. Nothing was sent; read the other files yourself before you share them.');
    for (const n of r.notes) say(`Note: ${n}`);
    if (r.summary) say(`\n${r.summary}`);
    for (const x of r.refused) fail(io, `${x.file} was not written: after redaction it still held a value of this kind: ${x.kinds.join(', ')}`);
    return r.refused.length ? 1 : 0;
  } catch (e) {
    return fail(io, e.message);
  }
}

module.exports = evidenceCommand;
