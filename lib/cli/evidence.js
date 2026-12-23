'use strict';
// evidence <finding-id> --session <id>: writes the evidence bundle of a security finding and prints its folder and
// the redacted report, after a warning for each line that may still hold something private. Nothing is sent. io.ctx is added to the context (tests).
const { parseArgs, single } = require('./args');
const { cliCtx } = require('./ctx');
const realExec = require('../exec');
const { buildEvidence } = require('../evidence');
const { fullNamesOf } = require('../accountname');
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
    const ctx = { ...cliCtx(io), exec: realExec, ...io.ctx };
    const r = buildEvidence({ env: io.env, sessionId, findingId: pos[0], ctx: { ...ctx, fullNames: await fullNamesOf(ctx) } });
    const say = (line) => io.stdout.write(`${line}\n`);
    say(`Evidence folder (private, do not copy this line into a post or a search): ${r.dir}`);
    say(`Files: ${r.files.join(', ')}`);
    say('evidence.json and report.md are private. Nothing was sent; read the other files yourself before you share them.');
    for (const n of r.notes) say(`Note: ${n}`);
    const places = new Map();
    for (const w of r.warnings.filter((x) => !x.ordinary)) places.set(`${w.file}|${w.kind}`, [...(places.get(`${w.file}|${w.kind}`) || []), w.line]);
    for (const [key, lines] of places) {
      const [file, kind] = key.split('|');
      say(`Check ${file}, line ${lines.join(', ')}: this may hold part of a private value (${kind}), or only look like it.`);
    }
    for (const w of r.warnings.filter((x) => x.ordinary)) {
      say(`Look through ${w.file}: in ${w.lines.length} line${w.lines.length === 1 ? '' : 's'} there is an ordinary word that is also a name of this PC or part of one, probably by chance.`);
    }
    if (r.summary) say(`\n${r.summary}`);
    for (const x of r.refused) fail(io, `${x.file} was not written: after redaction it still held a value of this kind: ${x.kinds.join(', ')}`);
    return r.refused.length ? 1 : 0;
  } catch (e) {
    return fail(io, e.message);
  }
}

module.exports = evidenceCommand;
