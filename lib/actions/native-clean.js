'use strict';
// native-clean: run the owning tool's own cleaner. The command comes from the finding (a list:
// program first), never from the CLI, and is run without a shell.
const realExec = require('../exec');

const coded = (code, message) => Object.assign(new Error(message), { code });

async function execute(item, ctx) {
  const cmd = item.action.command;
  if (!Array.isArray(cmd) || cmd.length === 0 || cmd.some((a) => typeof a !== 'string' || !a)) {
    throw coded('E_BAD_COMMAND', 'native-clean needs a command list');
  }
  const [exe, ...rest] = cmd;
  const opts = {};
  if (Number.isFinite(item.action.timeoutMs) && item.action.timeoutMs > 0) opts.timeoutMs = item.action.timeoutMs;
  const r = await (ctx.exec || realExec).run(exe, rest, opts);
  if (r.timedOut) throw coded('TIMEOUT', `${exe} did not finish in time`);
  if (r.error === 'ENOENT') throw coded('E_TOOL_MISSING', `${exe} is not installed`);
  if (r.code !== 0) throw coded('E_NATIVE_FAILED', `${exe} exited with ${r.code}: ${String(r.stderr || '').trim().slice(-200)}`);
  // The cleaner does not say how much it freed: report the scanner's estimate (act prefers the measured delta).
  return { freedBytes: Number(item.sizeBytes) || 0, heldBytes: 0 };
}

module.exports = { execute };
