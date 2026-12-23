'use strict';
// `pc-care hook`: the PreToolUse entry point. Reads the hook JSON from stdin, prints a decision
// (one JSON line) or nothing, and always exits 0. On any error it logs to guard.log and prints
// nothing, so a bug here fails open instead of bricking the session (spec 6.2).
// It runs before many tool calls, so the guard itself is only loaded when it can have something to say.
const fs = require('fs');
const path = require('path');
const { paths } = require('../home');
const { activeRun } = require('../runs');

async function readAll(stream) {
  const chunks = [];
  for await (const c of stream) chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(String(c)));
  return Buffer.concat(chunks).toString('utf8');
}

function logError(env, e) {
  try {
    const file = paths(env).guardLog;
    fs.mkdirSync(path.dirname(file), { recursive: true });
    const msg = String(e && e.message ? e.message : e).replace(/\s*\r?\n\s*/g, ' ');
    fs.appendFileSync(file, `${new Date().toISOString()} ${msg}\n`);
  } catch {
    // nowhere left to report to
  }
}

// decide() has nothing to say without an open run, unless a shell command names pc-care.
function concerns(input, env, now) {
  if (!input || typeof input !== 'object') return false;
  const command = input.tool_input && input.tool_input.command;
  if (typeof command === 'string' && /pc-care/i.test(command)) return true;
  try {
    return !!activeRun({ env, sessionId: input.session_id, now });
  } catch {
    return false; // a session id that cannot name a run has none open
  }
}

async function hookCommand(args, io) {
  const env = io.env || process.env;
  try {
    const input = JSON.parse(await readAll(io.stdin));
    const now = new Date();
    if (!concerns(input, env, now)) return 0;
    const { decide } = require('../guard/decide');
    const decision = decide(input, { env, now });
    if (decision) io.stdout.write(JSON.stringify(decision) + '\n');
  } catch (e) {
    logError(env, e);
  }
  return 0;
}

module.exports = hookCommand;
