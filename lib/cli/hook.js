'use strict';
// `pc-care hook`: the PreToolUse entry point. Reads the hook JSON from stdin, prints a decision
// (one JSON line) or nothing, and always exits 0. On any error it logs to guard.log and prints
// nothing, so a bug here fails open instead of bricking the session (spec 6.2).
const fs = require('fs');
const path = require('path');
const { paths } = require('../home');
const { decide } = require('../guard/decide');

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

async function hookCommand(args, io) {
  const env = io.env || process.env;
  try {
    const input = JSON.parse(await readAll(io.stdin));
    // bin/pc-care.js lives in the plugin root, which is what CLAUDE_PLUGIN_ROOT names.
    const pluginRoot = env.CLAUDE_PLUGIN_ROOT || path.resolve(__dirname, '..', '..');
    const decision = decide(input, { env, now: new Date(), pluginRoot });
    if (decision) io.stdout.write(JSON.stringify(decision) + '\n');
  } catch (e) {
    logError(env, e);
  }
  return 0;
}

module.exports = hookCommand;
