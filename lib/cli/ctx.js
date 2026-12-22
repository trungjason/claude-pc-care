'use strict';
const os = require('os');
const fs = require('fs');
const path = require('path');
const realExec = require('../exec');
const { isAdmin } = require('../admin');
const { paths } = require('../home');
const { cleanText } = require('../text');

// The context lib/quarantine.js needs, built from the CLI's io.
function cliCtx(io) {
  return { env: io.env, platform: process.platform, home: os.homedir(), now: new Date(), fs };
}

// The scanners' ctx for an open run (`scan disk`, and `scan security`). Build one per scan: the program list,
// last-used data and the folder walk are memoised per ctx object. What scanners log goes to pc-care.log.
async function scanCtx(io, run, { budgetMs }) {
  const platform = process.platform;
  const exec = realExec;
  const file = paths(io.env).log;
  const log = (message) => {
    try {
      fs.mkdirSync(path.dirname(file), { recursive: true });
      fs.appendFileSync(file, `${new Date().toISOString()} ${run.id} ${cleanText(message, 1000)}\n`);
    } catch {
      // a scan never fails because its log cannot be written
    }
  };
  const admin = await isAdmin(platform, exec);
  return { platform, home: os.homedir(), env: io.env, now: new Date(), exec, fs, isAdmin: admin, scope: run.scope, budgetMs, scanStartedAt: Date.now(), log };
}

module.exports = { cliCtx, scanCtx };
