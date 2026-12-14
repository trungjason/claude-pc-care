'use strict';
const os = require('os');
const fs = require('fs');

// The context lib/quarantine.js needs, built from the CLI's io.
function cliCtx(io) {
  return { env: io.env, platform: process.platform, home: os.homedir(), now: new Date(), fs };
}

module.exports = { cliCtx };
