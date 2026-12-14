'use strict';
const fs = require('fs');
const os = require('os');
const path = require('path');

// Fresh temp dir, also exported as PC_CARE_HOME so the CLI never touches the real data dir.
function tmpHome() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pc-care-'));
  process.env.PC_CARE_HOME = dir;
  return dir;
}

module.exports = { tmpHome };
