'use strict';
const fs = require('fs');
const os = require('os');
const path = require('path');

// Fresh temp dir, also exported as PC_CARE_HOME so the CLI never touches the real data dir.
// Pass the node:test context `t` to remove the dir and restore PC_CARE_HOME when the test ends.
function tmpHome(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pc-care-'));
  const prev = process.env.PC_CARE_HOME;
  process.env.PC_CARE_HOME = dir;
  if (t) {
    t.after(() => {
      fs.rmSync(dir, { recursive: true, force: true });
      if (prev === undefined) delete process.env.PC_CARE_HOME;
      else process.env.PC_CARE_HOME = prev;
    });
  }
  return dir;
}

module.exports = { tmpHome };
