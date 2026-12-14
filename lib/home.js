'use strict';
const os = require('os');
const path = require('path');

// The data directory: ~/.pc-care on every OS; PC_CARE_HOME overrides it (tests).
function home(env) {
  return (env && env.PC_CARE_HOME) || path.join(os.homedir(), '.pc-care');
}

function paths(env) {
  const root = home(env);
  return {
    root,
    runs: path.join(root, 'runs'),
    active: path.join(root, 'active'),
    log: path.join(root, 'pc-care.log'),
    guardLog: path.join(root, 'guard.log'),
    quarantineIndex: path.join(root, 'quarantine', 'index.json'),
    evidence: path.join(root, 'evidence'),
  };
}

module.exports = { home, paths };
