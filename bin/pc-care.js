#!/usr/bin/env node
'use strict';
const fs = require('fs');
const path = require('path');

const USAGE = `Usage: pc-care <command> [options]

Commands:
  --version    Print the pc-care version
`;

function version() {
  const pkg = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'package.json'), 'utf8'));
  return pkg.version;
}

// io = { stdin, stdout, stderr, env }; resolves to the process exit code.
async function main(argv, io) {
  const [cmd] = argv;
  if (cmd === '--version') {
    io.stdout.write(version() + '\n');
    return 0;
  }
  io.stderr.write(USAGE);
  return 2;
}

if (require.main === module) {
  main(process.argv.slice(2), {
    stdin: process.stdin,
    stdout: process.stdout,
    stderr: process.stderr,
    env: process.env,
  }).then((code) => { process.exitCode = code; });
}

module.exports = { main };
