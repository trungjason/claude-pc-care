#!/usr/bin/env node
'use strict';
const fs = require('fs');
const path = require('path');

const USAGE = `Usage: pc-care <command> [options]

Commands:
  run start|end|status    Open, close or inspect a session's run
  quarantine list|purge   Show quarantined batches, or permanently empty them
  restore <run-id> [ids]  Put quarantined items back and switch startup entries on again
                          (what a security run took away only by its id)
  scan disk               Scan the run's scope for space to reclaim (--budget-s <seconds>)
  scan security           Look the whole PC over for signs of malware (--av-scan: run the
                          antivirus quick scan too)
  report [--json]         Print the last scan again
  plan approve|show       Approve findings into the run's plan, or show it
                          (by id, <id>@<action>, tier:<tier> or severity:<sev>)
  act                     Run the approved plan
  evidence <finding-id>   Collect what is known about a security finding, with drafts to
                          report it (nothing is sent)
  --version               Print the pc-care version
`;

// One line per subcommand; each module exports async (args, io) -> exit code. Loaded when it is called: the hook runs
// before every tool call it is registered for.
const COMMANDS = {
  run: () => require('../lib/cli/run'),
  quarantine: () => require('../lib/cli/quarantine'),
  restore: () => require('../lib/cli/restore'),
  scan: () => require('../lib/cli/scan'),
  report: () => require('../lib/cli/report'),
  plan: () => require('../lib/cli/plan'),
  act: () => require('../lib/cli/act'),
  evidence: () => require('../lib/cli/evidence'),
  hook: () => require('../lib/cli/hook'), // internal PreToolUse entry point; deliberately not in USAGE
};

function version() {
  const pkg = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'package.json'), 'utf8'));
  return pkg.version;
}

// io = { stdin, stdout, stderr, env }; resolves to the process exit code.
async function main(argv, io) {
  const [cmd, ...rest] = argv;
  if (cmd === '--version') {
    io.stdout.write(version() + '\n');
    return 0;
  }
  if (Object.hasOwn(COMMANDS, cmd)) return COMMANDS[cmd]()(rest, io);
  io.stderr.write(USAGE);
  return 2;
}

if (require.main === module) {
  main(process.argv.slice(2), {
    stdin: process.stdin,
    stdout: process.stdout,
    stderr: process.stderr,
    env: process.env,
  })
    .then((code) => { process.exitCode = code; })
    .catch((e) => {
      process.stderr.write(`pc-care: ${e && e.message ? e.message : e}\n`);
      process.exitCode = 1;
    });
}

module.exports = { main };
