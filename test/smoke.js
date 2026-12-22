'use strict';
// Real-host smoke run: `node test/smoke.js`. It scans this machine's home folder and changes nothing: it starts a
// run, scans, checks every finding and ends the run. The data folder is a temp one it creates and removes; it never
// plans, acts, restores or purges. CI logs are public, so it prints counts only, never titles or paths.
const fs = require('fs');
const os = require('os');
const path = require('path');
const { main } = require('../bin/pc-care');
const { validate, TIERS } = require('../lib/findings');
const { isSensitive } = require('../lib/protect');

const SESSION = 'ci-smoke';

function capture(env) {
  const out = [];
  const err = [];
  return {
    env,
    out,
    err,
    stdout: { write: (s) => out.push(s) },
    stderr: {
      write: (s) => {
        err.push(s);
        if (s.startsWith('Scanning: ')) process.stdout.write(s); // fixed wording, safe to show
      },
    },
  };
}

// The command's exit code only: its messages may name paths.
async function command(env, argv) {
  const io = capture(env);
  const code = await main(argv, io);
  if (code !== 0) throw new Error(`pc-care ${argv[0]} ${argv[1]} exited with ${code}`);
  return io;
}

async function smoke() {
  const data = fs.mkdtempSync(path.join(os.tmpdir(), 'pc-care-smoke-'));
  const env = { ...process.env, PC_CARE_HOME: data };
  const started = Date.now();
  const problems = [];
  try {
    await command(env, ['run', 'start', '--session', SESSION, '--skill', 'disk-cleanup', '--scope', os.homedir()]);
    try {
      await command(env, ['scan', 'disk', '--session', SESSION, '--budget-s', '60']);
      const doc = JSON.parse((await command(env, ['report', '--session', SESSION, '--json'])).out.join(''));
      const invalid = doc.findings.map(validate).filter((errors) => errors.length > 0);
      const opts = { platform: process.platform, home: os.homedir(), env };
      const sensitive = doc.findings.filter((f) => f.paths.some((p) => isSensitive(p, opts))).length;
      // validate() answers with fixed sentences that hold no names
      if (invalid.length > 0) problems.push(`${invalid.length} invalid findings: ${[...new Set(invalid.flat())].join('; ')}`);
      if (sensitive > 0) problems.push(`${sensitive} findings have a sensitive path`);
      const count = (tier) => doc.findings.filter((f) => f.tier === tier).length;
      process.stdout.write([
        `findings: ${doc.findings.length} (${TIERS.map((t) => `${t} ${count(t)}`).join(', ')})`,
        `roll-ups: ${doc.findings.filter((f) => f.kind === 'rollup').length}`,
        `needs admin: ${doc.needsAdmin.length}`,
        `notes: ${doc.notes.length}`,
        `partial: ${doc.partial ? 'yes' : 'no'}`,
        `invalid: ${invalid.length}`,
        `sensitive paths: ${sensitive}`,
        `seconds: ${Math.round((Date.now() - started) / 1000)}`,
      ].join('\n') + '\n');
    } finally {
      await command(env, ['run', 'end', '--session', SESSION]);
    }
  } finally {
    fs.rmSync(data, { recursive: true, force: true });
  }
  if (problems.length > 0) throw new Error(problems.join(' | '));
}

// `node --test` also loads this file, as a main module: the test runner marks its children, and then nothing runs.
if (require.main === module && !process.env.NODE_TEST_CONTEXT) {
  smoke().then(
    () => process.stdout.write('smoke: ok\n'),
    (e) => {
      // a system error message can carry a path: show its code only
      process.stderr.write(`smoke: failed: ${e.code || e.message}\n`);
      process.exitCode = 1;
    },
  );
}
