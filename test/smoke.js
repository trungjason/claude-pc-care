'use strict';
// Real-host smoke run: `node test/smoke.js --run` (without --run it does nothing). It scans this machine's home folder and changes nothing: it starts a
// run, scans, checks every finding and ends the run. The data folder is a temp one it creates and removes; it never
// plans, acts, restores or purges. CI logs are public, so it prints counts only, never titles or paths.
const fs = require('fs');
const os = require('os');
const path = require('path');
const { main } = require('../bin/pc-care');
const { validate, TIERS, SEVERITIES } = require('../lib/findings');
const { isSensitive } = require('../lib/protect');
const { failedOutright } = require('../lib/scan/disk');

const SESSION = 'ci-smoke';
const OPT_IN = '--run';

// An error this script raised itself: its message holds no names, so it may be printed.
const failure = (message) => Object.assign(new Error(message), { ours: true });

// What may be printed about an error: our own message, else fixed text and at most a plain error code.
function describe(e) {
  if (e && e.ours) return e.message;
  return e && typeof e.code === 'string' && /^[A-Z][A-Z0-9_]*$/.test(e.code) ? `unexpected error (${e.code})` : 'unexpected error';
}

// -> what is wrong with a scan's findings.json, as sentences that hold counts and fixed text only.
function problemsIn(doc, opts) {
  const problems = [];
  const invalid = doc.findings.map(validate).filter((errors) => errors.length > 0);
  const sensitive = doc.findings.filter((f) => f.paths.some((p) => isSensitive(p, opts))).length;
  const failed = doc.notes.map(failedOutright).filter(Boolean);
  // validate() answers with fixed sentences that hold no names
  if (invalid.length > 0) problems.push(`${invalid.length} invalid findings: ${[...new Set(invalid.flat())].join('; ')}`);
  if (sensitive > 0) problems.push(`${sensitive} findings have a sensitive path`);
  if (failed.length > 0) problems.push(`${failed.length} checks failed outright: ${failed.join(', ')}`);
  return problems;
}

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
  if (code !== 0) throw failure(`pc-care ${argv[0]} ${argv[1]} exited with ${code}`);
  return io;
}

// The security scan, without the antivirus scan: counts only. -> problems.
async function securitySmoke(env) {
  const started = Date.now();
  const id = /run (\S+) started/.exec((await command(env, ['run', 'start', '--session', SESSION, '--skill', 'security-scan', '--scope', path.parse(os.homedir()).root])).out.join(''))[1];
  try {
    await command(env, ['scan', 'security', '--session', SESSION]);
    const doc = JSON.parse(fs.readFileSync(path.join(env.PC_CARE_HOME, 'runs', id, 'findings.json'), 'utf8'));
    const invalid = doc.findings.map(validate).filter((errors) => errors.length > 0);
    const signals = {};
    for (const s of doc.findings.flatMap((f) => f.evidence.signals)) signals[s] = (signals[s] || 0) + 1;
    process.stdout.write([
      `security findings: ${doc.findings.length} (${SEVERITIES.map((s) => `${s} ${doc.findings.filter((f) => f.severity === s).length}`).join(', ')})`,
      `signs: ${Object.entries(signals).map(([k, n]) => `${k} ${n}`).join(', ') || 'none'}`,
      `security needs admin: ${doc.needsAdmin.length}`,
      `security notes: ${doc.notes.length}`,
      `security partial: ${doc.partial ? 'yes' : 'no'}`,
      `security seconds: ${Math.round((Date.now() - started) / 1000)}`,
    ].join('\n') + '\n');
    return invalid.length > 0 ? [`${invalid.length} invalid security findings: ${[...new Set(invalid.flat())].join('; ')}`] : [];
  } finally {
    await command(env, ['run', 'end', '--session', SESSION]);
  }
}

async function smoke() {
  const data = fs.mkdtempSync(path.join(os.tmpdir(), 'pc-care-smoke-'));
  const env = { ...process.env, PC_CARE_HOME: data };
  const started = Date.now();
  let problems = [];
  try {
    await command(env, ['run', 'start', '--session', SESSION, '--skill', 'disk-cleanup', '--scope', os.homedir()]);
    try {
      await command(env, ['scan', 'disk', '--session', SESSION, '--budget-s', '60']);
      const doc = JSON.parse((await command(env, ['report', '--session', SESSION, '--json'])).out.join(''));
      problems = problemsIn(doc, { platform: process.platform, home: os.homedir(), env });
      const count = (tier) => doc.findings.filter((f) => f.tier === tier).length;
      process.stdout.write([
        `findings: ${doc.findings.length} (${TIERS.map((t) => `${t} ${count(t)}`).join(', ')})`,
        `roll-ups: ${doc.findings.filter((f) => f.kind === 'rollup').length}`,
        `needs admin: ${doc.needsAdmin.length}`,
        `notes: ${doc.notes.length}`,
        `partial: ${doc.partial ? 'yes' : 'no'}`,
        `problems: ${problems.length}`,
        `seconds: ${Math.round((Date.now() - started) / 1000)}`,
      ].join('\n') + '\n');
    } finally {
      await command(env, ['run', 'end', '--session', SESSION]);
    }
    problems = problems.concat(await securitySmoke(env));
  } finally {
    fs.rmSync(data, { recursive: true, force: true });
  }
  if (problems.length > 0) throw failure(problems.join(' | '));
}

// `node --test` also loads this file, as a main module: the test runner marks its children, and then nothing runs.
// Scanning a real home folder is opt-in.
if (require.main === module && !process.env.NODE_TEST_CONTEXT) {
  if (!process.argv.includes(OPT_IN)) {
    process.stdout.write(`smoke: nothing scanned (pass ${OPT_IN} to scan this machine's home folder, read-only)\n`);
  } else {
    smoke().then(
      () => process.stdout.write('smoke: ok\n'),
      (e) => {
        process.stderr.write(`smoke: failed: ${describe(e)}\n`);
        process.exitCode = 1;
      },
    );
  }
}

module.exports = { OPT_IN, problemsIn, describe, failure };
