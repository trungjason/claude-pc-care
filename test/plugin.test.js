'use strict';
// Plugin packaging: manifests and the CLI entry point.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const { main } = require('../bin/pc-care');
const { tmpHome } = require('./helpers/tmp');

const ROOT = path.join(__dirname, '..');
const readJson = (...p) => JSON.parse(fs.readFileSync(path.join(ROOT, ...p), 'utf8'));

function capture() {
  const out = [];
  const err = [];
  return {
    out,
    err,
    io: {
      stdin: null,
      stdout: { write: (s) => out.push(String(s)) },
      stderr: { write: (s) => err.push(String(s)) },
      env: {},
    },
  };
}

test('plugin.json: allowed name, version matches package.json, no network key', () => {
  const p = readJson('.claude-plugin', 'plugin.json');
  assert.equal(p.name, 'pc-care');
  assert.equal(/^(claude|anthropic|anthropics|cc-plugin)-/.test(p.name), false);
  assert.equal(p.version, readJson('package.json').version);
  assert.equal(p.version, '0.1.0');
  assert.equal('network' in p, false);
});

test('marketplace.json lists the repo root as the plugin', () => {
  const m = readJson('.claude-plugin', 'marketplace.json');
  assert.equal(m.name, 'pc-care');
  assert.equal(m.plugins.length, 1);
  assert.equal(m.plugins[0].name, 'pc-care');
  assert.equal(m.plugins[0].source, './');
});

test('main --version prints the package version and returns 0', async () => {
  const c = capture();
  assert.equal(await main(['--version'], c.io), 0);
  assert.equal(c.out.join('').trim(), '0.1.0');
  assert.deepEqual(c.err, []);
});

test('main with an unknown command prints usage to stderr and returns 2', async () => {
  const c = capture();
  assert.equal(await main(['nope'], c.io), 2);
  assert.deepEqual(c.out, []);
  assert.match(c.err.join(''), /usage/i);
});

test('tmpHome creates a fresh directory and sets PC_CARE_HOME', () => {
  const a = tmpHome();
  assert.equal(process.env.PC_CARE_HOME, a);
  assert.equal(fs.statSync(a).isDirectory(), true);
  assert.notEqual(tmpHome(), a);
});

test('hooks.json: one PreToolUse hook on every tool, run through node with a 10 s timeout', () => {
  const h = readJson('hooks', 'hooks.json');
  assert.deepEqual(Object.keys(h.hooks), ['PreToolUse']);
  assert.deepEqual(h.hooks.PreToolUse, [{
    matcher: '*',
    hooks: [{ type: 'command', command: 'node', args: ['${CLAUDE_PLUGIN_ROOT}/bin/pc-care.js', 'hook'], timeout: 10 }],
  }]);
});
