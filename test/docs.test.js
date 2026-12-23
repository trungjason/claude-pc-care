'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const { main } = require('../bin/pc-care');

const ROOT = path.join(__dirname, '..');
const read = (p) => fs.readFileSync(path.join(ROOT, p), 'utf8').replace(/\r\n/g, '\n');
const DOCS = ['docs/how-it-works.md', 'docs/safety.md', 'docs/reference.md', 'docs/contributing-data.md'];

async function usage() {
  let text = '';
  await main([], { stdout: { write() {} }, stderr: { write: (s) => { text += s; } }, env: {} });
  return text;
}

test('README: short, says how to install, what it is and what it is not', () => {
  const readme = read('README.md');
  assert.ok(readme.trimEnd().split('\n').length <= 170);
  for (const s of ['/plugin marketplace add trungjason/claude-pc-care', '/plugin install pc-care@pc-care',
    'disk-cleanup', 'security-scan', 'beta', 'not an antivirus']) assert.ok(readme.includes(s), s);
  for (const d of DOCS) assert.ok(readme.includes(`](${d})`), d);
});

test('docs/reference.md names every subcommand and flag of the CLI usage', async () => {
  const text = await usage();
  const reference = read('docs/reference.md');
  const commands = [];
  for (const line of text.split('\n')) {
    const m = /^ {2}(--version|[a-z]+(?: [a-z|]+)?)/.exec(line);
    if (!m) continue;
    const [first, second] = m[1].split(' ');
    if (second && second.includes('|')) for (const s of second.split('|')) commands.push(`${first} ${s}`);
    else commands.push(m[1].replace(/ \[.*/, ''));
  }
  assert.ok(commands.length >= 14, commands.join(', '));
  for (const c of commands) assert.ok(reference.includes(c), c);
  for (const flag of text.match(/--[a-z-]+/g)) assert.ok(reference.includes(flag), flag);
  for (const s of ['--session', '--skill', '--scope', '--run', '--older-than', 'PC_CARE_HOME']) assert.ok(reference.includes(s), s);
});

test('docs/safety.md states the limits', () => {
  const safety = read('docs/safety.md');
  for (const s of ['not an antivirus', 'fails open', 'determined', 'beta', 'until it is emptied', "can't be undone",
    'uploads nothing', 'certificate', 'restore', 'quarantine purge']) assert.ok(safety.includes(s), s);
});

test('every relative link in the docs points at a file', () => {
  const files = ['README.md', 'CHANGELOG.md', ...DOCS, '.github/CONTRIBUTING.md', '.github/SECURITY.md'];
  for (const f of files) {
    for (const [, target] of read(f).matchAll(/\]\((?!https?:|#)([^)#]+)[^)]*\)/g)) {
      assert.ok(fs.existsSync(path.join(ROOT, path.dirname(f), target)), `${f}: ${target}`);
    }
  }
});

test('CHANGELOG has the 0.1.0 section', () => {
  assert.match(read('CHANGELOG.md'), /^## 0\.1\.0$/m);
});

test('the logo has no script and nothing from outside', () => {
  const svg = read('assets/logo.svg');
  assert.doesNotMatch(svg, /<script|<image|<foreignObject|href=|url\((?!#)|\son[a-z]+=/i);
});
