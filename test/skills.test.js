'use strict';
// Skill text: it must stay loadable, name only commands the CLI has, and never pre-approve a command that changes files.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const { HANDS_OFF } = require('../lib/scan/disk/system');

const ROOT = path.join(__dirname, '..');
const read = (...p) => fs.readFileSync(path.join(ROOT, ...p), 'utf8').replace(/\r\n/g, '\n');
const skill = (...p) => read('skills', 'disk-cleanup', ...p);
const CLI = 'node "${CLAUDE_PLUGIN_ROOT}/bin/pc-care.js"';

// The frontmatter shapes used here: `key: value` and `key:` followed by `  - item` lines.
function parseSkill(text) {
  const m = /^---\n([\s\S]*?)\n---\n([\s\S]*)$/.exec(text);
  assert.ok(m, 'no frontmatter');
  const meta = {};
  let list = null;
  for (const line of m[1].split('\n')) {
    const item = /^ {2}- (.+)$/.exec(line);
    if (item && list) {
      list.push(item[1].replace(/^'(.*)'$/, '$1'));
      continue;
    }
    const kv = /^([a-z-]+):(?: (.+))?$/.exec(line);
    assert.ok(kv, `unreadable frontmatter line: ${line}`);
    list = kv[2] === undefined ? [] : null;
    meta[kv[1]] = list || kv[2];
  }
  return { meta, body: m[2] };
}

// { run: ['start', 'end', 'status'], report: [], ... } from the CLI's usage text.
function usage() {
  const out = {};
  for (const m of read('bin', 'pc-care.js').matchAll(/^ {2}([a-z]+)(?: ([a-z]+(?:\|[a-z]+)*))?[ \[<]/gm)) {
    out[m[1]] = m[2] ? m[2].split('|') : [];
  }
  return out;
}

test('frontmatter: name matches the folder, description says when to use it', () => {
  const { meta } = parseSkill(skill('SKILL.md'));
  assert.equal(meta.name, 'disk-cleanup');
  assert.match(meta.description, /^Use when /);
  assert.ok(meta.description.length <= 1024);
  for (const words of ['disk is full', 'free up space', 'C:', 'D:', 'cache', 'leftover', 'unused program']) {
    assert.ok(meta.description.includes(words), `description lacks: ${words}`);
  }
});

test('the body is at most 200 lines and every command in the skill exists in the CLI', () => {
  assert.ok(parseSkill(skill('SKILL.md')).body.split('\n').length <= 200);
  const cmds = usage();
  assert.deepEqual(cmds.plan, ['approve', 'show']); // the usage text was read correctly
  let seen = 0;
  for (const text of [skill('SKILL.md'), skill('reference', 'tiers.md'), skill('reference', 'advice.md')]) {
    for (const m of text.matchAll(/pc-care\.js" ([a-z]+)(?: ([a-z]+))?/g)) {
      seen++;
      assert.ok(Object.hasOwn(cmds, m[1]), `unknown command: ${m[1]}`);
      if (cmds[m[1]].length) assert.ok(cmds[m[1]].includes(m[2]), `unknown subcommand: ${m[1]} ${m[2]}`);
    }
  }
  assert.ok(seen >= 8, `only ${seen} commands found`);
});

test('allowed-tools covers the read-only commands, for Bash and PowerShell, and nothing that changes files', () => {
  const rules = parseSkill(skill('SKILL.md')).meta['allowed-tools'];
  const matches = (tool, command) => rules.some((rule) => {
    const m = /^(\w+)\((.*)\)$/.exec(rule);
    const re = m[2].replace(/[.*+?^${}()|[\]\\]/g, '\\$&').replace(/ \\\*$/, '( .*)?').replace(/\\\*/g, '.*');
    return m[1] === tool && new RegExp(`^${re}$`).test(command);
  });
  for (const tool of ['Bash', 'PowerShell']) {
    for (const ok of ['run start --session s --skill disk-cleanup --scope "C:/"', 'run end --session s', 'run status --session s',
      'scan disk --session s', 'report --session s', 'plan show --session s', 'plan approve --session s tier:safe', 'quarantine list']) {
      assert.ok(matches(tool, `${CLI} ${ok}`), `${tool} not pre-approved: ${ok}`);
    }
    for (const bad of ['act --session s', 'restore 20260101-000000-abcd', 'quarantine purge --run x', 'quarantine purge --older-than 30d']) {
      assert.equal(matches(tool, `${CLI} ${bad}`), false, `${tool} pre-approves: ${bad}`);
    }
  }
  for (const rule of rules) {
    assert.ok(rule.startsWith(`Bash(${CLI} `) || rule.startsWith(`PowerShell(${CLI} `), `rule outside the CLI: ${rule}`);
    assert.doesNotMatch(rule, /\b(act|restore|purge)\b/);
  }
});

test('tiers.md carries the hands-off wording of the scanner, word for word', () => {
  const text = skill('reference', 'tiers.md');
  for (const { title, reasons } of Object.values(HANDS_OFF)) {
    for (const s of [title, ...reasons]) assert.ok(text.includes(s), `missing from tiers.md: ${s}`);
  }
});

test('advice.md has a line for every category the scanners report', () => {
  const advice = skill('reference', 'advice.md');
  const categories = new Set(JSON.parse(read('data', 'caches.json')).map((e) => e.category));
  const dir = path.join(ROOT, 'lib', 'scan', 'disk');
  for (const f of fs.readdirSync(dir)) {
    for (const m of read('lib', 'scan', 'disk', f).matchAll(/category: '([^']+)'/g)) categories.add(m[1]);
  }
  for (const c of categories) assert.ok(advice.includes(`| ${c} |`), `no advice row for: ${c}`);
});
