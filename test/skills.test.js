'use strict';
// Skill text: it must stay loadable, name only commands the CLI has, and never pre-approve a command that changes files.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const { HANDS_OFF } = require('../lib/scan/disk/system');
const { read, parseSkill, checkCommands, checkSelectors, checkOutput, checkHardRules, checkAllowedTools } = require('./helpers/skill-checks');

const skill = (...p) => read('skills', 'disk-cleanup', ...p);
const load = () => parseSkill(skill('SKILL.md'));
const allText = () => ['SKILL.md', 'reference/tiers.md', 'reference/advice.md'].map((f) => skill(...f.split('/'))).join('\n');

test('frontmatter: name matches the folder, description says when to use it', () => {
  const { meta } = load();
  assert.equal(meta.name, 'disk-cleanup');
  assert.match(meta.description, /^Use when /);
  assert.ok(meta.description.length <= 1024);
  for (const words of ['disk is full', 'free up space', 'C:', 'D:', 'cache', 'leftover', 'unused program']) {
    assert.ok(meta.description.includes(words), `description lacks: ${words}`);
  }
});

test('frontmatter that a strict YAML parser refuses is refused', () => {
  const bad = (line) => () => parseSkill(`---\nname: x\n${line}\n---\nbody`);
  // the form this skill first shipped with: an unquoted value holding ": "
  assert.throws(bad("description: Use when the user wants to clean the C: or D: drive."), /unquoted YAML value/);
  assert.throws(bad('description: Use when full #1'), /unquoted YAML value/);
  for (const first of ['[', '{', '*', '&', '!', '|', '>', '%', '@', '`', '"', "'"]) {
    assert.throws(bad(`description: ${first}x`), /unquoted YAML value/, first);
  }
  assert.equal(parseSkill("---\ndescription: >-\n  clean the C: drive\n  today\n---\n").meta.description, 'clean the C: drive today');
  assert.equal(parseSkill("---\ndescription: 'the user''s C: drive'\n---\n").meta.description, "the user's C: drive");
});

test('the body is at most 200 lines; every command, flag and value in the skill is one the CLI takes', () => {
  assert.ok(load().body.split('\n').length <= 200);
  // SKILL.md only: the reference files quote other tools' flags, and hold no pc-care commands
  assert.ok(checkCommands(skill('SKILL.md'), { skill: 'disk-cleanup' }) >= 8);
  assert.doesNotMatch(skill('reference', 'tiers.md') + skill('reference', 'advice.md'), /pc-care\.js/);
});

test('selectors and quoted output match the source', () => {
  checkSelectors(allText());
  checkOutput(load().body, {
    phrases: ['Old quarantine:', 'Not everything was checked:', 'Notes:', 'Needs admin:', '[by hand]', 'Left out:',
      'Nothing to approve; left out: …', 'Reversible', 'Irreversible', 'Skipped', 'Freed now: … · Held in quarantine: …',
      'in-use', 'no-permission', 'no-quarantine', 'protected: …', 'gone', 'plan-mismatch', 'partial: …'],
    other: ['du', 'find', 'Get-ChildItem', '"C:/"', '"D:/"', '"/"', '[...]', 'security-scan', 'C:\\Windows\\Temp'],
  });
});

test('the hard rules are all there', () => {
  checkHardRules(load().body, ['with shell commands or file tools', 'Never act on 🔴', 'Never open file contents',
    'denies something', 'Never say space was freed', 'does not offer', '`run end` is the last command']);
});

test('allowed-tools covers the read-only commands, for Bash and PowerShell, and nothing that changes files', () => {
  checkAllowedTools(load().meta['allowed-tools'], { scan: 'scan disk' });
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
  const dir = path.join(__dirname, '..', 'lib', 'scan', 'disk');
  for (const f of fs.readdirSync(dir)) {
    for (const m of read('lib', 'scan', 'disk', f).matchAll(/category: '([^']+)'/g)) categories.add(m[1]);
  }
  for (const c of categories) assert.ok(advice.includes(`| ${c} |`), `no advice row for: ${c}`);
});
