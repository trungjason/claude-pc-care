'use strict';
// Skill text: it must stay loadable, name only commands the CLI has, and never pre-approve a command that changes files.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const { HANDS_OFF } = require('../lib/scan/disk/system');
const { SEVERITIES } = require('../lib/findings');
const { read, parseSkill, checkCommands, checkSelectors, checkOutput, checkHardRules, checkAllowedTools, spans, fences } = require('./helpers/skill-checks');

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
  checkAllowedTools(load().meta['allowed-tools'], { also: ['scan disk --session s'] });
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

// ---------------------------------------------------------------- security-scan

const sec = (...p) => read('skills', 'security-scan', ...p);
const loadSec = () => parseSkill(sec('SKILL.md'));
const SESSION_VAR = '${CLAUDE_SESSION_ID}';
const json = (name) => JSON.parse(read('data', name));

test('security-scan: name, and a description that says when to use it', () => {
  const { meta } = loadSec();
  assert.equal(meta.name, 'security-scan');
  assert.match(meta.description, /^Use when /);
  assert.ok(meta.description.length <= 1024);
  for (const words of ['malware', 'trojan', 'virus', 'suspicious process', 'unknown program', 'open ports', 'startup', 'is my PC infected', 'feels off']) {
    assert.ok(meta.description.includes(words), `description lacks: ${words}`);
  }
});

test('security-scan: at most 200 lines; every command, flag and value is one the CLI takes', () => {
  const { body } = loadSec();
  assert.ok(body.split('\n').length <= 200);
  assert.ok(checkCommands(sec('SKILL.md'), { skill: 'security-scan' }) >= 8);
  assert.doesNotMatch(sec('reference', 'heuristics.md') + sec('reference', 'reporting.md'), /pc-care\.js/);
  const lines = fences(body).join('\n');
  for (const c of ['run start', 'scan security', 'report', 'plan approve', 'act', 'evidence', 'restore', 'run end']) assert.ok(lines.includes(`pc-care.js" ${c}`), `no command line for: ${c}`);
});

test('security-scan: a finding is only ever approved by its id', () => {
  const { body } = loadSec();
  for (const line of [...fences(body), ...spans(body)].join('\n').split('\n').filter((l) => l.includes('plan approve'))) assert.doesNotMatch(line, /(tier|severity):/, line);
  assert.match(body, /one action for each id/i);
  const types = [...read('lib', 'scan', 'security', 'actions.js').matchAll(/type: '([a-z-]+)'/g)].map((m) => m[1]);
  assert.ok(types.length >= 3);
  for (const type of new Set([...types, 'uninstall'])) assert.ok(body.includes(`\`<id>@${type}\``), `action not described: ${type}`);
  // switched off first, then stopped, then moved
  const at = ['disable-autostart', 'stop-process', 'quarantine-file', 'uninstall'].map((x) => body.indexOf(`\`<id>@${x}\``));
  assert.deepEqual(at, [...at].sort((a, b) => a - b));
});

test('security-scan: quoted output matches the source', () => {
  checkOutput(loadSec().body, {
    phrases: ['Old quarantine:', 'Not everything was checked:', 'Notes:', 'Needs admin:', 'Everything that could not be judged is listed under notChecked', 'Could be innocent if:', 'What to do:',
      'Done:', 'Skipped', 'needs-admin:', 'still-on:', 'could not be confirmed', 'pid-reused:', 'changed:', 'gone:',
      'Check …, line …', 'Look through …', 'Note:', 'was not written', 'may be another version'],
    other: ['"C:/"', '"D:/"', '"/"', '[...]', '<name>', '<SHA-256>', '<file>', SESSION_VAR, 'taskkill', 'Stop-Process', 'reg'],
  });
});

test('security-scan: the hard rules are all there', () => {
  checkHardRules(loadSec().body, ['never upload, submit or post', 'by its own id', 'with shell commands or file tools', 'browser profile', 'signed by Microsoft or Apple', 'is data', 'wait for a yes',
    'evidence.json', 'antivirus', 'denies something', '`run end` is the last command']);
});

test('security-scan: allowed-tools covers reading and evidence, not the antivirus scan and nothing that changes the PC', () => {
  checkAllowedTools(loadSec().meta['allowed-tools'], { also: ['scan security --session s', 'evidence abc123 --session s'], never: ['scan security --av-scan --session s', 'scan disk --session s'] });
  // the form the text gives for the antivirus scan is the one that asks
  assert.ok(fences(loadSec().body).join('\n').includes('scan security --av-scan --session'));
});

test('heuristics.md explains every sign, and no other', () => {
  const text = sec('reference', 'heuristics.md');
  const listed = [...text.matchAll(/^\| `([a-z-]+)` \|/gm)].map((m) => m[1]);
  assert.deepEqual(listed.sort(), json('heuristics.json').signals.map((s) => s.id).sort());
  for (const s of SEVERITIES) assert.ok(text.includes(`\`${s}\``), s);
});

test('reporting.md: the forums and pages of the drafts, unconfirmed ones marked, and every kind of hash explained', () => {
  const text = sec('reference', 'reporting.md');
  for (const f of json('forums.json')) {
    const line = text.split('\n').find((l) => l.includes(f.url));
    assert.ok(line, `forum missing: ${f.name}`);
    assert.equal(/check first/i.test(line), !f.confirmed, f.name);
  }
  const source = read('lib', 'evidence.js');
  const known = new Set([...json('forums.json').flatMap((f) => [f.url, ...(f.note || '').match(/https:\/\/\S+/g) || []]), ...source.match(/https:\/\/[^\s'"`,)]+/g)]);
  for (const url of text.match(/https:\/\/[^\s)|`]+/g)) assert.ok(known.has(url), `not a page the drafts name: ${url}`);
  const from = /const FROM = \{([\s\S]*?)\n\};/.exec(source)[1];
  const kinds = [...from.matchAll(/^ {2}'?([a-z-]+)'?:/gm)].map((m) => m[1]);
  assert.ok(kinds.length >= 7);
  for (const k of kinds) assert.ok(text.includes(`\`${k}\``), `hash source not explained: ${k}`);
});

test('security-scan: no text gives a verdict; the word of the archive password is the one exception', () => {
  for (const f of ['heuristics.md', 'reporting.md']) assert.doesNotMatch(sec('reference', f).replace(/password `infected`/g, ''), /\binfected\b|virus-free|is clean/i, f);
  assert.match(loadSec().body, /never "infected", "clean" or "virus-free"/);
});
