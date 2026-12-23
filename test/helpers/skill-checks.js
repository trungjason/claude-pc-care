'use strict';
// Checks every skill's text must pass, shared by the skill tests. Each throws an AssertionError that names the fault.
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const { TIERS, SEVERITIES } = require('../../lib/findings');

const ROOT = path.join(__dirname, '..', '..');
const read = (...p) => fs.readFileSync(path.join(ROOT, ...p), 'utf8').replace(/\r\n/g, '\n');
const CLI = 'node "${CLAUDE_PLUGIN_ROOT}/bin/pc-care.js"';
const SESSION = '${CLAUDE_SESSION_ID}';

// A plain (unquoted) YAML value that a strict parser would refuse or cut short.
const unsafePlain = (v) => /^[-?:,[\]{}#&*!|>'"%@`]/.test(v) || /: | #|:$/.test(v);

function scalar(v) {
  if (/^'(?:[^']|'')*'$/.test(v)) return v.slice(1, -1).replace(/''/g, "'");
  if (/^"[^"\\]*"$/.test(v)) return v.slice(1, -1);
  assert.ok(!unsafePlain(v), `not valid as an unquoted YAML value: ${v}`);
  return v;
}

// The frontmatter shapes skills use: `key: value`, `key: >-` with indented lines, and `key:` with `  - item` lines.
function parseSkill(text) {
  const m = /^---\n([\s\S]*?)\n---\n([\s\S]*)$/.exec(text.replace(/\r\n/g, '\n'));
  assert.ok(m, 'no frontmatter');
  const meta = {};
  let list = null;
  let folded = null;
  for (const line of m[1].split('\n')) {
    const item = /^ {2}- (.+)$/.exec(line);
    if (item && list) {
      list.push(scalar(item[1]));
      continue;
    }
    if (folded && /^ {2}\S/.test(line)) {
      meta[folded] = `${meta[folded]} ${line.trim()}`.trim();
      continue;
    }
    const kv = /^([a-z-]+):(?: (.+))?$/.exec(line);
    assert.ok(kv, `unreadable frontmatter line: ${line}`);
    list = kv[2] === undefined ? [] : null;
    folded = kv[2] === '>-' ? kv[1] : null;
    meta[kv[1]] = list || (folded ? '' : scalar(kv[2]));
  }
  return { meta, body: m[2] };
}

// ---- commands and flags

// Each command of the CLI: the flags it reads, the file that reads them, and the flags a full command line must give.
const COMMANDS = {
  'run start': { file: 'run', flags: ['session', 'skill', 'scope'], required: ['session', 'skill', 'scope'] },
  'run end': { file: 'run', flags: ['session'], required: ['session'] },
  'run status': { file: 'run', flags: ['session'], required: ['session'] },
  'scan disk': { file: 'scan', flags: ['session', 'budget-s'], required: ['session'] },
  'scan security': { file: 'scan', flags: ['session', 'av-scan'], required: ['session'] },
  evidence: { file: 'evidence', flags: ['session'], required: ['session'] },
  report: { file: 'report', flags: ['session', 'json'], required: ['session'] },
  'plan approve': { file: 'plan', flags: ['session'], required: ['session'] },
  'plan show': { file: 'plan', flags: ['session'], required: ['session'] },
  act: { file: 'act', flags: ['session'], required: ['session'] },
  'quarantine list': { file: 'quarantine', flags: [], required: [] },
  'quarantine purge': { file: 'quarantine', flags: ['run', 'older-than'], required: [] },
  restore: { file: 'restore', flags: [], required: [] },
};

// { run: ['start', 'end', 'status'], report: [], ... } from the CLI's usage text.
function usage() {
  const out = {};
  for (const m of read('bin', 'pc-care.js').matchAll(/^ {2}([a-z]+)(?: ([a-z]+(?:\|[a-z]+)*))?[ \[<]/gm)) {
    out[m[1]] = [...(out[m[1]] || []), ...(m[2] ? m[2].split('|') : [])];
  }
  return out;
}

const fences = (text) => [...text.matchAll(/^```[^\n]*\n([\s\S]*?)^```/gm)].map((m) => m[1]);
const spans = (text) => [...text.replace(/^```[\s\S]*?^```/gm, '').matchAll(/`([^`\n]+)`/g)].map((m) => m[1]);
const commandName = (words) => {
  const two = words.slice(0, 2).join(' ');
  if (Object.hasOwn(COMMANDS, two)) return two;
  return Object.hasOwn(COMMANDS, words[0]) ? words[0] : null;
};

function checkFlags(name, words, where) {
  words.forEach((w) => {
    if (w.startsWith('--')) assert.ok(COMMANDS[name].flags.includes(w.slice(2)), `${name} has no flag ${w}: ${where}`);
  });
}

// Every command line written in the skill: it exists, its flags are that command's, and required values are right.
function checkCommands(text, { skill }) {
  const cmds = usage();
  assert.deepEqual(cmds.plan, ['approve', 'show']); // the usage text was read correctly
  for (const [name, c] of Object.entries(COMMANDS)) {
    const [first, sub] = name.split(' ');
    assert.ok(Object.hasOwn(cmds, first) && (!sub || cmds[first].includes(sub)), `${name} is not in the CLI usage`);
    const source = read('lib', 'cli', `${c.file}.js`);
    for (const f of c.flags) assert.ok(new RegExp(`['.]${f}\\b`).test(source), `lib/cli/${c.file}.js does not read --${f}`);
  }
  assert.ok(read('lib', 'cli', 'run.js').includes(`'${skill}'`), `run start does not accept --skill ${skill}`);
  let full = 0;
  const lines = [...fences(text).flatMap((f) => f.split('\n')), ...spans(text)];
  for (const line of lines) {
    const at = line.indexOf(CLI);
    const words = (at < 0 ? line : line.slice(at + CLI.length)).trim().match(/"[^"]*"|\S+/g) || [];
    const name = commandName(words);
    if (at < 0) {
      if (name) checkFlags(name, words, line); // a command mentioned in prose, such as `report ... --json`
      continue;
    }
    full++;
    assert.ok(name, `unknown command: ${line}`);
    checkFlags(name, words, line);
    const value = (flag) => words[words.indexOf(`--${flag}`) + 1];
    for (const f of COMMANDS[name].required) assert.ok(words.includes(`--${f}`), `${name} without --${f}: ${line}`);
    if (words.includes('--session')) assert.equal(value('session'), SESSION, line);
    if (words.includes('--skill')) assert.equal(value('skill'), skill, line);
    if (words.includes('--scope')) assert.match(value('scope') || '', /^"[^"]+"$/, line);
    if (name === 'quarantine purge') assert.equal(['--run', '--older-than'].filter((f) => words.includes(f)).length, 1, line);
  }
  const known = new Set(Object.values(COMMANDS).flatMap((c) => c.flags));
  for (const m of spans(text).join('\n').matchAll(/(?<![\w-])--([a-z][a-z-]*)/g)) assert.ok(known.has(m[1]), `unknown flag: --${m[1]}`);
  return full;
}

// ---- selectors and quoted output

function checkSelectors(text) {
  for (const m of text.matchAll(/\b(tier|severity):([a-z]+)/g)) {
    const ok = m[1] === 'tier' ? TIERS.filter((t) => t !== 'handsoff') : SEVERITIES;
    assert.ok(ok.includes(m[2]), `unknown selector: ${m[0]}`);
  }
}

function sources(dir = path.join(ROOT, 'lib')) {
  return fs.readdirSync(dir, { withFileTypes: true }).map((e) => {
    const p = path.join(dir, e.name);
    return e.isDirectory() ? sources(p) : fs.readFileSync(p, 'utf8');
  }).join('\n');
}

// `phrases` are the outputs the skill must quote. Every other code span that is not a command, flag, selector,
// placeholder or listed in `other` is taken to be output too, and must be text the CLI can print. `…` and `; `
// separate the parts that are looked up.
function checkOutput(text, { phrases, other }) {
  const all = sources();
  // the name of a refusal is made from its code: E_STILL_ON is printed as still-on
  const code = (p) => /^[a-z]+(-[a-z]+)*:?$/.test(p) && all.includes(`'E_${p.replace(':', '').replace(/-/g, '_').toUpperCase()}'`);
  const printed = (s) => s.split(/…|; /).map((p) => p.trim()).filter(Boolean).every((p) => all.includes(p) || code(p));
  const quoted = spans(text);
  for (const p of phrases) {
    assert.ok(quoted.includes(p), `output phrase not quoted in the skill: ${p}`);
    assert.ok(printed(p), `the CLI does not print: ${p}`);
  }
  for (const s of quoted) {
    if (other.includes(s) || s.includes(CLI) || commandName(s.split(' '))) continue;
    if (/^(--|<|(tier|severity):)/.test(s)) continue;
    assert.ok(printed(s), `the CLI does not print: ${s}`);
  }
}

// The "Hard rules" section exists and holds each rule, found by a key phrase.
function checkHardRules(body, rules) {
  const m = /^## Hard rules\n([\s\S]*?)(?=^## |(?![\s\S]))/m.exec(body);
  assert.ok(m, 'no "## Hard rules" section');
  for (const r of rules) assert.ok(m[1].includes(r), `hard rule missing: ${r}`);
}

// ---- allowed-tools

const READ_ONLY = ['run start --session s --skill x --scope "C:/"', 'run end --session s', 'run status --session s',
  'report --session s', 'plan show --session s', 'plan approve --session s tier:safe', 'quarantine list'];
const CHANGING = ['act --session s', 'restore 20260101-000000-abcd', 'quarantine purge --run x', 'quarantine purge --older-than 30d'];

// The read-only commands (`also`: the skill's own, its scan among them) are pre-approved for both shells; nothing that
// changes files is, nor what `never` names.
function checkAllowedTools(rules, { also, never = [] }) {
  const matches = (tool, command) => rules.some((rule) => {
    const m = /^(\w+)\((.*)\)$/.exec(rule);
    const re = m[2].replace(/[.*+?^${}()|[\]\\]/g, '\\$&').replace(/ \\\*$/, '( .*)?').replace(/\\\*/g, '.*');
    return m[1] === tool && new RegExp(`^${re}$`).test(command);
  });
  for (const tool of ['Bash', 'PowerShell']) {
    for (const ok of [...READ_ONLY, ...also]) assert.ok(matches(tool, `${CLI} ${ok}`), `${tool} not pre-approved: ${ok}`);
    for (const bad of [...CHANGING, ...never]) assert.equal(matches(tool, `${CLI} ${bad}`), false, `${tool} pre-approves: ${bad}`);
  }
  for (const rule of rules) {
    assert.ok(rule.startsWith(`Bash(${CLI} `) || rule.startsWith(`PowerShell(${CLI} `), `rule outside the CLI: ${rule}`);
    assert.doesNotMatch(rule, /\b(act|restore|purge)\b/);
  }
}

module.exports = { read, parseSkill, spans, fences, checkCommands, checkSelectors, checkOutput, checkHardRules, checkAllowedTools };
