'use strict';
// The repo is public: no author paths or work identity may land in it.
// Blocked words are stored as SHA-256 fingerprints so this file doesn't publish them.
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..');
const SKIP = new Set(['.git', '.superpowers', 'node_modules']);
// Built from pieces so this file doesn't match itself.
const PATTERNS = [['C:', '/Users/'], ['C:', '\\Users\\'], ['C:', '\\\\Users\\\\']].map((p) => p.join(''));
const BLOCKED = new Set([
  'e49561245931cf3d2a88bb71fe5b8986b0370b60128d06fd42e519f4557768bb',
  '9b7f1edcd70be82933908ec7eab02f67cc19095c60c1b74c571c7125c640e8b8',
  '1da12ad294af1342688e9ca4ebf539ffe060d8964fc07a2bbdf834b4b144320d',
]);

const sha = (w) => crypto.createHash('sha256').update(w).digest('hex');

function scan(text, blocked = BLOCKED) {
  const hits = PATTERNS.filter((p) => text.includes(p));
  const list = [...blocked];
  for (const w of new Set(text.toLowerCase().match(/[a-z0-9_]+/g) || [])) {
    const i = list.indexOf(sha(w));
    if (i >= 0) hits.push(`blocked word #${i + 1}`);
  }
  return hits;
}

function files(dir) {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    if (SKIP.has(e.name)) return [];
    const p = path.join(dir, e.name);
    return e.isDirectory() ? files(p) : [p];
  });
}

test('scan finds a blocked word inside an email address, and a home path', () => {
  const blocked = new Set([sha('someone')]);
  assert.deepEqual(scan('mail me at Someone@example.com', blocked), ['blocked word #1']);
  assert.deepEqual(scan(`see ${PATTERNS[1]}x`, blocked), [PATTERNS[1]]);
  assert.deepEqual(scan('someones are fine', blocked), []);
});

test('repo contains no personal data', () => {
  const hits = [];
  for (const f of files(ROOT)) {
    for (const h of scan(fs.readFileSync(f, 'utf8'))) hits.push(path.relative(ROOT, f) + ': ' + h);
  }
  assert.deepEqual(hits, []);
});
