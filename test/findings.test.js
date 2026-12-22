'use strict';
// Findings model: ids, validation, ordering, roll-ups.
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const { findingId, validate, sortDisk, rollUp } = require('../lib/findings');

const MB = 2 ** 20;

function disk(over) {
  return {
    id: 'x',
    skill: 'disk-cleanup',
    kind: 'cache',
    category: 'caches',
    title: 't',
    paths: ['p'],
    sizeBytes: 1,
    tier: 'safe',
    reasons: [],
    actions: [{ type: 'quarantine', reversible: true }],
    ...over,
  };
}

test('findingId is the first 10 hex of sha1(kind NUL key) and stable', () => {
  const want = crypto.createHash('sha1').update('cache\0/tmp/x').digest('hex').slice(0, 10);
  assert.equal(findingId('cache', '/tmp/x'), want);
  assert.match(findingId('cache', '/tmp/x'), /^[0-9a-f]{10}$/);
  assert.equal(findingId('cache', '/tmp/x'), findingId('cache', '/tmp/x'));
  assert.notEqual(findingId('cache', '/tmp/x'), findingId('leftover', '/tmp/x'));
});

test('validate accepts good disk, security and hint findings', () => {
  assert.deepEqual(validate(disk()), []);
  assert.deepEqual(
    validate({ id: 's', skill: 'security-scan', kind: 'process', category: 'proc', title: 't', paths: [], sizeBytes: 0, severity: 'look', reasons: [], actions: [] }),
    [],
  );
  assert.deepEqual(validate(disk({ kind: 'suspicious-hint', tier: undefined, actions: [] })), []);
});

test('validate rejects a handsoff finding with an action', () => {
  const errs = validate(disk({ tier: 'handsoff' }));
  assert.ok(errs.some((e) => /handsoff/.test(e)), errs.join('|'));
  assert.deepEqual(validate(disk({ tier: 'handsoff', actions: [] })), []);
});

test('validate requires tier for disk and severity for security, and sane fields', () => {
  assert.ok(validate(disk({ tier: undefined })).some((e) => /tier/.test(e)));
  assert.ok(validate(disk({ tier: 'nope' })).some((e) => /tier/.test(e)));
  const sec = { id: 's', skill: 'security-scan', kind: 'k', category: 'c', title: 't', paths: [], sizeBytes: 0, reasons: [], actions: [] };
  assert.ok(validate(sec).some((e) => /severity/.test(e)));
  assert.ok(validate({ ...sec, severity: 'bad' }).some((e) => /severity/.test(e)));
  assert.ok(validate(disk({ id: '' })).length > 0);
  assert.ok(validate(disk({ paths: 'x' })).length > 0);
  assert.ok(validate(disk({ sizeBytes: -1 })).length > 0);
  assert.ok(validate(disk({ actions: null })).length > 0);
  assert.ok(validate(disk({ skill: 'other' })).length > 0);
  assert.ok(validate(null).length > 0);
});

test('validate: a suspicious-hint needs actions []', () => {
  const errs = validate(disk({ kind: 'suspicious-hint', tier: undefined }));
  assert.ok(errs.some((e) => /suspicious-hint/.test(e)), errs.join('|'));
});

test('sortDisk orders by tier then size descending, without mutating', () => {
  const input = [
    disk({ id: 'y1', tier: 'yours', sizeBytes: 5 }),
    disk({ id: 's1', tier: 'safe', sizeBytes: 1 }),
    disk({ id: 'h1', tier: 'handsoff', sizeBytes: 99, actions: [] }),
    disk({ id: 'c1', tier: 'check', sizeBytes: 7 }),
    disk({ id: 's2', tier: 'safe', sizeBytes: 9 }),
    disk({ id: 'c2', tier: 'check', sizeBytes: 8 }),
  ];
  const copy = input.slice();
  assert.deepEqual(sortDisk(input).map((f) => f.id), ['s2', 's1', 'c2', 'c1', 'y1', 'h1']);
  assert.deepEqual(input, copy);
});

test('rollUp merges two 10 MB caches, leaves a 60 MB one', () => {
  const a = disk({ id: 'a', sizeBytes: 10 * MB, paths: ['/a'] });
  const b = disk({ id: 'b', sizeBytes: 10 * MB, paths: ['/b'] });
  const big = disk({ id: 'big', sizeBytes: 60 * MB, paths: ['/big'] });
  const out = rollUp([big, a, b]);
  assert.equal(out.length, 2);
  assert.equal(out[0].id, 'big');
  const r = out[1];
  assert.equal(r.kind, 'rollup');
  assert.equal(r.title, '2 smaller caches items');
  assert.equal(r.sizeBytes, 20 * MB);
  assert.deepEqual(r.paths, ['/a', '/b']);
  assert.deepEqual(r.members, ['a', 'b']);
  assert.equal(r.tier, 'safe');
  assert.equal(r.category, 'caches');
  assert.equal(r.skill, 'disk-cleanup');
  assert.deepEqual(validate(r), []);
  assert.equal(rollUp([a, b])[0].id, rollUp([a, b])[0].id);
});

test('rollUp never mixes action types: one roll-up per (tier, category, action type), actions kept', () => {
  const q = (id) => disk({ id, sizeBytes: MB, paths: [`/q/${id}`], actions: [{ type: 'quarantine', reversible: true }] });
  const n = (id) => disk({ id, sizeBytes: MB, paths: [`/n/${id}`], actions: [{ type: 'native-clean', reversible: false, command: ['x'] }] });
  const i = (id) => disk({ id, sizeBytes: MB, paths: [`/i/${id}`], actions: [] });
  const same = rollUp([q('a'), q('b')])[0];
  assert.deepEqual(same.actions.map((x) => x.type), ['quarantine', 'quarantine']);

  const out = rollUp([q('q1'), n('n1'), i('i1'), q('q2'), n('n2'), i('i2')]);
  assert.deepEqual(out.map((f) => f.kind), ['rollup', 'rollup', 'rollup']);
  const byType = (t) => out.find((f) => f.members.includes(t));
  assert.deepEqual(byType('q1').members, ['q1', 'q2']);
  assert.deepEqual(byType('q1').actions.map((x) => x.type), ['quarantine', 'quarantine']);
  assert.deepEqual(byType('n1').actions.map((x) => x.type), ['native-clean', 'native-clean']);
  assert.deepEqual(byType('i1').actions, [], 'only an all-info-only roll-up has no actions');
  assert.equal(new Set(out.map((f) => f.id)).size, 3, 'ids differ per action type');
  assert.equal(new Set(out.map((f) => f.title)).size, 3, 'two roll-ups of one category are told apart by title');
  for (const r of out) assert.deepEqual(validate(r), []);
  // the id carries the action type, and stays stable
  assert.notEqual(rollUp([q('a'), q('b')])[0].id, rollUp([n('a'), n('b')])[0].id);
  assert.equal(rollUp([q('a'), q('b')])[0].id, rollUp([q('a'), q('b')])[0].id);
  // a lone category keeps the plain title
  assert.equal(same.title, '2 smaller caches items');
});

test('rollUp leaves items alone that would have to mix: a lone type, a member with several actions', () => {
  const q = (id) => disk({ id, sizeBytes: MB, actions: [{ type: 'quarantine', reversible: true }] });
  const n = disk({ id: 'n', sizeBytes: MB, actions: [{ type: 'native-clean', reversible: false }] });
  assert.deepEqual(rollUp([q('a'), n]).map((f) => f.kind), ['cache', 'cache']);
  const multi = disk({ id: 'm', sizeBytes: MB, actions: [{ type: 'quarantine', reversible: true }, { type: 'native-clean', reversible: false }] });
  assert.deepEqual(rollUp([q('a'), q('b'), multi]).map((f) => f.id.length === 10 ? 'rollup' : f.id), ['rollup', 'm']);
  assert.deepEqual(rollUp([q('a'), multi]).map((f) => f.id), ['a', 'm']);
  const none = disk({ id: 'z', sizeBytes: MB, actions: [] });
  assert.deepEqual(rollUp([q('a'), none]).map((f) => f.id), ['a', 'z']);
});

test('rollUp groups per (tier, category) and leaves a lone small item as-is', () => {
  const a = disk({ id: 'a', sizeBytes: MB, category: 'caches' });
  const b = disk({ id: 'b', sizeBytes: MB, category: 'temp' });
  const c = disk({ id: 'c', sizeBytes: MB, category: 'caches', tier: 'check' });
  const out = rollUp([a, b, c]);
  assert.deepEqual(out.map((f) => f.id), ['a', 'b', 'c']);
  const two = rollUp([a, disk({ id: 'a2', sizeBytes: MB, category: 'caches' }), b]);
  assert.deepEqual(two.map((f) => f.kind), ['rollup', 'cache']);
});

test('rollUp never rolls up handsoff or suspicious-hint findings and honours minBytes', () => {
  const h1 = disk({ id: 'h1', tier: 'handsoff', sizeBytes: MB, actions: [] });
  const h2 = disk({ id: 'h2', tier: 'handsoff', sizeBytes: MB, actions: [] });
  const s1 = disk({ id: 's1', kind: 'suspicious-hint', tier: undefined, sizeBytes: 0, actions: [] });
  const s2 = disk({ id: 's2', kind: 'suspicious-hint', tier: undefined, sizeBytes: 0, actions: [] });
  assert.deepEqual(rollUp([h1, h2, s1, s2]).map((f) => f.id), ['h1', 'h2', 's1', 's2']);
  const a = disk({ id: 'a', sizeBytes: 200 });
  const b = disk({ id: 'b', sizeBytes: 300 });
  assert.equal(rollUp([a, b], 100).length, 2);
  assert.equal(rollUp([a, b], 1000).length, 1);
});

const small = (id, over) => disk({ id, sizeBytes: 0, paths: [], ...over });
const kinds = (list) => rollUp(list).map((f) => f.kind);
const CLEAN = { type: 'native-clean', reversible: false, command: ['docker', 'image', 'prune', '-a', '-f'] };

test('V1: outside safe, a finding with an action that cannot be undone is never rolled up', () => {
  const dock = (id) => small(id, { kind: 'docker', category: 'docker', tier: 'check', actions: [CLEAN] });
  assert.deepEqual(kinds([dock('a'), dock('b')]), ['docker', 'docker']);
  const perm = (id) => small(id, { tier: 'yours', actions: [{ type: 'delete-permanent', reversible: false }] });
  assert.deepEqual(kinds([perm('a'), perm('b')]), ['cache', 'cache']);
  // safe caches that rebuild themselves still roll up
  const safe = (id) => small(id, { actions: [{ type: 'delete-permanent', reversible: false }] });
  assert.deepEqual(kinds([safe('a'), safe('b')]), ['rollup']);
});

test('V1: an uninstall or an empty-bin is never rolled up, in any tier', () => {
  for (const type of ['uninstall', 'empty-bin']) {
    for (const tier of ['safe', 'check', 'yours']) {
      const one = (id) => small(id, { tier, actions: [{ type, reversible: type === 'uninstall' }] });
      assert.deepEqual(kinds([one('a'), one('b')]), ['cache', 'cache'], `${type} ${tier}`);
    }
  }
});

test('V2: a finding that must be picked by its own id is never rolled up', () => {
  const own = (id) => small(id, { tier: 'check', needsOwnId: true });
  assert.deepEqual(kinds([own('a'), own('b'), small('c', { tier: 'check' }), small('d', { tier: 'check' })]), ['cache', 'cache', 'rollup']);
});
