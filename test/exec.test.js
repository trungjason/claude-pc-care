'use strict';
// lib/exec.js output handling: streaming UTF-8 decoding and the truncation flag.
const test = require('node:test');
const assert = require('node:assert/strict');
const exec = require('../lib/exec');

test('run: a multi-byte character split across chunks is decoded whole (stdout and stderr)', async () => {
  const script = [
    "const b = Buffer.from('\\u20ac\\u20ac\\u20ac');", // three euro signs, 3 bytes each
    'process.stdout.write(b.subarray(0, 1));',
    'process.stderr.write(b.subarray(0, 2));',
    'setTimeout(() => { process.stdout.write(b.subarray(1, 4)); process.stderr.write(b.subarray(2, 5)); }, 150);',
    'setTimeout(() => { process.stdout.write(b.subarray(4)); process.stderr.write(b.subarray(5)); }, 300);',
  ].join('\n');
  const r = await exec.run(process.execPath, ['-e', script]);
  assert.equal(r.stdout, '\u20ac\u20ac\u20ac');
  assert.equal(r.stderr, '\u20ac\u20ac\u20ac');
  assert.equal(r.truncated, undefined);
});

test('run: output cut at the cap sets truncated: true; a small output has no such key', async () => {
  const big = await exec.run(process.execPath, ['-e', "process.stdout.write('a'.repeat(1500000))"]);
  assert.equal(big.truncated, true);
  assert.ok(big.stdout.length <= 1 << 20);
  assert.ok(big.stdout.length > 1000000);
  const bigErr = await exec.run(process.execPath, ['-e', "process.stderr.write('b'.repeat(1500000))"]);
  assert.equal(bigErr.truncated, true);
  const small = await exec.run(process.execPath, ['-e', "process.stdout.write('ok')"]);
  assert.deepEqual(small, { code: 0, stdout: 'ok', stderr: '', timedOut: false });
});

test('run: env is added on top of the own environment, and the output cap can be raised', async () => {
  const script = 'process.stdout.write([process.env.PCC_EXTRA, !!(process.env.PATH || process.env.Path)].join())';
  assert.equal((await exec.run(process.execPath, ['-e', script], { env: { PCC_EXTRA: 'x' } })).stdout, 'x,true');
  const big = await exec.run(process.execPath, ['-e', "process.stdout.write('a'.repeat(3 << 20))"], { maxOutput: 4 << 20 });
  assert.deepEqual([big.stdout.length, big.truncated], [3 << 20, undefined]);
});

test('run: a given variable replaces the inherited one whatever its case', { skip: process.platform !== 'win32' }, async (t) => {
  process.env.PCC_CASE = 'inherited';
  t.after(() => delete process.env.PCC_CASE);
  const r = await exec.run(process.execPath, ['-e', 'process.stdout.write(process.env.PCC_CASE)'], { env: { pcc_case: 'given' } });
  assert.equal(r.stdout, 'given');
});

test('ps: Windows PowerShell gets its own module path, not the one inherited from another shell', { skip: process.platform !== 'win32' }, async (t) => {
  const before = process.env.PSModulePath;
  t.after(() => {
    process.env.PSModulePath = before;
  });
  process.env.PSModulePath = 'C:\\pcc-nowhere';
  const r = await exec.ps('$env:PSModulePath');
  assert.doesNotMatch(r.stdout, /pcc-nowhere/);
  assert.match(r.stdout, /WindowsPowerShell\\v1\.0\\Modules/i);
});
