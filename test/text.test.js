'use strict';
// Shared cleaning of untrusted text (lib/text.js).
const test = require('node:test');
const assert = require('node:assert/strict');
const { cleanText, hasUnsafeChars } = require('../lib/text');

test('cleanText removes control, bidi, zero-width and tag characters and collapses whitespace', () => {
  assert.equal(cleanText('Evil\r\nApp\u0007\u202e   Pro'), 'Evil App Pro');
  assert.equal(cleanText('a\u200bb\u200dc\ufeffd'), 'abcd'); // zero-width: removed, not turned into a space
  assert.equal(cleanText('Foo\u00adBar'), 'FooBar'); // soft hyphen
  assert.equal(cleanText('x\u2060\u2061\u2064y\u061cz'), 'xyz');
  assert.equal(cleanText('Tools' + String.fromCodePoint(0xe0041, 0xe0042, 0xe007f)), 'Tools'); // tag block hides text
  assert.equal(cleanText('a\u2028b\u2029c\u0085d\u007fe'), 'a b c d e');
  assert.equal(cleanText('a\ue000b\ud800c'), 'abc'); // private use and lone surrogates
  assert.equal(cleanText(null), '');
  assert.equal(cleanText(undefined), '');
  assert.equal(cleanText(42), '42');
});

test('cleanText keeps letters and combining marks exactly (Vietnamese, Thai, accents) and caps by characters', () => {
  for (const s of ['Trình soạn thảo Việt', 'Tiếng Việt nam', 'e\u0301cole', 'ภาษาไทย', 'Ünïcödé', '日本語アプリ']) assert.equal(cleanText(s), s);
  assert.equal(cleanText('x'.repeat(300)).length, 120);
  assert.equal([...cleanText('日'.repeat(200))].length, 120);
  assert.equal([...cleanText('😀'.repeat(200))].length, 120); // never cuts a surrogate pair
  assert.equal(cleanText('abcdef', 3), 'abc');
});

test('hasUnsafeChars flags what cleanText would change, without touching the value', () => {
  assert.equal(hasUnsafeChars('C:\\Program Files\\Foo Studio\\foo.exe'), false);
  assert.equal(hasUnsafeChars('/Applications/Trình Soạn.app'), false);
  for (const bad of ['a\u202eb', 'a\u200bb', 'a\nb', 'a\u0000b', 'a\u00adb', String.fromCodePoint(0xe0041), 'a\u2028b']) assert.equal(hasUnsafeChars(bad), true, JSON.stringify(bad));
});
