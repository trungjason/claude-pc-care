'use strict';
// Untrusted text (program names, publishers, versions read from the registry, plists and package
// databases) ends up in permission prompts and in Claude's context. This is the one place that cleans it.
//   cleanText: for display text. Removes control characters, every format character (bidi controls,
//     zero-width characters, U+00AD, U+2060-2064, U+061C, the U+E0000 tag block), line and paragraph
//     separators, private-use and lone surrogate code points; collapses whitespace; caps the length.
//     Letters and combining marks (Vietnamese, Thai, ...) are left exactly as they are.
//   hasUnsafeChars: for paths and command arguments, which must never be altered (a changed path is a
//     different file): the caller drops the whole value instead when this is true.
const SPACE_LIKE = /[\p{Cc}\p{Zl}\p{Zp}]/gu; // C0, DEL, C1 (newlines and tabs included), U+2028, U+2029
const INVISIBLE = /[\p{Cf}\p{Co}\p{Cs}]/gu;
const UNSAFE = /[\p{Cc}\p{Cf}\p{Co}\p{Cs}\p{Zl}\p{Zp}]/u;

const MAX_TEXT = 120;

function cleanText(value, max = MAX_TEXT) {
  if (value === null || value === undefined) return '';
  const s = String(value).replace(SPACE_LIKE, ' ').replace(INVISIBLE, '').replace(/\s+/gu, ' ').trim();
  return [...s].slice(0, max).join('').trim();
}

// For a whole report line built from such text: the same characters removed, spacing and length left as they are.
function stripUnsafe(value) {
  return String(value).replace(SPACE_LIKE, ' ').replace(INVISIBLE, '');
}

function hasUnsafeChars(value) {
  return UNSAFE.test(String(value));
}

module.exports = { cleanText, stripUnsafe, hasUnsafeChars, MAX_TEXT };
