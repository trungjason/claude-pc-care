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

// For text that is measured, or shown where something could be hidden: also what only looks empty (Hangul fillers,
// the empty braille pattern) and everything else that is drawn as nothing (variation selectors and the like).
const BLANK = /[\u115f\u1160\u2800\u3164\uffa0]/gu;
const NOTHING = /\p{Default_Ignorable_Code_Point}/gu;

const MAX_TEXT = 120;

function cleanText(value, max = MAX_TEXT) {
  if (value === null || value === undefined) return '';
  const s = String(value).replace(SPACE_LIKE, ' ').replace(INVISIBLE, '').replace(/\s+/gu, ' ').trim();
  return [...s].slice(0, max).join('').trim();
}

// Everything that is not visible taken out, each run of white space one space. Not cut.
const tidy = (value) => (value === null || value === undefined ? '' : String(value))
  .replace(SPACE_LIKE, ' ').replace(BLANK, ' ').replace(INVISIBLE, '').replace(NOTHING, '').replace(/\s+/gu, ' ').trim();

const mark = (n) => ` ... (${n} character${n === 1 ? '' : 's'} left out)`;
const MARKS = / \.\.\. \((\d+) characters? left out\)/g;
const MARK_AT_END = new RegExp(`${MARKS.source}$`);

// The number of characters `text` stands for: what a mark in it says is counted, and not the mark.
function lengthOf(text) {
  let n = 0;
  const rest = text.replace(MARKS, (all, left) => {
    n += Number(left);
    return '';
  });
  return n + [...rest].length;
}

// The first `max` characters, and how many are missing. `lost`: already missing at its end. Text that was cut before
// keeps one mark, with the sum.
function cut(text, max, lost = 0) {
  const before = MARK_AT_END.exec(text);
  const chars = [...(before ? text.slice(0, before.index) : text)];
  const left = lost + (before ? Number(before[1]) : 0) + lengthOf(chars.slice(max).join(''));
  return left ? `${chars.slice(0, max).join('').trimEnd()}${mark(left)}` : text;
}

// Text for a prompt or a report: cleaned, and a cut is said.
const showText = (value, max = MAX_TEXT) => cut(tidy(value), max);

const PATH_START = 60;
const PATH_END = 260; // any file name fits

// A path for a prompt: a very long one is cut in the middle, so that the file name always shows.
function showPath(value) {
  const chars = [...tidy(value)];
  const left = chars.length - PATH_START - PATH_END;
  return left > 0 ? `${chars.slice(0, PATH_START).join('')}${mark(left)} ... ${chars.slice(-PATH_END).join('')}` : chars.join('');
}

// Does `text` name this file, as a whole word and not in a part that a cut has ended?
function namesFile(text, file) {
  const before = MARK_AT_END.exec(text);
  const body = before ? text.slice(0, before.index) : text;
  for (let at = body.indexOf(file); at >= 0; at = body.indexOf(file, at + 1)) {
    const next = body[at + file.length];
    if ((at === 0 || /[\s"'=:,(@]/.test(body[at - 1])) && (next === undefined ? !before : /[\s"',;)]/.test(next))) return true;
  }
  return false;
}

// For a whole report line built from such text: the same characters removed, spacing and length left as they are.
function stripUnsafe(value) {
  return String(value).replace(SPACE_LIKE, ' ').replace(INVISIBLE, '');
}

function hasUnsafeChars(value) {
  return UNSAFE.test(String(value));
}

// Does showText leave something out that cannot be seen?
const holdsHidden = (value) => hasUnsafeChars(value) || String(value).search(BLANK) >= 0 || String(value).search(NOTHING) >= 0;

// JSON holds exact values, and some characters in them a terminal or an editor acts on. Written as \u escapes they
// are inert and still parse to the same values (JSON.stringify has escaped the C0 controls already).
const INERT = /[\u007f-\u009f\p{Cf}\p{Co}\p{Zl}\p{Zp}]/gu;
const escapeUnsafe = (json) => json.replace(INERT, (c) => c.split('').map((u) => `\\u${u.charCodeAt(0).toString(16).padStart(4, '0')}`).join(''));

module.exports = { escapeUnsafe, cleanText, stripUnsafe, hasUnsafeChars, tidy, cut, showText, showPath, namesFile, holdsHidden, MAX_TEXT };
