'use strict';
// Text read from this PC, put into Markdown so that it stays text: no link, picture, mention, heading or HTML can
// come out of a file name.
const { showText } = require('./text');

const MAX = 600;

// One line in a code span, with a fence longer than any run of backticks in it.
function codeSpan(value) {
  const s = showText(value, MAX);
  if (!s) return '(empty)';
  const runs = s.match(/`+/g) || [];
  let n = 1;
  while (runs.some((r) => r.length === n)) n++;
  n = runs.length ? Math.max(n, ...runs.map((r) => r.length + 1)) : 1;
  const fence = '`'.repeat(n);
  const pad = /^`|`$/.test(s) ? ' ' : '';
  return `${fence}${pad}${s}${pad}${fence}`;
}

const isPiece = (v) => v !== null && typeof v === 'object' && typeof v.text === 'string' && typeof v.own === 'string';

// A template tag -> { text, own }. A piece made with it goes in as it is, a list of pieces one per line, a number as
// it is, and everything else through `clean` into a code span. `own` is the same text without the values.
function writer(clean) {
  return (strings, ...values) => {
    let text = strings[0];
    let own = strings[0];
    values.forEach((v, i) => {
      if (Array.isArray(v) && v.every(isPiece)) {
        text += v.map((p) => p.text).join('\n');
        own += v.map((p) => p.own).join('\n');
      } else if (isPiece(v)) {
        text += v.text;
        own += v.own;
      } else {
        text += Number.isFinite(v) ? String(v) : codeSpan(clean(String(v)));
      }
      text += strings[i + 1];
      own += strings[i + 1];
    });
    return { text, own };
  };
}

module.exports = { codeSpan, writer };
