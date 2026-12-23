'use strict';
// A second look at a text before it is written for others, which shares no pattern, no folding and no word rule with
// lib/redact.js: a mistake there must not hide itself here. It only knows the values of this PC and looks for each of
// them, and each part of a name, as a run of letters and digits, whatever stands between or around.
//   knownOf(identity) -> [{ kind, form, sure }]
//   lastCheck(text, own, known) -> [{ line, kind, certain, ordinary }], never the value
// ordinary: all that was found of this kind in the line are names that are ordinary words too, or part of one.
// `own`: the same text with the words of ours alone, line for line; what they hold is not counted.
// certain: four letters or more that are no ordinary word. The rest may be chance, and is only worth a look.
const { COMMON, HOLDERS, ORDINARY } = require('./words');

const LETTERS = {
  '\u00df': 'ss', '\u00e6': 'ae', '\u0153': 'oe', '\u00f8': 'o', '\u0111': 'd', '\u00f0': 'd', '\u00fe': 'th', '\u0142': 'l', '\u0131': 'i', '\u0127': 'h',
};
const LONG = { '\u00e4': 'ae', '\u00f6': 'oe', '\u00fc': 'ue', '\u00f8': 'oe', '\u00e5': 'aa' };

const swap = (s, table) => [...s].map((c) => table[c] || c).join('');
const lower = (s) => String(s).normalize('NFKC').toLowerCase().normalize('NFC');
const bare = (s) => swap(lower(s), LETTERS).normalize('NFKD').replace(/[^\p{L}\p{N}]/gu, '');

function formsOf(name) {
  const plain = bare(name);
  const long = bare(swap(lower(name), LONG));
  const short = plain.length > 4 ? plain.replace(/([aou])e/g, '$1') : plain;
  return [...new Set([plain, long, short])];
}

function pieces(name) {
  return String(name).replace(/(\p{Ll})(\p{Lu})/gu, '$1 $2').split(/[^\p{L}\p{N}\p{M}]+/u).flatMap((p) => [p, p.replace(/^\p{N}+|\p{N}+$/gu, '')]);
}

const isLatin = (s) => !/[^\u0000-\u024f]/.test(s);
const ordinary = (s) => COMMON.has(s) || ORDINARY.has(s) || HOLDERS.some((w) => w.includes(s));

function knownOf(id) {
  const out = new Map();
  const add = (kind, form, sure, usual = false) => {
    if (!out.has(form) || (sure && !out.get(form).sure)) out.set(form, { kind, form, sure, usual });
  };
  const names = (kind, list, parts) => {
    for (const name of list.filter((x) => typeof x === 'string')) {
      for (const piece of [name, ...(parts ? pieces(name) : [])]) {
        for (const form of formsOf(piece)) {
          if (/^\p{N}*$/u.test(form) || form.length < 2 || (isLatin(form) && form.length < 3)) continue;
          add(kind, form, (form.length >= 4 || !isLatin(form)) && !ordinary(form), ordinary(form));
        }
      }
    }
  };
  const all = (...keys) => keys.flatMap((k) => id[k] || []);
  const last = (p) => String(p).split(/[\\/]+/).filter(Boolean).pop() || '';
  const first = (h) => String(h).split('.')[0];
  names('user name', [...all('username', 'usernames', 'users'), ...all('home', 'homes').map(last)], true);
  names('computer name', all('hostname', 'hostnames').map(first), true);
  names('domain or company name', all('domains').flatMap((d) => [d, first(d)]), false);
  for (const mac of all('macs')) {
    const form = bare(mac);
    if (form.length === 12 && !/^0+$/.test(form)) add('network card address', form, true);
  }
  for (const ip of all('ips').map((x) => String(x).toLowerCase().replace(/%.*/, ''))) {
    if (/^(?:127\.|0\.|::1?$)/.test(ip) || ip.length < 6) continue;
    for (const sep of ip.includes(':') ? [':', '-'] : ['.', '-', '_']) add('local address', { address: ip.replace(/[.:]/g, sep) }, true);
  }
  return [...out.values()];
}

// Our placeholders and marks are no finds, whoever is called "home".
const OURS = /<(?:[A-Z][A-Z-]*|path left out|arguments left out)>|\(\d+ characters? left out\)/g;

// the line as it is, and with %XX read as UTF-8 and as Latin-1
function readingsOf(line) {
  const text = line.replace(OURS, ' ');
  if (!/%[0-9a-f]{2}/i.test(text)) return [text];
  const latin = text.replace(/%([0-9a-f]{2})/gi, (all, h) => String.fromCharCode(parseInt(h, 16)));
  const utf8 = text.replace(/(?:%[0-9a-f]{2})+/gi, (s) => Buffer.from(s.replace(/%/g, ''), 'hex').toString('utf8'));
  return [text, latin, utf8];
}

function countIn(s, form) {
  let n = 0;
  for (let at = s.indexOf(form); at >= 0; at = s.indexOf(form, at + 1)) n++;
  return n;
}

function addressIn(s, address) {
  let n = 0;
  for (let at = s.indexOf(address); at >= 0; at = s.indexOf(address, at + 1)) {
    if (!/[0-9a-f]/.test(s[at - 1] || '') && !/[0-9a-f]/.test(s[at + address.length] || '')) n++;
  }
  return n;
}

function counter(line) {
  const texts = readingsOf(line);
  const words = texts.map((t) => t.split(/\s+/).map(bare)); // no name comes out of the end of one word and the start of the next
  const joined = texts.map(bare);
  const low = texts.map((t) => t.toLowerCase());
  return {
    apart: (form) => Math.max(...words.map((list) => list.reduce((n, w) => n + countIn(w, form), 0))),
    joined: (form) => Math.max(...joined.map((s) => countIn(s, form))),
    address: (a) => Math.max(...low.map((s) => addressIn(s, a))),
  };
}

function lastCheck(text, own, known) {
  const out = [];
  const ours = String(own).split('\n');
  String(text).split('\n').forEach((line, i) => {
    const [all, mine] = [counter(line), counter(ours[i] || '')];
    const found = new Map();
    for (const { kind, form, sure, usual } of known) {
      let certain = null;
      if (form.address) certain = all.address(form.address) > mine.address(form.address) ? true : null;
      else if (all.apart(form) > mine.apart(form)) certain = sure;
      // the same letters with spaces between them: sure for a card address, chance is likely for a name
      else if (form.length > 4 && all.joined(form) > mine.joined(form)) certain = kind === 'network card address';
      if (certain === null) continue;
      const before = found.get(kind) || { certain: false, ordinary: true };
      found.set(kind, { certain: certain || before.certain, ordinary: !!usual && before.ordinary });
    }
    for (const [kind, x] of found) out.push({ line: i + 1, kind, ...x });
  });
  return out;
}

module.exports = { knownOf, lastCheck };
