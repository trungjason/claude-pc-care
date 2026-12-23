'use strict';
// Takes out of a text what says whose PC it comes from, before the user shares it (spec 8.3), and looks whether
// something of that kind is left.
//
// The text is read in several ways (as it is; with %5C, \u005c and &#92; decoded), each folded: lower case, accents
// and invisible characters dropped. Every reading keeps the place of each character in the text, so what is found
// in a reading is replaced in the text itself. All finds are collected first and overlapping ones become one, named
// after the longest: no half of a name stays behind because another one was replaced before it.
//
// identity: { platform, home, homes, username, usernames, hostname, hostnames, domains, users, ips, macs, dataDir }
const nodeOs = require('os');
const nodeFs = require('fs');
const net = require('net');
const path = require('path');
const { COMMON, HOLDERS, ORDINARY } = require('./words');
const { DOMAIN } = require('./domains');

const PLACEHOLDER = /<(?:HOME|OTHER-HOME|USER-MEDIA|USER|HOST|SHARE|DOMAIN|COMPANY|LOCAL-IP|MAC|SID|EMAIL|TEMP|QUARANTINE|PC-CARE|RUN|FOLDER|path left out)>/g;
const HOLE = '\ue000'; // stands for a placeholder in a reading; private-use characters of the text itself are dropped
const DROPPED = /[\p{M}\p{Cf}\p{Co}\p{Cs}\p{Default_Ignorable_Code_Point}]/u;
const TRAIL = /[\p{M}\p{Cf}\p{Default_Ignorable_Code_Point}]*/uy;

// ---- readings ----

// a token is [character, start, end] in the text
function tokensOf(text) {
  const out = [];
  let at = 0;
  const plain = (to) => {
    for (const c of text.slice(at, to)) {
      out.push([c, at, at + c.length]);
      at += c.length;
    }
  };
  for (const m of text.matchAll(PLACEHOLDER)) {
    plain(m.index);
    out.push([HOLE, at, at + m[0].length, true]);
    at += m[0].length;
  }
  plain(text.length);
  return out;
}

// Each match of `re` in the tokens becomes the characters `decode` gives for it (null: left as it is).
function decoded(tokens, re, decode) {
  const s = tokens.map((t) => (t[0].length === 1 ? t[0] : HOLE)).join('');
  const out = [];
  let at = 0;
  let changed = false;
  for (const m of s.matchAll(re)) {
    const chars = decode(m[0]);
    if (chars === null) continue;
    changed = true;
    for (; at < m.index; at++) out.push(tokens[at]); // one by one: a long text is too much for one call
    const end = m.index + m[0].length;
    for (const c of chars) out.push([c, tokens[m.index][1], tokens[end - 1][2]]);
    at = end;
  }
  if (!changed) return null;
  for (; at < tokens.length; at++) out.push(tokens[at]);
  return out;
}

const codePoint = (n) => (Number.isInteger(n) && n > 0 && n <= 0x10ffff ? String.fromCodePoint(n) : null);
const ENTITIES = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", bsol: '\\', sol: '/', colon: ':', period: '.', commat: '@', nbsp: ' ', lowbar: '_' };
// bytes as UTF-8, and each one that is not as Latin-1
function textOfBytes(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length;) {
    const n = bytes[i] < 0x80 ? 1 : bytes[i] >= 0xf0 ? 4 : bytes[i] >= 0xe0 ? 3 : 2;
    const c = bytes.subarray(i, i + n).toString('utf8');
    const good = !c.includes('\ufffd');
    out += good ? c : String.fromCharCode(bytes[i]);
    i += good ? n : 1;
  }
  return out;
}
const percent = (tokens) => decoded(tokens, /(?:%[0-9a-f]{2})+/gi, (s) => textOfBytes(Buffer.from(s.replace(/%/g, ''), 'hex')));
const escapes = (tokens) => decoded(tokens, /(?:\\u[0-9a-f]{4})+|\\u\{[0-9a-f]{1,6}\}|\\x[0-9a-f]{2}/gi, (s) => {
  if (s[2] === '{') return codePoint(parseInt(s.slice(3), 16));
  return s.slice(2).split(/\\u/i).map((x) => String.fromCharCode(parseInt(x, 16))).join('');
});
const entities = (tokens) => decoded(tokens, /&(?:#\d{1,7}|#x[0-9a-f]{1,6}|[a-z]{2,6});/gi, (s) => {
  if (s[1] !== '#') return ENTITIES[s.slice(1, -1).toLowerCase()] || null;
  return codePoint(/x/i.test(s[2]) ? parseInt(s.slice(3), 16) : parseInt(s.slice(2), 10));
});
const markdown = (tokens) => decoded(tokens, /\\[!-/:-@[-`{-~]/g, (s) => s[1]);

// letters that are no other letter with an accent
const LETTERS = { '\u00df': 'ss', '\u0131': 'i', '\u0142': 'l', '\u00f8': 'o', '\u0111': 'd', '\u00f0': 'd', '\u00fe': 'th', '\u00e6': 'ae', '\u0153': 'oe', '\u0127': 'h' };
const foldChar = (c) => c.normalize('NFKD').toLowerCase().normalize('NFKD').replace(/[\u00df\u0131\u0142\u00f8\u0111\u00f0\u00fe\u00e6\u0153\u0127]/g, (x) => LETTERS[x]);
function foldedChars(c) {
  return [...foldChar(c)].filter((x) => !DROPPED.test(x)).join('');
}
const fold = (s) => [...String(s)].map(foldedChars).join('');

function reading(tokens) {
  let s = '';
  const at = [];
  const cased = [];
  for (const [c, a, b, hole] of tokens) {
    const f = hole ? HOLE : foldedChars(c);
    for (let i = 0; i < f.length; i++) {
      at.push([a, b]);
      cased.push(c);
    }
    s += f;
  }
  return { s, at, cased };
}

function readings(text, forMarkdown) {
  const plain = tokensOf(text);
  const list = [plain];
  let t = plain;
  for (let i = 0; i < 3 && t; i++) {
    t = percent(t);
    if (t) list.push(t);
  }
  for (const f of [escapes, entities, ...(forMarkdown ? [markdown] : [])]) {
    t = f(plain);
    if (t) list.push(t);
  }
  // one inside the other
  t = plain;
  for (const f of [entities, escapes, percent, entities, percent]) t = f(t) || t;
  if (t !== plain) list.push(t);
  return list.map(reading);
}

// ---- names ----

const esc = (s) => s.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&');
const GAP = '[\\s._-]*';
const partsOf = (name) => fold(name).split(/[\s._-]+/).filter(Boolean);
// how much a name says: letters outside Latin count double
// the parts of a name that may stand alone: Moe of "Ingrid Moe", "IngridMoe" and "ingrid.moe84"
const ownParts = (name) => partsOf(name.replace(/(\p{Ll})(\p{Lu})/gu, '$1 $2')).flatMap((p) => [p, p.replace(/^\p{N}+|\p{N}+$/gu, '')]);
// a name with its letters written out: M\u00fcller is also Mueller
const WRITTEN = { '\u00e4': 'ae', '\u00f6': 'oe', '\u00fc': 'ue', '\u00f8': 'oe', '\u00e5': 'aa', '\u00c4': 'Ae', '\u00d6': 'Oe', '\u00dc': 'Ue', '\u00d8': 'Oe', '\u00c5': 'Aa' };
const spellings = (name) => strings(name, name.normalize('NFC').replace(/[\u00e4\u00f6\u00fc\u00f8\u00e5\u00c4\u00d6\u00dc\u00d8\u00c5]/g, (c) => WRITTEN[c]));
// and the other way: mueller may be M\u00fcller
const contracted = (s) => (s.length > 4 ? s.replace(/([aou])e/g, '$1') : s);
const weightOf = (s) => [...s].reduce((n, c) => n + (c > '\u024f' ? 2 : 1), 0);

function strength(name) {
  const s = partsOf(name).join('');
  if (weightOf(s) < 3 || COMMON.has(s)) return 'weak';
  return weightOf(s) < 4 || ORDINARY.has(s) || HOLDERS.some((w) => w.includes(s)) ? 'word' : 'strong';
}

const isLetter = (c) => c !== undefined && /\p{L}/u.test(c);
const isUpper = (c) => c !== undefined && /\p{Lu}/u.test(c);
// a whole word, where myBobTools has three of them
function wholeWord(r, a, b) {
  const [before, first, last, after] = [r.cased[a - 1], r.cased[a], r.cased[b - 1], r.cased[b]];
  const next = r.cased[a + 1];
  const second = r.cased[b + 1];
  const starts = !isLetter(before) || (isUpper(first) && (!isUpper(before) || (isLetter(next) && !isUpper(next))));
  return starts && (!isLetter(after) || (isUpper(after) && (!isUpper(last) || (isLetter(second) && !isUpper(second)))));
}

// ---- what is looked for ----

const SEP = '[\\\\/]+';
const SEG = '[^\\\\/:*?"<>|\\r\\n\\ue000]';
// how a full path begins: C:\, \\?\C:\, /c/, /mnt/c/, /; or in the middle of a path
const ROOT = `(?:(?:[\\\\/]{2,4}[?.][\\\\/]{1,2})?[a-z]:${SEP}|(?<![^\\s"'=:,;(\\[{\`|>])${SEP}(?:(?:mnt|cygdrive)${SEP})?(?:[a-z]${SEP})?|(?<=[\\\\/]))`;
const NOT_PEOPLE = /^(?:public|default|default user|all users|shared|defaultapppool|linuxbrew|lost\+found|\.\.?)$/;

const strings = (...lists) => [...new Set(lists.flat(3).filter((x) => typeof x === 'string' && x.trim()).map((x) => x.trim()))];

const v4Private = (s) => {
  const [a, b, c, d] = s.split('.').map(Number);
  if ([a, b, c, d].some((n) => n > 255)) return false;
  return a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254) || (a === 100 && b >= 64 && b <= 127);
};

// the eight groups of an IPv6 address, or null
function v6Groups(ip) {
  if (!net.isIPv6(ip)) return null;
  const s = ip.replace(/(\d+)\.(\d+)\.(\d+)\.(\d+)$/, (all, a, b, c, d) => `${(a * 256 + +b).toString(16)}:${(c * 256 + +d).toString(16)}`);
  const [head, tail] = s.split('::').map((x) => (x ? x.split(':') : []));
  const groups = tail ? [...head, ...Array(8 - head.length - tail.length).fill('0'), ...tail] : head;
  return groups.map((g) => parseInt(g, 16));
}

function v6Local(ip, own) {
  const g = v6Groups(ip);
  if (!g) return false;
  if (g[0] === 0x2002) { // an IPv4 address in the form of 6to4
    const v4 = [g[1] >> 8, g[1] & 255, g[2] >> 8, g[2] & 255].join('.');
    return v4Private(v4) || own.v4.has(v4);
  }
  if ((g[0] & 0xffc0) === 0xfe80 || (g[0] & 0xfe00) === 0xfc00) return true;
  const mapped = g.slice(0, 5).every((x) => x === 0) && (g[5] === 0xffff || (g[5] === 0 && g[6] !== 0));
  if (mapped) {
    const v4 = [g[6] >> 8, g[6] & 255, g[7] >> 8, g[7] & 255].join('.');
    return v4Private(v4) || own.v4.has(v4);
  }
  return own.v6.some((o) => o.slice(0, 4).every((x, i) => x === g[i])); // the network of this home
}

const UNIT = /\.(?:service|socket|timer|target|mount|automount|slice|scope|path|device|swap)$/;

// -> [{ kind, find(reading) -> [[start, end, label], ...] }]. A label is text, or a function of (start, end) -> the
// text there, for what keeps a part of what was found.
function compile(id) {
  const rules = [];
  const add = (kind, source, label) => {
    const re = new RegExp(source, 'gu');
    rules.push({
      kind,
      find: (r, slice) => {
        const out = [];
        for (const m of r.s.matchAll(re)) {
          if (!m[0]) continue;
          const found = typeof label === 'function' ? label(m, r, slice) : { label };
          if (found) out.push({ a: m.index + (found.skip || 0), b: m.index + (found.length === undefined ? m[0].length : (found.skip || 0) + found.length), label: found.label, kind: found.kind || kind });
        }
        return out;
      },
    });
  };

  const homes = strings(id.home, id.homes).map((h) => h.replace(/[\\/]+$/, ''));
  const baseOf = (h) => h.split(/[\\/]/).pop();
  const inProfiles = (h) => /(?:^|[\\/])(?:users|home|documents and settings)[\\/][^\\/]+$/i.test(h);
  const own = strings(id.username, id.usernames, homes.filter(inProfiles).map(baseOf));
  const ownFolded = strings(own, homes.map(baseOf)).map(fold);
  const others = strings(id.users).filter((u) => !ownFolded.includes(fold(u)) && !NOT_PEOPLE.test(fold(u)));
  const people = [...own, ...others];
  const hosts = strings(id.hostname, id.hostnames).flatMap((h) => strings(h, h.split('.')[0], h.split('.')[0].slice(0, 15)));
  const domains = strings(id.domains).filter((d) => !hosts.some((h) => fold(h) === fold(d)));
  const flat = (name) => partsOf(name).map(esc).join(GAP);

  // links: scheme and host stay
  add('link with more than its host', `(?:([a-z][a-z0-9+.-]{1,30}):[\\\\/]{2}|(?<![\\p{L}\\p{N}.@-])www\\.)[^\\s"'<>|]*`, (m, r, slice) => {
    const start = m.index;
    const from = m[1] === undefined ? 0 : m[1].length + 3;
    const rest = m[0].slice(from);
    const end = rest.search(/[\\/?#]/);
    const authority = end < 0 ? rest : rest.slice(0, end);
    const tail = end < 0 ? '' : rest.slice(end);
    const userEnd = authority.lastIndexOf('@') + 1;
    // behind our own words for the path stands the end of a code span, or of a sentence
    if (!userEnd && /^[\\/]?(?:\ue000[`.,;:)]*)?`*$/.test(tail)) return null;
    if (/^[\\/?#]*`*$/.test(tail) && !userEnd) return null;
    const keep = slice(start, start + from) + slice(start + from + userEnd, start + from + authority.length);
    return { label: `${keep}${/[^\\/]/.test(tail) ? '/<path left out>' : ''}` };
  });

  add('link with more than its host', `(?<![\\\\/])(${DOMAIN}(?::\\d{1,5})?)[/?#][^\\s"'<>|\\ue000]*`, (m, r, slice) => (
    /^[/?#]*`*$/.test(m[0].slice(m[1].length)) ? null : { label: `${slice(m.index, m.index + m[1].length)}/<path left out>` }));

  // folders of pc-care
  const RUN = '\\d{8}-\\d{6}-[0-9a-f]{4}';
  add('place in quarantine', `${ROOT}(?:${SEG}{1,255}${SEP}){0,20}?\\.pc-care-quarantine(?:${SEP}${RUN}(?:${SEP}[\\w.-]+(?=[\\\\/]))?)?`, '<QUARANTINE>');
  for (const d of strings(id.dataDir)) {
    const segs = d.replace(/^[a-z]:/i, '').split(/[\\/]+/).filter(Boolean).map((x) => esc(fold(x)));
    if (!segs.length) continue;
    add('place in quarantine', `${ROOT}${segs.join(SEP)}${SEP}quarantine(?:${SEP}${RUN}(?:${SEP}[\\w.-]+(?=[\\\\/]))?)?`, '<QUARANTINE>');
    add('data folder of pc-care', `${ROOT}${segs.join(SEP)}(?![\\p{L}\\p{N}_-])`, '<PC-CARE>');
  }
  add('number of a pc-care run', RUN, '<RUN>');

  // home folders
  for (const h of homes) {
    const segs = h.replace(/^[a-z]:/i, '').split(/[\\/]+/).filter(Boolean).map((x) => esc(fold(x)));
    if (segs.length) add('home folder', `${ROOT}${segs.join(SEP)}(?![\\p{L}\\p{N}_~-])`, '<HOME>');
  }
  const short = ownFolded.map((n) => n.replace(/[^\p{L}\p{N}_-]/gu, '').slice(0, 6)).filter(Boolean);
  const isOwn = (seg) => ownFolded.some((n) => seg === n || seg.startsWith(`${n}.`)) || short.some((n) => seg.startsWith(`${n}~`) && /^~\d+$/.test(seg.slice(n.length)));
  const profile = (m) => {
    const seg = m[1].trim();
    if (NOT_PEOPLE.test(seg)) return null;
    return isOwn(seg) ? { label: '<HOME>' } : { label: '<OTHER-HOME>', kind: 'profile folder of another user' };
  };
  add('home folder', `${ROOT}(?:users|documents and settings)${SEP}(${SEG}{1,64}(?=[\\\\/])|${SEG}{1,64})`, profile);
  add('home folder', `${ROOT}(?<!users[\\\\/]{1,4})home${SEP}([^\\\\/:*?"<>|\\s\\ue000]{1,64})`, profile);
  add('temp folder of this user', `(?<![\\p{L}\\p{N}_.\\\\/-])(?:/private)?/var/folders/[^/\\s]+/[^/\\s]+(?:/[tc0x](?![\\p{L}\\p{N}_]))?`, '<TEMP>');
  add('home folder', `(?<![\\p{L}\\p{N}_.\\\\/\\ue000-])/(?:run/)?media/[^\\\\/\\s\\ue000]+`, '<USER-MEDIA>');

  // other computers and accounts
  const SHARE_NAME = `(?:${SEP}(?:${SEG}{1,80}(?=[\\\\/])|[^\\\\/:*?"<>|\\s\\ue000]{1,80}))`;
  const HOST_NAME = '(?![?.][\\\\/])[^\\\\/\\s:*?"<>|,;\\ue000]{1,255}';
  add('computer name', `(?<![\\p{L}\\p{N}:\\\\/.)\\ue000])[\\\\/]{2,4}(?:[?.][\\\\/]{1,2}unc[\\\\/]{1,2})?${HOST_NAME}${SHARE_NAME}`, '\\\\<HOST>\\<SHARE>');
  add('computer name', `(?<![\\p{L}\\p{N}:\\\\/.)\\ue000])\\\\{2}(?=[a-z\\d])${HOST_NAME}(?![\\\\/])`, '\\\\<HOST>');
  const account = (names, label, kind) => {
    if (names.length) add(kind, `(?<![\\p{L}\\p{N}\\\\/.:_-])(?:${names.map(flat).join('|')})\\\\+[^\\\\/:*?"<>|\\s,;)\\ue000]+`, `${label}\\<USER>`);
  };
  account(hosts, '<HOST>', 'computer name');
  account(domains, '<DOMAIN>', 'domain or company name');
  const LOCAL_PART = '(?<![\\p{L}\\p{N}._%+-])[\\p{L}\\p{N}._%+-]+';
  const QUOTED = '"[^"\\r\\n\\ue000]{1,64}"(?=@)';
  const DOT = '(?:\\.|\\s?[(\\[](?:dot|\\.)[)\\]]\\s?)';
  add('mail address', `(?:${QUOTED}|${LOCAL_PART})\\s?(?:@|\\(at\\)|\\[at\\])\\s?(?:[\\p{L}\\p{N}-]+${DOT})+[\\p{L}]{2,}`, (m) => (UNIT.test(m[0]) ? null : { label: '<EMAIL>' }));
  add('user name', `(?:${QUOTED}|${LOCAL_PART})@\\p{L}[\\p{L}\\p{N}_-]*(?![\\p{L}\\p{N}_-]|\\.[\\p{L}\\p{N}])`, '<USER>@<HOST>');
  if (people.length) {
    add('user name', `(?<=(?<!\\p{L})(?:user|username|user name|login|logon|account|owner)["']?\\s?[:=]\\s?["'\`]?)(?:${people.map(flat).filter(Boolean).join('|')})(?![\\p{L}\\p{N}])`, '<USER>');
  }

  // names, wherever they stand
  const nameRule = (name, label, kind) => {
    const how = strength(name);
    if (how === 'strong') add(kind, flat(name), label);
    else if (how === 'word') add(kind, flat(name), (m, r) => (wholeWord(r, m.index, m.index + m[0].length) ? { label } : null));
    else if (!COMMON.has(partsOf(name).join(''))) add(kind, `(?<=[\\\\/])${flat(name)}(?=[\\\\/])`, label); // a folder of that name
  };
  const wholeRule = (source, label, kind) => add(kind, source, (m, r) => (wholeWord(r, m.index, m.index + m[0].length) ? { label } : null));
  const partRule = (parts, least, label, kind) => {
    for (const p of new Set(parts)) {
      if (weightOf(p) < least || /^\p{N}*$/u.test(p) || strength(p) === 'weak') continue;
      if (strength(p) === 'strong') add(kind, esc(p), label);
      else wholeRule(esc(p), label, kind);
      const other = contracted(p);
      if (other !== p && strength(other) !== 'weak') wholeRule(esc(other), label, kind);
    }
  };
  for (const name of people.flatMap(spellings)) {
    if (!partsOf(name).length) continue;
    nameRule(name, '<USER>', 'user name');
    partRule(ownParts(name), 3, '<USER>', 'user name');
    const s = fold(name).replace(/[^\p{L}\p{N}_-]/gu, '').slice(0, 6);
    if (s.length === 6) add('user name', `${esc(s)}~\\d+`, '<USER>');
  }
  for (const name of hosts.flatMap(spellings)) {
    if (!partsOf(name).length) continue;
    nameRule(name, '<HOST>', 'computer name');
    partRule(partsOf(name), 4, '<HOST>', 'computer name');
  }
  for (const name of domains.flatMap(spellings)) if (partsOf(name).length) nameRule(name, '<DOMAIN>', 'domain or company name');
  add('computer name', '(?<![\\p{L}\\p{N}])(?:(?:desktop|laptop)-[a-z0-9]{7}|win-[a-z0-9]{11})(?![\\p{L}\\p{N}])', (m, r) => {
    const written = r.cased.slice(m.index, m.index + m[0].length).join('');
    return /\d/.test(m[0]) || written === written.toUpperCase() ? { label: '<HOST>' } : null;
  });
  add('computer name', '(?<![\\p{L}\\p{N}._-])(?:[\\p{L}\\p{N}_-]+\\.)+(?:local|lan|home|internal|corp|intranet|localdomain|box)(?![\\p{L}\\p{N}_-]|\\.[\\p{L}\\p{N}])',
    (m) => (/^(?:com|org|net|io|de|homebrew)\./.test(m[0]) ? null : { label: '<HOST>' }));
  add('computer name', '(?<![\\p{L}\\p{N}-])[\\p{L}\\p{N}-]{1,60}-(?:macbook|imac|mac-mini|mac-studio|mbp)(?:-(?:pro|air))?(?:-\\d+)?(?![\\p{L}\\p{N}])', '<HOST>');
  add('domain or company name', `(?<=onedrive\\s?-\\s?)(?!personal(?![\\p{L}]))(?!\\s)${SEG}${SEG}{0,80}?(?=[\\\\/]|["<>|\\r\\n]|$)`, '<COMPANY>');
  add('domain or company name', `(?<=dropbox\\s?\\()(?!personal\\))[^)\\\\/\\ue000]+(?=\\))`, '<COMPANY>');

  // addresses and numbers
  const ownIps = { v4: new Set(), v6: [] };
  for (const ip of strings(id.ips).map((x) => x.toLowerCase().replace(/%.*$/, ''))) {
    if (net.isIPv4(ip) && !/^(?:127\.|0\.)/.test(ip)) ownIps.v4.add(ip);
    const g = v6Groups(ip);
    if (g && g.slice(0, 4).some((x) => x)) ownIps.v6.push(g);
  }
  add('local address', '(?<![\\d.])\\d{1,3}([._-])\\d{1,3}\\1\\d{1,3}\\1\\d{1,3}(?!\\d|\\.\\d)', (m) => {
    const ip = m[0].split(m[1]).map(Number).join('.');
    return v4Private(ip) || ownIps.v4.has(ip) ? { label: '<LOCAL-IP>' } : null;
  });
  add('local address', '(?<![\\p{L}\\p{N}])[0-9a-f:]*:[0-9a-f:]*(?:(?:\\.\\d{1,3}){3})?(?:%[\\p{L}\\p{N}_.-]+)?', (m) => {
    const scope = /%.*$/.exec(m[0]);
    const body = scope ? m[0].slice(0, scope.index) : m[0];
    if (body.length > 200) return { label: '<LOCAL-IP>' };
    // the address may have a word before it (addr:fe80::1) or a colon after it
    const starts = [0];
    for (let i = 0; i < body.length; i++) if (body[i] === ':') starts.push(i, i + 1);
    for (const s of new Set(starts)) {
      for (let e = body.length; e > s + 1; e--) {
        if (!v6Local(body.slice(s, e), ownIps)) continue;
        return { label: '<LOCAL-IP>', skip: s, length: (e === body.length ? m[0].length : e) - s };
      }
    }
    return null;
  });
  add('local address', '(?<![0-9a-f-])[0-9a-f-]{2,60}(?:s[\\p{L}\\p{N}]{1,20})?\\.ipv6-literal\\.net', '<LOCAL-IP>');
  add('network card address', '(?<![\\p{N}a-f])[0-9a-f]{2}([:-])(?:[0-9a-f]{2}\\1){4,}[0-9a-f]{2}(?![0-9a-f])', '<MAC>');
  add('network card address', '(?<![0-9a-f.])[0-9a-f]{4}\\.[0-9a-f]{4}\\.[0-9a-f]{4}(?![0-9a-f.])', (m) => (/[a-f]/.test(m[0]) ? { label: '<MAC>' } : null));
  // with spaces only where a letter shows that these are no decimal numbers
  add('network card address', '(?<![\\p{L}\\p{N}])(?=[0-9 ]{0,16}[a-f])[0-9a-f]{2}(?: [0-9a-f]{2}){5}(?![\\p{L}\\p{N}])', '<MAC>');
  for (const mac of strings(id.macs).map((x) => x.toLowerCase().replace(/[^0-9a-f]/g, ''))) {
    if (mac.length === 12 && !/^0+$/.test(mac)) add('network card address', `(?<![0-9a-f])${mac.match(/../g).join('[\\s:.-]?')}(?![0-9a-f])`, '<MAC>');
  }
  add('account number (SID)', 's-1-\\d+(?:-\\d+){3,}', '<SID>');
  return rules;
}

const compiled = new WeakMap();
function rulesOf(identity) {
  if (!compiled.has(identity)) compiled.set(identity, compile(identity));
  return compiled.get(identity);
}

// [{ a, b, label, kind }] with places in the text itself
function finds(text, identity, forMarkdown) {
  const out = [];
  for (const r of readings(text, forMarkdown)) {
    const place = (a, b) => [r.at[a][0], r.at[b - 1][1]];
    const slice = (a, b) => (b > a ? text.slice(...place(a, b)) : '');
    for (const rule of rulesOf(identity)) {
      for (const f of rule.find(r, slice)) {
        if (f.b <= f.a) continue;
        const [a, b] = place(f.a, f.b);
        TRAIL.lastIndex = b; // an accent written after its letter belongs to it
        TRAIL.exec(text);
        out.push({ a, b: Math.max(b, TRAIL.lastIndex), label: f.label, kind: f.kind });
      }
    }
  }
  return out;
}

const PASSES = 25;

function redact(value, identity) {
  let text = value === null || value === undefined ? '' : String(value);
  for (let i = 0; i < PASSES; i++) {
    const spans = finds(text, identity, false).sort((x, y) => x.a - y.a);
    let out = '';
    let at = 0;
    for (let k = 0; k < spans.length;) {
      let best = spans[k];
      const { a } = best;
      let { b } = best;
      for (k++; k < spans.length && spans[k].a < b; k++) {
        b = Math.max(b, spans[k].b);
        if (spans[k].b - spans[k].a > best.b - best.a) best = spans[k];
      }
      out += text.slice(at, a) + best.label;
      at = b;
    }
    out += text.slice(at);
    if (out === text) return text;
    text = out;
  }
  return '<path left out>'; // a text that never comes to rest is not shown
}

// The kinds of private values still in a text, never the values. `own` is the part of the text that is ours: a user
// called "report" does not make every report private.
function leftovers(text, identity, own = '') {
  const count = (s) => {
    const seen = new Set();
    const n = new Map();
    for (const f of finds(s, identity, true)) {
      const place = `${f.kind}|${f.a}|${f.b}`;
      if (seen.has(place)) continue;
      seen.add(place);
      const key = JSON.stringify([f.kind, fold(s.slice(f.a, f.b))]);
      n.set(key, (n.get(key) || 0) + 1);
    }
    return n;
  };
  const ours = own ? count(own) : new Map();
  const kinds = new Set();
  for (const [key, n] of count(String(text))) if (n > (ours.get(key) || 0)) kinds.add(JSON.parse(key)[0]);
  return [...kinds];
}

// ---- paths ----

// Below these every folder name belongs to a program or the system, not to the user.
const AREAS = [
  /^[a-z]:[\\/](?:Program Files(?: \(x86\))?|Windows(?![\\/]Temp(?:[\\/]|$)))(?=[\\/])/i,
  /^\/(?:usr|opt|etc|bin|sbin|lib|lib64|System|Applications|Library|private\/etc)(?=\/)/,
];
// Folders that are the same on every PC. Anywhere else a name may be the user's own: a customer, a project.
const KNOWN_FOLDERS = new Set([
  ...('downloads desktop documents pictures music videos movies temp tmp appdata local locallow roaming users public shared windows programdata startup programs library applications ' +
    'microsoft google chrome application edge mozilla firefox profiles extensions bravesoftware brave-browser packages crashpad cache caches updates installer ' +
    'launchagents launchdaemons preferences containers logs .config .local .cache share state bin lib autostart systemd user .mozilla .vscode .npm npm node_modules').split(' '),
  'program files', 'program files (x86)', 'saved games', '$recycle.bin', 'start menu', 'user data', 'application support', 'package cache', 'internet explorer', 'quick launch', 'windows defender',
]);

const FIRST_FOLDERS = new Set(['private', 'var', 'dev', 'run', 'usr', 'opt', 'bin', 'mnt', 'home', 'root', 'srv']);

// A path for sharing. The names of folders the user may have made himself are left out; the file name stays.
function sharePath(p, identity) {
  const text = String(p);
  const climbs = /(?:^|[\\/])\.\.?(?=[\\/]|$)/;
  // `Program Files\\..\\x` is not below Program Files
  const direct = !climbs.test(text) ? text : /^[a-z]:|\\/i.test(text) ? path.win32.normalize(text) : path.posix.normalize(text);
  const s = redact(direct, identity);
  if (!climbs.test(s) && AREAS.some((re) => re.test(s))) return s;
  const parts = s.split(/([\\/]+)/);
  return parts.map((part, i) => {
    if (i % 2 || !part || i === parts.length - 1 || /^[a-z]:$/i.test(part)) return part;
    if (part.replace(PLACEHOLDER, '') === '' || KNOWN_FOLDERS.has(part.toLowerCase()) || (i === 2 && !parts[0] && FIRST_FOLDERS.has(part))) return part;
    return '<FOLDER>';
  }).join('');
}

// The folder of a scheduled task: only those of the system are named.
function shareTaskFolder(folder, identity) {
  if (/^\\Microsoft\\/i.test(folder)) return redact(folder, identity);
  return folder.replace(/[^\\]+/g, '<FOLDER>');
}

// ---- who this is ----

function identityOf({ platform = process.platform, home, env = {}, os = nodeOs, fs = nodeFs, users = [] } = {}) {
  const attempt = (f, other) => {
    try {
      return f();
    } catch {
      return other;
    }
  };
  const P = platform === 'win32' ? path.win32 : path.posix;
  const homes = strings(home, env.USERPROFILE, env.HOME, env.HOMEDRIVE && env.HOMEPATH && env.HOMEPATH.length > 1 ? env.HOMEDRIVE + env.HOMEPATH : null);
  const usernames = strings(attempt(() => os.userInfo().username, ''), env.USERNAME, env.USER, env.LOGNAME);
  const hostnames = strings(attempt(() => os.hostname(), ''), env.COMPUTERNAME, env.HOSTNAME);
  const nets = attempt(() => Object.values(os.networkInterfaces()).flat().filter((n) => n && !n.internal), []);

  const beside = [];
  for (const h of homes.slice(0, 1)) {
    const parent = P.dirname(h);
    if (!/^(?:users|home|documents and settings)$/i.test(P.basename(parent))) continue;
    beside.push(...attempt(() => fs.readdirSync(parent), []).filter((n) => typeof n === 'string' && !/^\.|\.ini$/i.test(n) && !NOT_PEOPLE.test(fold(n))));
  }
  // the full name behind an account, where every program can read it
  if (platform !== 'win32') {
    const lines = attempt(() => String(fs.readFileSync('/etc/passwd', 'utf8')).split('\n'), []);
    for (const line of lines) {
      const f = line.split(':');
      const full = (f[4] || '').split(',')[0].trim();
      if (full && (usernames.includes(f[0]) || /^\/(?:home|Users)\//.test(f[5] || ''))) beside.push(full);
    }
  }
  const oneDrive = ['OneDrive', 'OneDriveCommercial'].map((k) => /(?:^|[\\/])OneDrive - ([^\\/]+)$/i.exec(env[k] || '')).filter(Boolean).map((m) => m[1]).filter((x) => !/^personal$/i.test(x));
  const dns = env.USERDNSDOMAIN;
  return {
    platform, home, homes, usernames, hostnames, users: strings(beside, users),
    domains: strings(env.USERDOMAIN, env.USERDOMAIN_ROAMINGPROFILE, dns, dns && dns.split('.')[0], oneDrive),
    ips: strings(nets.map((n) => n.address)), macs: strings(nets.map((n) => n.mac)),
    dataDir: env.PC_CARE_HOME,
  };
}

module.exports = { identityOf, redact, leftovers, sharePath, shareTaskFolder };
