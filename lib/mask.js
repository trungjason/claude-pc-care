'use strict';
// The one way a line taken from a command, a file or a log becomes text in a finding, a row or an evidence
// bundle. It masks whatever could be a secret; masking too much is fine, too little is not.
//   maskSecrets(line, { flat })  -> the line, masked and cut to 300 characters. `flat`: the line is a list of
//                                   arguments joined by spaces, so where one value ends is not known and
//                                   everything after a secret's name is masked.
//   maskArgs(list)               -> an argument list, masked item by item and then joined.
// Masked: the value of any option, variable or header whose name says it is one; -p and -u user:x; user info,
// query strings and webhook paths of addresses; long mixed tokens (first 4 characters and the length stay).
// Paths, GUIDs, versions and file names are left alone.
const MAX_LINE = 300;
const MAX_INPUT = 4000;
const HIDDEN = '***';

const SENSITIVE = /pass|pwd|secret|token|key|auth|cookie|cred|sas|sig/i;
const sensitive = (name) => SENSITIVE.test(name) || String(name).split(/[-_.:$]|(?<=[a-z])(?=[A-Z])/).some((w) => w.toLowerCase() === 'pat');

// ---------------------------------------------------------------- addresses, headers, variables

function maskAddress(url) {
  const cut = url.indexOf('://') + 3;
  const scheme = url.slice(0, cut);
  let rest = url.slice(cut);
  // everything up to the last @ is user info: a password may hold / ? and @ itself
  const at = rest.lastIndexOf('@');
  if (at >= 0) rest = `${HIDDEN}@${rest.slice(at + 1)}`;
  const query = rest.search(/[?#]/);
  if (query >= 0) rest = `${rest.slice(0, query + 1)}${HIDDEN}`;
  const slash = rest.indexOf('/');
  if (slash >= 0 && (/hook/i.test(rest) || /\/bot[^/]*\d/.test(rest))) rest = `${rest.slice(0, slash + 1)}${HIDDEN}`;
  return scheme + rest.split('/').map(shorten).join('/');
}

const addresses = (s) => s.replace(/\b[a-z][a-z0-9+.-]{1,20}:\/\/[^\s"'<>]+/gi, maskAddress);

// Rebuilds `s`, replacing what follows each name that `value` accepts. value(match) -> [start, end] or null.
function replaceValues(s, pattern, value) {
  let out = '';
  let done = 0;
  pattern.lastIndex = 0;
  for (let m = pattern.exec(s); m; m = pattern.exec(s)) {
    const range = value(m);
    if (!range || range[1] <= range[0]) continue;
    out += s.slice(done, range[0]) + HIDDEN;
    done = range[1];
    pattern.lastIndex = done;
  }
  return out + s.slice(done);
}

// where the quote that closes `from` is; an escaped one does not close
const until = (s, from, what) => {
  let i = s.indexOf(what, from);
  while (i > 0 && what !== '\n' && s[i - 1] === '\\') i = s.indexOf(what, i + 1);
  return i < 0 ? s.length : i;
};

// Name: value. The value runs to the end of the quote the name stands in, else to the end of the line.
const headers = (s) => replaceValues(s, /(^|[\s"'{,])([A-Za-z][\w-]*)(["']?)([ \t]*:(?![\\/])[ \t]*)/g, (m) => {
  if (!sensitive(m[2])) return null;
  const from = m.index + m[0].length;
  const quoted = (m[1] === '"' || m[1] === "'") && !m[3];
  return [from, quoted ? until(s, from, m[1]) : until(s, from, '\n')];
});

// name=value, $env:name = 'value', ;Password=value
const variables = (s) => replaceValues(s, /(^|[\s"';&|:,?])((?:\$env:|\$)?[\w.-]+)(["']?)([ \t]*=[ \t]*)/g, (m) => {
  if (!sensitive(m[2])) return null;
  const from = m.index + m[0].length;
  if ((m[1] === '"' || m[1] === "'") && !m[3]) return [from, until(s, from, m[1])];
  const q = s[from];
  if (q === '"' || q === "'") return [from, Math.min(until(s, from + 1, q) + 1, s.length)];
  const value = /[^\s"']*/y;
  value.lastIndex = from;
  return [from, from + value.exec(s)[0].length];
});

const passes = (s) => variables(headers(addresses(s))).replace(/\b(bearer\s+)(?!\*)[^\s"']{6,}/gi, `$1${HIDDEN}`);

// ---------------------------------------------------------------- long tokens

const PATH_START = /^([A-Za-z]:[\\/]|\/|\.{1,2}[\\/]|~[\\/]|%[^%]+%|\$\w+[\\/])/;
const BASE64 = /^[A-Za-z0-9+/]{40,}={0,2}$/;
const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const VERSION = /^v?\d+(\.\d+)+([-+.]\w+)*$/i;
const FILE_NAME = /\.(exe|dll|sys|ps1|bat|cmd|vbs|js|jar|py|sh|msi|lnk|json|xml|txt|log|dat|ini|cfg|config|conf|service|desktop|plist|html?|bin|zip|pak)$/i;
const isPath = (w) => (PATH_START.test(w) && !BASE64.test(w)) || w.includes('\\');

function shorten(chunk) {
  if (chunk.length < 20 || isPath(chunk) || GUID.test(chunk) || VERSION.test(chunk) || FILE_NAME.test(chunk)) return chunk;
  const mixed = /[A-Za-z]/.test(chunk) && /\d/.test(chunk);
  const encoded = BASE64.test(chunk) && /[a-z]/.test(chunk) && /[A-Z]/.test(chunk);
  return mixed || encoded ? `${chunk.slice(0, 4)}...(${chunk.length})` : chunk;
}

const shortenIn = (word) => (word.includes('://') || isPath(word) ? word : word.replace(/[^\s=:,;()<>|&?#"'{}[\]]{20,}/g, shorten));

// ---------------------------------------------------------------- words

// -path, -port ... are options of their own, not -p with a password attached
const NOT_A_PASSWORD = /^-(path|port|profile|pid|pretty|preview|print|progress|project|property|plugin|prefetch)\b|^-(pw|pwd|pass(word|wd|phrase)?|pat|private-?key)([=:]|$)/i;

// One argument. `state.next` says the one before it named a secret; `state.rest` masks everything that follows.
function maskWord(word, state, flat) {
  if (state.rest) return HIDDEN;
  const q = word[0] === '"' || word[0] === "'" ? word[0] : '';
  const closed = q && word.length > 1 && word.endsWith(q);
  const bare = q ? word.slice(1, closed ? -1 : word.length) : word;
  const wrap = (v) => `${q}${v}${closed ? q : ''}`;
  const user = (v) => (v.includes(':') ? `${v.slice(0, v.indexOf(':') + 1)}${HIDDEN}` : null);

  const next = state.next;
  state.next = null;
  if (next === 'all') return wrap(HIDDEN);
  if (next === 'user' && user(bare)) return wrap(user(bare));
  if (next === 'p' && !bare.startsWith('-')) return wrap(HIDDEN);
  if (next === 'encoded') return wrap(bare.length >= 20 ? `${bare.slice(0, 4)}...(${bare.length})` : bare);

  const after = (kind) => {
    if (flat && kind !== 'p' && kind !== 'user') state.rest = true;
    else state.next = kind;
    return word;
  };

  const variable = /^((?:\$env:|\$)?[\w.-]+)=(.*)$/s.exec(bare);
  if (variable && sensitive(variable[1])) {
    if (flat) state.rest = true;
    return wrap(`${variable[1]}=${HIDDEN}`);
  }

  if (/^-p./s.test(bare) && !NOT_A_PASSWORD.test(bare)) return wrap(`-p${HIDDEN}`);
  if (/^-u[^-\s]*:/.test(bare)) return wrap(user(bare));

  const option = /^(--?|\/)([A-Za-z?][\w.-]*)(?:([=:])(.*))?$/s.exec(bare);
  if (option) {
    const [, dash, name, sep, value] = option;
    if (sensitive(name)) {
      if (!sep) return after('all');
      if (flat) state.rest = true;
      return wrap(`${dash}${name}${sep}${HIDDEN}`);
    }
    if (name === 'u' || (dash === '--' && name === 'user')) return sep ? wrap(`${dash}${name}${sep}${user(value) || value}`) : after('user');
    if (dash === '-' && name === 'p') return sep ? wrap(`-p${sep}${HIDDEN}`) : after('p');
    if (!sep && /^e(c|n|nc\w*)?$/i.test(name)) return after('encoded');
    if (sep) return wrap(`${dash}${name}${sep}${shortenIn(value)}`);
    return word;
  }

  // a quoted phrase can be a whole command or header of its own
  if (q && /\s/.test(bare)) return wrap(maskLine(bare, flat));
  // a quoted part inside a word, as in x="a --token b"
  if (!q && /["'].*\s/s.test(word)) return word.replace(/(["'])([^"']*\s[^"']*)(\1|$)/g, (all, open, inner, close) => `${open}${maskLine(inner, flat)}${close}`);
  return wrap(shortenIn(bare));
}

// A quote opens a quoted part; one that never closes takes the rest of the line. An apostrophe inside a word
// (o'brien) is neither.
const WORD = /(?:[^\s"']+|"(?:\\"|[^"])*"|(?<![A-Za-z0-9])'[^']*'|(?<![A-Za-z0-9])["'][\s\S]*$|["'])+/g;

function maskLine(line, flat) {
  const state = {};
  return passes(line).replace(WORD, (word) => maskWord(word, state, flat));
}

const maskSecrets = (value, { flat = false } = {}) => maskLine(String(value).slice(0, MAX_INPUT), flat).slice(0, MAX_LINE);

function maskArgs(list) {
  const state = {};
  return list.map((item) => {
    const s = String(item).slice(0, MAX_INPUT);
    // an option or a variable with its value is one argument, spaces and all
    if (state.next || /^(--?|\/)[A-Za-z?]|^[\w.$:-]+=/.test(s)) return maskWord(s, state, false);
    if (/\s/.test(s)) return maskLine(s, false);
    return maskWord(passes(s), state, false);
  }).join(' ').slice(0, MAX_LINE);
}

module.exports = { maskSecrets, maskArgs, MAX_LINE };
