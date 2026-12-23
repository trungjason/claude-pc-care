'use strict';
// The one way text taken from a command, a file or a log becomes part of a finding, a row or an evidence bundle.
//
// A command is shown by allow-list: its program, and each argument judged on its own. Shown as they are: option
// names, clean file paths and file names, URLs without user info, query and fragment (webhook paths cut),
// numbers of up to 6 digits per part, GUIDs, and the words in data/command-words.json. Everything else is ***.
// After an option or variable whose name suggests a secret, even a path or a number is ***.
//   maskSecrets(line, { flat })  a command line. Text given to a shell is read as a command of its own (3 levels).
//                                `flat`: quotes are lost, so everything after a secret's name is masked.
//   maskArgs(list)               an argument list, judged item by item and then joined.
// White space is collapsed first, and a line that is cut says how many characters are missing (lib/text.js).
//   maskText(label)              a name or a file line that is not a command: it stays readable, and only what
//                                follows a secret's name, address credentials and long mixed tokens are hidden.
const { MAX_PATH } = require('./clean-path');
const { tidy, cut, namesFile } = require('./text');
const { runsOthers, takesValue } = require('./interpreters');
const { startsIn } = require('./started');
const PUBLIC = require('../data/command-words.json');

const MAX_LINE = 300;
const MAX_INPUT = 4000;
const MAX_DEPTH = 3;
const HIDDEN = '***';

const WORDS = new Set(PUBLIC);

const SECRET_PART = /pass|pwd|secret|token|key|auth|cookie|cred|sas|sig|header/i;
// short ones count only as a whole name, or a whole word of a longer one
const SECRET_WORDS = new Set(['pat', 'pw', 'pin', 'otp']);
const SECRET_NAMES = new Set(['p', 'u', 'rp', 'proxy-user']);
const sensitive = (name) => {
  const n = String(name);
  if (SECRET_PART.test(n) || SECRET_NAMES.has(n.toLowerCase())) return true;
  return n.split(/[-_.:$]|(?<=[a-z])(?=[A-Z])/).some((w) => SECRET_WORDS.has(w.toLowerCase()));
};
// programs for which /u is "uninstall" and takes no value
const UNINSTALLERS = new Set(['regsvr32', 'msiexec', 'installutil']);

// ---------------------------------------------------------------- shown kinds

const shorten = (chunk) => (chunk.length >= 20 && /[A-Za-z]/.test(chunk) && /\d/.test(chunk) ? `${chunk.slice(0, 4)}...(${chunk.length})` : chunk);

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

const URL_WHOLE = /^[a-z][a-z0-9+.-]{1,20}:\/\/[^\s"'<>]+$/i;
const NUMBER = /^-?\d{1,6}(\.\d{1,6}){0,4}$/;
const GUID = /^\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?$/i;
const RUNNABLE = 'exe|com|scr|pif|dll|cpl|ocx|sys|ps1|bat|cmd|vbs|vbe|js|mjs|cjs|jse|wsf|wsh|hta|jar|py|pyw|pl|rb|php|ahk|au3|lua|sh|msi|msp|lnk|inf|sct';
const EXTENSIONS = `${RUNNABLE}|xml|json|ini|cfg|config|conf|dat|log|txt|service|desktop|plist`;
const FILE_NAME = new RegExp(`^[\\p{L}\\p{M}\\p{N}_.+-]{1,64}\\.(?:${EXTENSIONS})$`, 'iu');
const PATH_START = /^([A-Za-z]:[\\/]|[A-Za-z]:(?=[\w.-]+\.\w+$)|\\\\|%[\w()]+%([\\/]|$)|\$\{?\w+\}?\/|~\/|\.{1,2}[\\/]|[\\/][^\\/\s]*[\\/])/;

function isPath(value) {
  if (value.length > MAX_PATH) return false;
  if (FILE_NAME.test(value)) return true;
  if (!PATH_START.test(value)) return false;
  const body = value.replace(/^\\\\\?\\/, '').replace(/^[A-Za-z]:/, '');
  if (/[\x00-\x1f"<>|*?=;:]|\s[-/]|\s\\\\/.test(body)) return false;
  // a path with a space has to end in a file, or anything after the space could be an argument
  return !/\s/.test(body) || /\.[A-Za-z0-9]{1,8}$/.test(body);
}

// -> the text to show for a value, or null when it is not of a shown kind
function shown(value) {
  if (value === '') return '';
  if (NUMBER.test(value) || GUID.test(value) || WORDS.has(value.toLowerCase())) return value;
  if (URL_WHOLE.test(value)) return maskAddress(value);
  if (isPath(value)) return value;
  // library,EntryPoint
  const entry = /^(.+\.(?:dll|cpl|ocx)),\s*([A-Za-z_#]\w{0,40})?$/i.exec(value);
  return entry && isPath(entry[1]) ? value : null;
}

// ---------------------------------------------------------------- one argument

const QUOTE = /^["']/;

// -> { q: opening quote, bare: text inside, wrap(v) }
function unquote(word) {
  const q = QUOTE.test(word) ? word[0] : '';
  const closed = !!q && word.length > 1 && word.endsWith(q);
  return { q, bare: q ? word.slice(1, closed ? -1 : word.length) : word, wrap: (v) => `${q}${v}${closed ? q : ''}` };
}

const value = (v) => {
  const u = unquote(v);
  const s = shown(u.bare);
  return s === null ? HIDDEN : u.wrap(s);
};

const programName = (p) => p.split(/[\\/]/).pop().toLowerCase().replace(/\.(exe|com)$/, '');

// does this option of this shell mean "what follows is a command"?
function takesCommand(program, word) {
  if (program === 'cmd') return /^\/[ck]$/i.test(word);
  if (program === 'powershell' || program === 'pwsh') return /^[-/](c|co|com|comm|comma|comman|command)$/i.test(word);
  return /^(sh|bash|zsh|dash|ksh|fish)$/.test(program) && /^-[a-z]*c[a-z]*$/i.test(word);
}

const OPTION = /^(--?|\/)([A-Za-z?][\w.-]*)(?:([=:])(.*))?$/s;
const ASSIGNMENT = /^((?:\$env:|\$)?[A-Za-z_][\w.-]{0,60})=(.*)$/s;
const OPERATOR = /^(\|\|?|&&?|;)$/;
const REDIRECT = /^(\d?>>?&?|<)(.*)$/s;
const PLAIN_PROGRAM = /^[\p{L}_][\p{L}\p{M}\p{N}_.+-]{0,40}$/u;
// the one program whose arguments are public names; anyone can call a file svchost.exe
const SYSTEM_SVCHOST = /^(%systemroot%|%windir%|\\systemroot|[a-z]:\\windows)\\(system32|syswow64)\\svchost(\.exe)?$/i;
// something long with digits in it is not the name of an option or a variable
const isLabel = (name) => /^[A-Za-z?][A-Za-z_.-]{0,40}$/.test(name) || name.length <= 8;

// Words of a shell that start no file, and programs that start the one they are given (as runsOthers does).
const BUILTINS = new Set(['echo', 'set', 'cd', 'rem', 'if', 'for', 'exit', 'goto', 'pause', 'title', 'cls', 'export', 'true', 'false', 'test', 'exec', 'eval', 'call', 'start']);
const STARTERS = new Set(['start', 'call', 'exec', 'nohup', 'setsid', 'sudo', 'doas', 'env', 'nice', 'ionice', 'timeout', 'stdbuf', 'xargs', 'command']);

// Judges one argument and keeps in `starts` what is started by it: a program, or the first file that can be run
// after a program that only runs what it is given.
function judge(word, state, options) {
  const out = judgeWord(word, state, options);
  const { starts } = options;
  if (state.started) {
    Object.assign(state, { started: false, hands: STARTERS.has(state.program) || runsOthers(state.program), before: '' });
    const { bare } = unquote(out);
    if (isPath(bare) || (PLAIN_PROGRAM.test(bare) && !BUILTINS.has(bare.toLowerCase()))) starts.push(bare);
    return out;
  }
  if (!state.hands || state.atProgram) return out;
  const { bare } = unquote(word);
  const value = takesValue(state.program, state.before);
  state.before = value ? '' : bare;
  const [file] = value || OPTION.test(bare) ? [] : filesIn(out).filter((f) => RUNS.test(f));
  if (file) {
    starts.push(file);
    state.hands = false;
  }
  return out;
}

// `state`: atProgram, program, secret / encoded (the argument before asked for it), command
// (the next one is for a shell to read), rest (all further ones are masked).
function judgeWord(word, state, { flat, depth, item, starts }) {
  if (state.rest) return HIDDEN;
  if (!item && OPERATOR.test(word)) {
    Object.assign(state, { atProgram: true, program: '', svchost: false, assigned: false, secret: false, encoded: false, command: false, hands: false });
    return word;
  }
  const u = unquote(word);
  const { bare } = u;

  if (state.command) {
    state.command = false;
    // a whole command in one argument is read as one; a single word starts it
    if (/\s/.test(bare)) {
      state.hands = false;
      return u.wrap(depth >= MAX_DEPTH ? HIDDEN : maskLine(bare, { flat, depth: depth + 1, starts }));
    }
    state.atProgram = true;
  }

  const redirect = !item && REDIRECT.exec(word);
  if (redirect) return redirect[1] + (redirect[2] ? value(redirect[2]) : '');

  if (state.encoded) {
    state.encoded = false;
    return u.wrap(`${HIDDEN}(${bare.length})`);
  }
  if (state.secret) {
    state.secret = false;
    // another option means the one before stood alone
    if (!/^(-|\/[A-Za-z?]{1,12}([:=]|$))/.test(bare)) return u.wrap(HIDDEN);
  }

  const assignment = ASSIGNMENT.exec(bare);
  if (assignment) {
    const [, name, v] = assignment;
    const secret = sensitive(name);
    if (secret && flat) state.rest = true;
    if (state.atProgram) {
      // PowerShell's $x=Command: what follows are its arguments. NAME=value sets a variable for what follows.
      if (name.startsWith('$')) state.atProgram = false;
      else state.assigned = true;
    }
    const core = name.replace(/^(\$env:|\$)/, '');
    // base64 padding looks like name= or name==: a value, not a name
    const padding = /^=+$/.test(v) || (v === '' && !/^([A-Z0-9_.-]+|[a-z0-9_.-]+)$/.test(core));
    if (!isLabel(core) || padding) return u.wrap(HIDDEN);
    if (secret) return u.wrap(`${name}=${HIDDEN}`);
    return u.wrap(`${name}=${v ? value(v) : ''}`);
  }

  if (state.atProgram) {
    state.atProgram = false;
    // after an assignment a quoted word is a value, not a program
    if (!(state.assigned && u.q)) {
      state.program = programName(bare);
      state.started = true;
      state.svchost = SYSTEM_SVCHOST.test(bare);
      return PLAIN_PROGRAM.test(bare) || isPath(bare) ? word : u.wrap(HIDDEN);
    }
  }

  const option = OPTION.exec(bare);
  if (option) {
    const [, dash, name, sep, v] = option;
    if (takesCommand(state.program, bare)) state.command = true;
    const known = WORDS.has(name.toLowerCase());
    // -pSECRET, -uroot: the value is stuck to the letter
    if (dash !== '--' && !sep && name.length > 1 && /^[pu]/i.test(name) && !known
      && !/^(pass|password|passwd|passphrase|pwd|pw|pat|privatekey|private-key|proxy-user)$/i.test(name)) {
      return u.wrap(`${dash}${name[0]}${HIDDEN}`);
    }
    const label = isLabel(name) ? name : HIDDEN;
    const uninstall = dash === '/' && /^u$/i.test(name) && UNINSTALLERS.has(state.program);
    const secret = !uninstall && !known && sensitive(name);
    const encoded = /^(e|ec|en|enc|enco|encodedcommand)$/i.test(name);
    if (state.svchost && /^[ks]$/.test(name)) state.service = true;
    if (!sep) {
      if (secret && flat && !/^[pu]$/i.test(name)) state.rest = true;
      else if (secret) state.secret = true;
      if (encoded) state.encoded = true;
      return u.wrap(`${dash}${label}`);
    }
    if (secret && flat) state.rest = true;
    return u.wrap(`${dash}${label}${sep}${secret ? HIDDEN : encoded ? `${HIDDEN}(${v.length})` : value(v)}`);
  }

  // Windows' svchost takes no secrets: its group and service names are public and say what it runs
  if (state.service && state.svchost) {
    state.service = false;
    if (/^[A-Za-z][\w.-]{0,63}$/.test(bare)) return word;
  }
  const s = shown(bare);
  return s === null ? u.wrap(HIDDEN) : u.wrap(s);
}

// ---------------------------------------------------------------- lines, lists, labels

// A quote opens a quoted part; one that never closes takes the rest of the line. An apostrophe inside a word
// (o'brien) is neither.
const WORD = /(?:[^\s"']+|"(?:\\.|[^"\\])*"|(?<![A-Za-z0-9])'[^']*'|(?<![A-Za-z0-9])["'][\s\S]*$|["'\\])+/g;
// an unquoted program path may hold spaces
const UNQUOTED_PROGRAM = /^\s*((?:[A-Za-z]:\\|%[\w()]+%\\)[^"]*?\.(?:exe|com|scr|bat|cmd))(?=\s|$)/i;

function maskLine(line, { flat = false, depth = 0, starts = [] } = {}) {
  const state = { atProgram: true, program: '' };
  let head = '';
  let rest = line;
  const m = UNQUOTED_PROGRAM.exec(line);
  if (m && isPath(m[1])) {
    head = m[1];
    rest = line.slice(m[0].length);
    Object.assign(state, { atProgram: false, program: programName(head), svchost: SYSTEM_SVCHOST.test(head) });
    state.hands = runsOthers(state.program);
    starts.push(head);
  }
  return head + rest.replace(WORD, (word) => judge(word, state, { flat, depth, starts }));
}

// Text as it is judged: nothing invisible and no runs of white space, so that padding cannot push anything out of
// sight; how much of its end is too far behind to be judged, and the files named there (to be counted only: they are
// not masked).
function readable(text) {
  const s = tidy(text);
  if (s.length <= MAX_INPUT) return { s, lost: 0, beyond: [] };
  // not in the middle of a word, where there is a space near enough
  const space = s.lastIndexOf(' ', MAX_INPUT);
  const at = space > MAX_INPUT - MAX_PATH ? space : MAX_INPUT;
  return { s: s.slice(0, at), lost: s.length - at, beyond: (s.slice(at).match(WORD) || []).flatMap(filesIn) };
}

const MAX_STARTS_INPUT = 32000; // no command line of Windows is longer

// What the command starts as its shell reads it, added to `starts`: an operator needs no spaces around it, and
// masking hides what is glued to one. A word that may not be shown is only counted. -> how many those are
function addStarted(input, starts, shell) {
  let unnamed = 0;
  const lines = (v) => String(v).slice(0, MAX_STARTS_INPUT).split(/[\r\n]+/).map(tidy).join('\n');
  for (const word of startsIn(Array.isArray(input) ? input.map(lines) : lines(input), { shell })) {
    if (isPath(word)) starts.push(word);
    else if (!starts.includes(word) && !WORDS.has(word.toLowerCase())) unnamed++;
  }
  return unnamed;
}

// A masked command that is not cut yet: { full, lost, words, starts, unnamed, beyond }. shownLine cuts it.
// `shell`: the text is for a shell, not one program with its arguments.
function maskCommand(text, { flat = false, shell = false } = {}) {
  const { s, lost, beyond } = readable(text);
  const starts = [];
  const full = maskLine(s, { flat, starts });
  const unnamed = addStarted(text === null || text === undefined ? '' : text, starts, shell);
  return { full, lost, words: full.match(WORD) || [], starts, unnamed, beyond };
}

function maskList(list) {
  const state = { atProgram: true, program: '' };
  const items = list.map(readable);
  const starts = [];
  const words = items.map(({ s }) => judge(s, state, { flat: false, depth: 0, item: true, starts }));
  const unnamed = addStarted(list, starts, false);
  return { full: words.join(' '), lost: items.reduce((n, x) => n + x.lost, 0), words, starts, unnamed, beyond: items.flatMap((x) => x.beyond) };
}

// Several of them, or plain texts, as one.
function joinMasked(parts, sep) {
  const all = parts.map((p) => (typeof p === 'string' ? { full: p, lost: 0, words: [], starts: [], unnamed: 0, beyond: [] } : p));
  const every = (key) => all.flatMap((p) => p[key]);
  return { full: all.map((p) => p.full).join(sep), lost: all.reduce((n, p) => n + p.lost, 0), words: every('words'), starts: every('starts'), unnamed: all.reduce((n, p) => n + p.unnamed, 0), beyond: every('beyond') };
}

const NAMED = /^(?:(?:--?|\/)[A-Za-z?][\w.-]*[:=]|(?:\$env:|\$)?[A-Za-z_][\w.-]*=)/;
const RUNS = new RegExp(`\\.(?:${RUNNABLE})$`, 'i');
const canRun = (file) => RUNS.test(file);

// The files and addresses in one masked word; a quoted command is looked into.
function filesIn(word) {
  const bare = unquote(word).bare.replace(NAMED, '');
  const v = unquote(bare).bare;
  const library = v.replace(/,[A-Za-z_#]?\w*$/, '');
  if (isPath(library)) return [library];
  if (URL_WHOLE.test(v)) return [v];
  if (!/\s/.test(v)) return [];
  const words = v.match(WORD) || [];
  // quotes inside a word hold it together: it is taken apart at them, or it would be looked into for ever
  return (words.length === 1 && words[0].length >= v.length ? v.split(/[\s"']+/).filter(Boolean) : words).flatMap(filesIn);
}

// -> { text, files, started, unnamed, beyond }: at most `max` characters of it, a cut marked, and the files it names that the
// text does not show whole: what is started first, then what can be run. `started` are the first of them, `beyond`
// those that are too far behind to be judged, for their number only; `unnamed` how many started ones may not be shown.
function shownLine({ full, lost, words, starts, unnamed = 0, beyond }, max = MAX_LINE) {
  const text = cut(full, max, lost);
  const unseen = (list) => [...new Set(list)].filter((f) => !namesFile(text, f));
  const started = unseen(starts);
  if (text === full) return { text, files: started, started, unnamed, beyond: [] };
  const files = unseen(words.flatMap(filesIn));
  return { text, files: [...new Set([...started, ...files.filter(canRun), ...files])], started, unnamed, beyond: unseen(beyond) };
}

const maskSecrets = (text, options) => shownLine(maskCommand(text, options)).text;
const maskArgs = (list) => shownLine(maskList(list)).text;

function maskText(text) {
  const { s, lost } = readable(text);
  return cut(s
    .replace(/\b[a-z][a-z0-9+.-]{1,20}:\/\/[^\s"'<>]+/gi, maskAddress)
    .replace(/([A-Za-z_$][\w.$-]*)(["']?[ \t]*[:=](?!\/\/)[ \t]*)(\S.*)$/gm, (all, name, sep) => (sensitive(name) ? `${name}${sep}${HIDDEN}` : all))
    .replace(/\b(bearer\s+)(?!\*)[^\s"']{6,}/gi, `$1${HIDDEN}`)
    .replace(/[^\s=:,;()<>|&?#"'{}[\]\\/.]{20,}/g, shorten), MAX_LINE, lost);
}

module.exports = { maskSecrets, maskArgs, maskText, maskCommand, maskList, joinMasked, shownLine, canRun, sensitive, MAX_LINE };
