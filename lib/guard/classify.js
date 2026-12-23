'use strict';
// Guard command classifier (spec 6.2): a pure function from a shell command line to what it would do.
//   classify(command, { tool, home, userHome, env, platform })
//     -> { destructive, interpreter, elevation, sensitive, dataDirWrite, pcCare, pcCareCalls, variableCommand }
//   pcCare: { sub, avScan? }, the riskiest pc-care subcommand on the line.
//   pcCareCalls: { sub, args, appended } of every one; appended: xargs or find adds to its arguments.
//   variableCommand: a program, or the script node runs, is named by a variable or a substitution.
// `home` is the pc-care data dir, `userHome` the user's home (for `~` and isSensitive).
// The hook (Task 8) turns the answer into deny / ask / allow. This file only reads the command:
// it never touches the filesystem except through isSensitive's own link resolution.
//
// A command is tokenised quote-aware (bash, PowerShell or cmd rules), split into segments at
// unquoted `; && || | & newline ( ) { }`, and each segment is judged by the word in command
// position, so `echo rm` and `echo "rm -rf /"` are benign. Substitutions (`$(..)`, backticks),
// shell wrappers (`bash -c`, `cmd /c`, `powershell -Command`, `eval`, `sudo`, `xargs`,
// `find -exec`) and here-documents fed to a shell are classified recursively.
// A command that cannot be tokenised is reported as interpreter ['unparseable'] so the hook asks.
const os = require('os');
const path = require('path');
const { isSensitive } = require('../protect');

const MAX_DEPTH = 8;

// ---------------------------------------------------------------- tokenizer

const SINGLE_Q = new Set(["'", '\u2018', '\u2019', '\u201A', '\u201B']);
const DOUBLE_Q = new Set(['"', '\u201C', '\u201D', '\u201E']);

// $'..' escapes (bash ANSI-C quoting). Returns [text, nextIndex].
function ansiEscape(src, i) {
  const n = src[i + 1];
  const simple = { n: '\n', t: '\t', r: '\r', a: '\x07', b: '\b', e: '\x1b', f: '\f', v: '\v', '\\': '\\', "'": "'", '"': '"', '?': '?' };
  if (n !== undefined && Object.hasOwn(simple, n)) return [simple[n], i + 2];
  let m = /^x([0-9a-fA-F]{1,2})/.exec(src.slice(i + 1, i + 4));
  if (m) return [String.fromCharCode(parseInt(m[1], 16)), i + 1 + m[0].length];
  m = /^([0-7]{1,3})/.exec(src.slice(i + 1, i + 4));
  if (m) return [String.fromCharCode(parseInt(m[1], 8)), i + 1 + m[0].length];
  m = /^u([0-9a-fA-F]{1,4})/.exec(src.slice(i + 1, i + 6)) || /^U([0-9a-fA-F]{1,8})/.exec(src.slice(i + 1, i + 10));
  if (m) {
    const cp = parseInt(m[1], 16);
    return [cp <= 0x10ffff ? String.fromCodePoint(cp) : '', i + 1 + m[0].length];
  }
  return ['\\', i + 1];
}

// Parse `src` from `start` in `mode` ('bash' | 'ps' | 'cmd'). With `closer` ')' it parses the inside of
// a `$(` and returns just past the matching `)`. Throws on unbalanced quotes or substitutions.
// Result: { segments: [{ words, heredocs }], end }. A word is
//   { text, raw, quoted, subs: [segments...] }  (a redirect is { redir: true, text: op, noTarget }).
function parse(src, mode, start, closer) {
  const ps = mode === 'ps';
  const cmd = mode === 'cmd';
  const bash = mode === 'bash';
  const ESC = ps ? '`' : cmd ? '^' : '\\';
  const isDQ = (ch) => (ps ? DOUBLE_Q.has(ch) : ch === '"');
  const len = src.length;
  const segments = [];
  let seg = { words: [], heredocs: [] };
  let word = null;
  let pending = []; // here-documents whose body starts at the next newline
  let expectHeredoc = null;
  let depth = 0;
  let i = start;

  const begin = () => { if (!word) word = { text: '', raw: '', quoted: false, subs: [], start: i }; };
  const flushSeg = () => {
    if (seg.words.length || seg.heredocs.length) segments.push(seg);
    seg = { words: [], heredocs: [] };
  };
  const endWord = () => {
    if (!word) return;
    const w = word;
    word = null;
    w.raw = src.slice(w.start, i);
    // A lone `{` or `}` is bash grouping, not an argument.
    if (bash && !w.quoted && !w.subs.length && (w.text === '{' || w.text === '}')) { flushSeg(); return; }
    if (expectHeredoc) { pending.push({ delim: w.text, strip: expectHeredoc.strip, seg }); expectHeredoc = null; }
    seg.words.push(w);
  };
  const endSeg = () => { endWord(); flushSeg(); };
  const redirect = (op, noTarget) => seg.words.push({ redir: true, text: op, raw: op, quoted: false, subs: [], noTarget: !!noTarget });

  const readBodies = () => {
    for (const h of pending) {
      const lines = [];
      while (i < len) {
        const nl = src.indexOf('\n', i);
        const end = nl < 0 ? len : nl;
        const line = src.slice(i, end);
        i = nl < 0 ? len : nl + 1;
        const cmp = (h.strip ? line.replace(/^\t+/, '') : line).replace(/\r$/, '');
        if (cmp === h.delim) break;
        lines.push(line);
      }
      h.seg.heredocs.push(lines.join('\n'));
    }
    pending = [];
  };

  // `from` = where the substitution syntax starts, `open` = just past its `(`.
  const subst = (from, open) => {
    const r = parse(src, mode, open, ')');
    word.subs.push(r.segments);
    word.text += src.slice(from, r.end);
    i = r.end;
  };
  const backtick = () => {
    let j = i + 1;
    while (j < len && src[j] !== '`') j += src[j] === '\\' ? 2 : 1;
    if (j >= len) throw new Error('unterminated backtick');
    const inner = src.slice(i + 1, j).replace(/\\([`$\\])/g, '$1');
    word.subs.push(parse(inner, mode, 0, null).segments);
    word.text += src.slice(i, j + 1);
    i = j + 1;
  };

  while (i < len) {
    const c = src[i];
    if (c === ' ' || c === '\t' || c === '\r') { endWord(); i++; continue; }
    if (c === '\n') { endSeg(); i++; if (pending.length) readBodies(); continue; }

    if (c === ESC) {
      if (i + 1 >= len) { i++; continue; }
      const n = src[i + 1];
      if (n === '\n') { i += 2; continue; } // line continuation
      if (n === '\r' && src[i + 2] === '\n') { i += 3; continue; }
      begin(); word.text += n; i += 2; continue;
    }

    if (bash ? c === "'" : ps && SINGLE_Q.has(c)) {
      begin(); word.quoted = true; i++;
      for (;;) {
        if (i >= len) throw new Error('unterminated quote');
        const ch = src[i];
        if (bash ? ch === "'" : SINGLE_Q.has(ch)) {
          if (ps && SINGLE_Q.has(src[i + 1])) { word.text += ch; i += 2; continue; } // '' is a literal quote
          i++; break;
        }
        word.text += ch; i++;
      }
      continue;
    }

    if (isDQ(c)) {
      begin(); word.quoted = true; i++;
      for (;;) {
        if (i >= len) throw new Error('unterminated quote');
        const ch = src[i];
        if (isDQ(ch)) {
          if (!bash && isDQ(src[i + 1])) { word.text += '"'; i += 2; continue; } // "" is a literal quote
          i++; break;
        }
        if (bash && ch === '\\') {
          const n = src[i + 1];
          if (n !== undefined && '$`"\\\n'.includes(n)) { if (n !== '\n') word.text += n; i += 2; } else { word.text += ch; i++; }
          continue;
        }
        if (ps && ch === '`') {
          if (i + 1 >= len) throw new Error('unterminated quote');
          word.text += src[i + 1]; i += 2; continue;
        }
        if (!cmd && ch === '$' && src[i + 1] === '(') { subst(i, i + 2); continue; }
        if (bash && ch === '`') { backtick(); continue; }
        word.text += ch; i++;
      }
      continue;
    }

    if (c === '$' && !cmd) {
      const n = src[i + 1];
      if (n === '(') { begin(); subst(i, i + 2); continue; }
      if (bash && n === "'") {
        begin(); word.quoted = true; i += 2;
        for (;;) {
          if (i >= len) throw new Error('unterminated quote');
          const ch = src[i];
          if (ch === "'") { i++; break; }
          if (ch === '\\') { const [t, j] = ansiEscape(src, i); word.text += t; i = j; continue; }
          word.text += ch; i++;
        }
        continue;
      }
      if (n === '{') {
        const e = src.indexOf('}', i + 2);
        if (e < 0) throw new Error('unterminated ${');
        begin(); word.text += src.slice(i, e + 1); i = e + 1; continue;
      }
    }

    if (bash && c === '`') { begin(); backtick(); continue; }

    if (ps && c === '@') {
      const n = src[i + 1];
      if (n === '(') { begin(); subst(i, i + 2); continue; }
      if (n === "'" || n === '"') {
        const m = /^[ \t\r]*\n/.exec(src.slice(i + 2));
        if (m) { // here-string: body runs to a line starting with the quote and @
          const bodyStart = i + 2 + m[0].length;
          const close = src.indexOf('\n' + n + '@', bodyStart - 1);
          if (close < 0) throw new Error('unterminated here-string');
          begin(); word.quoted = true;
          word.text += close < bodyStart ? '' : src.slice(bodyStart, close).replace(/\r$/, '');
          i = close + 3; continue;
        }
      }
    }

    if (ps && c === '{') { endSeg(); i++; continue; } // also `%{` and `ForEach-Object{`
    if (ps && c === '}') { endSeg(); i++; continue; }

    if ((bash || ps) && c === '#' && !word) { while (i < len && src[i] !== '\n') i++; continue; }

    if (c === '<' || c === '>') {
      if (bash && src[i + 1] === '(') { begin(); subst(i, i + 2); continue; } // process substitution
      // `2>` and PowerShell's `*>`: the preceding digits are a stream number, not an argument.
      if (word && !word.quoted && !word.subs.length && (/^\d+$/.test(word.text) || (ps && word.text === '*'))) word = null;
      else endWord();
      let op = c;
      i++;
      if (src[i] === c) {
        op += c; i++;
        if (c === '<' && src[i] === '<') { op += '<'; i++; } else if (c === '<' && src[i] === '-') { op += '-'; i++; }
      }
      let noTarget = false;
      if (c === '>') {
        if (src[i] === '|') i++;
        else if (src[i] === '&') {
          const m = /^&(\d+|-)/.exec(src.slice(i, i + 12));
          if (m) { i += m[0].length; noTarget = true; } else i++;
        }
      }
      redirect(op, noTarget);
      if (op === '<<' || op === '<<-') expectHeredoc = { strip: op === '<<-' };
      continue;
    }

    if (c === '&') {
      if (src[i + 1] === '&') { endSeg(); i += 2; continue; }
      if (bash && src[i + 1] === '>') {
        endWord(); i += 2;
        let op = '&>';
        if (src[i] === '>') { op = '&>>'; i++; }
        redirect(op, false);
        continue;
      }
      if (!(ps && !word && !seg.words.length)) endSeg();
      seg.called = ps; // PowerShell's call operator: what follows is run, also when it is a variable
      i++; continue;
    }
    if (c === '|') { endSeg(); i += src[i + 1] === '|' || (bash && src[i + 1] === '&') ? 2 : 1; continue; }
    if (c === ';') { endSeg(); i++; continue; }
    if (c === '(') { endSeg(); if (closer === ')') depth++; i++; continue; }
    if (c === ')') {
      endSeg(); i++;
      if (closer === ')') { if (depth > 0) depth--; else return { segments, end: i }; }
      continue;
    }

    begin(); word.text += c; i++;
  }
  if (closer) throw new Error('unterminated substitution');
  endSeg();
  return { segments, end: i };
}

// ---------------------------------------------------------------- verb tables

const PLAIN = new Set([
  'rm', 'rmdir', 'unlink', 'shred', 'del', 'erase', 'rd', 'ri', 'remove-item', 'mv', 'move', 'mi', 'move-item',
  'clear-recyclebin', 'clear-content', 'remove-itemproperty', 'set-itemproperty', 'stop-service', 'set-service',
  'stop-process', 'taskkill', 'kill', 'pkill', 'killall', 'format', 'diskpart', 'dd', 'set-mppreference',
  'add-mppreference', 'unregister-scheduledtask', 'disable-scheduledtask', 'new-itemproperty',
  'remove-netfirewallrule', 'set-netfirewallprofile', 'remove-appxpackage', 'uninstall-package',
]);
const PS_ALIASES = new Set(['clc', 'spps', 'spsv', 'rp', 'sp']); // PowerShell aliases of the cmdlets above
const APT = ['remove', 'purge', 'autoremove'];
const DNF = ['remove', 'erase', 'autoremove'];
const SUBCMDS = {
  reg: ['delete', 'add', 'import'],
  sc: ['delete', 'config', 'stop'],
  systemctl: ['disable', 'stop', 'mask'],
  apt: APT, 'apt-get': APT, dnf: DNF, yum: DNF,
  brew: ['uninstall', 'remove', 'cleanup'],
  winget: ['uninstall', 'remove', 'rm'],
  choco: ['uninstall'],
  snap: ['remove'],
  flatpak: ['uninstall', 'remove'],
  ufw: ['disable', 'reset'],
  git: ['clean'],
};
// Programs that take a removal as a flag.
const FLAGGED = {
  iptables: /^(-F|--flush)$/, ip6tables: /^(-F|--flush)$/, dpkg: /^(-r|-P|--remove|--purge)$/, rpm: /^(-e|--erase)$/, crontab: /^-r$/,
};
const LAUNCHCTL_READ = new Set(['list', 'print', 'print-cache', 'print-disabled', 'blame', 'version', 'help', 'error',
  'getenv', 'managerpid', 'manageruid', 'managername', 'hostinfo', 'dumpstate', 'examine', 'procinfo']);
const NETSH_WRITE = new Set(['add', 'delete', 'set', 'reset', 'import', 'enable', 'disable', 'remove', 'flush']);

const ELEVATE = new Set(['sudo', 'doas', 'gsudo', 'pkexec']);
const SUDO_VALUE_FLAGS = new Set(['-u', '-g', '-C', '-D', '-h', '-p', '-r', '-t', '-T', '-U', '-R',
  '--user', '--group', '--prompt', '--chdir', '--role', '--type', '--host']);
const BASH_SHELLS = new Set(['bash', 'sh', 'zsh', 'dash', 'ksh', 'ash']);
const BASH_KEYWORDS = new Set(['then', 'do', 'else', 'elif', 'if', 'while', 'until', '!']);
// Wrappers that run the rest of the line: value-taking flags and leading positionals to skip.
const WRAPPERS = {
  nohup: {}, time: {}, command: {}, builtin: {}, setsid: {},
  exec: { vf: ['-a'] }, env: { vf: ['-u', '-C'] }, nice: { vf: ['-n'] }, ionice: { vf: ['-c', '-n'] },
  stdbuf: { vf: ['-i', '-o', '-e'] }, timeout: { vf: ['-s', '-k'], pos: 1 },
};
const READ_VERBS = new Set(['cat', 'type', 'more', 'less', 'head', 'tail', 'get-content', 'gc', 'strings', 'xxd',
  'copy', 'cp', 'copy-item', 'cpi', 'scp']);
const WRITE_VERBS = new Set(['set-content', 'add-content', 'out-file', 'tee', 'cp', 'copy', 'mv', 'move', 'move-item',
  'copy-item', 'cpi', 'mi', 'new-item', 'ni', 'sc', 'ac', 'touch', 'install', 'rsync', 'truncate', 'ln']);
const PCCARE_TWO_WORD = new Set(['run', 'quarantine', 'plan']);
const PCCARE_RISK = ['quarantine purge', 'act', 'restore', 'plan approve']; // riskiest first
const PS_VALUE_FLAGS = [['executionpolicy', 2], ['windowstyle', 1], ['inputformat', 2], ['outputformat', 2],
  ['workingdirectory', 2], ['version', 1], ['configurationname', 2], ['settingsfile', 2], ['psconsolefile', 2]];
const PS_VALUE_ALIASES = new Set(['ep', 'if', 'of', 'wd']);

// ---------------------------------------------------------------- helpers

const addUnique = (list, v) => { if (!list.includes(v)) list.push(v); };
const abbr = (flag, full, min) => flag.length >= min && full.startsWith(flag);

function newRes() {
  return { destructive: [], interpreter: [], elevation: [], sensitive: [], dataDirWrite: false, pcCareCalls: [], avScan: false, variableCommand: false };
}

// Fold a nested result into `res`; destructive verbs get `prefix` (e.g. "xargs ").
function mergeRes(res, from, prefix) {
  for (const d of from.destructive) addUnique(res.destructive, (prefix || '') + d);
  for (const k of ['interpreter', 'elevation', 'sensitive']) for (const v of from[k]) addUnique(res[k], v);
  for (const c of from.pcCareCalls) res.pcCareCalls.push(prefix ? { ...c, appended: true } : c);
  if (from.dataDirWrite) res.dataDirWrite = true;
  if (from.avScan) res.avScan = true;
  if (from.variableCommand) res.variableCommand = true;
}

// The command name of a word: basename, no .exe, case folded where the shell is case-insensitive.
function verbName(w, mode, ctx) {
  const win = ctx.platform === 'win32';
  let s = w.text;
  // Git Bash mangles an unquoted C:\dir\tool.exe: recover the name from the source text.
  if (win && mode === 'bash' && w.raw.includes('\\')) s = w.raw.replace(/["']/g, '');
  if (mode === 'cmd' && s.startsWith('@')) s = s.slice(1);
  const parts = win || mode !== 'bash' ? s.split(/[\\/]/) : s.split('/');
  let n = parts[parts.length - 1];
  if (win || mode !== 'bash') n = n.replace(/\.exe$/i, '');
  // Git Bash resolves RM to GNU rm: on win32 every shell folds case. Elsewhere Bash is case-sensitive.
  return mode !== 'bash' || win ? n.toLowerCase() : n;
}

function quoteFor(text, mode) {
  if (mode === 'ps') return "'" + text.replace(/'/g, "''") + "'";
  if (mode === 'cmd') return '"' + text.replace(/"/g, '""') + '"';
  return "'" + text.replace(/'/g, "'\\''") + "'";
}
// Words back into a command line for a nested shell.
function joinWords(ws, mode) {
  if (ws.length === 1) return ws[0].text;
  return ws.map((w) => (/\s/.test(w.text) ? quoteFor(w.text, mode) : w.text)).join(' ');
}

const firstPositional = (T) => T.find((t) => t && !t.startsWith('-') && !t.startsWith('\\\\'));

function skipOptions(ws, valueFlags) {
  let k = 1;
  while (k < ws.length) {
    const t = ws[k].text;
    if (t === '--') { k++; break; }
    if (t.startsWith('-') && !ws[k].quoted && t.length > 1) k += valueFlags.has(t) ? 2 : 1;
    else break;
  }
  return ws.slice(k);
}

function splitRedirects(ws) {
  const words = [];
  const redirs = [];
  for (let k = 0; k < ws.length; k++) {
    const w = ws[k];
    if (!w.redir) { words.push(w); continue; }
    const r = { op: w.text, target: null };
    if (!w.noTarget && ws[k + 1] && !ws[k + 1].redir) { r.target = ws[k + 1]; k++; }
    redirs.push(r);
  }
  return { words, redirs };
}

// ---------------------------------------------------------------- paths

function userHomeOf(ctx) {
  return ctx.userHome || (ctx.platform === process.platform ? os.homedir() : undefined);
}

// ~ and $HOME-style variables to a path; %APPDATA%/$XDG_* forms are left for isSensitive to expand.
function expandVars(s, ctx) {
  const uh = userHomeOf(ctx);
  const envGet = (name) => {
    const env = ctx.env || {};
    if (typeof env[name] === 'string') return env[name];
    const k = Object.keys(env).find((x) => x.toLowerCase() === name.toLowerCase());
    return k && typeof env[k] === 'string' ? env[k] : undefined;
  };
  return s.replace(/\$\{(\w+)\}|\$env:(\w+)|\$(\w+)|%(\w+)%/gi, (m, a, b, c, d) => {
    const name = a || b || c || d;
    const up = name.toUpperCase();
    if ((up === 'HOME' || up === 'USERPROFILE') && uh) return uh;
    if (up === 'PC_CARE_HOME' && ctx.dataHome) return ctx.dataHome;
    if (['APPDATA', 'LOCALAPPDATA', 'PROGRAMDATA', 'PROGRAMFILES'].includes(up)) return '%' + name + '%';
    if (up.startsWith('XDG_')) return '$' + up;
    const v = envGet(name);
    return v === undefined ? m : v;
  });
}

function nativePath(tok, ctx) {
  let s = tok;
  const uh = userHomeOf(ctx);
  if (uh && (s === '~' || s.startsWith('~/') || (ctx.platform === 'win32' && s.startsWith('~\\')))) s = uh + s.slice(1);
  s = expandVars(s, ctx);
  if (ctx.platform === 'win32') s = s.replace(/^\/(?:cygdrive\/)?([a-zA-Z])(?=\/|$)/, (m, d) => d.toUpperCase() + ':'); // Git Bash /c/x
  return s;
}

// Candidate path tokens of one argument: PowerShell comma lists, `-Path:value`, `--file=value`.
function pathTokens(text, mode) {
  const out = [];
  for (const part of mode === 'ps' ? text.split(',') : [text]) {
    if (part.startsWith('-')) {
      const m = /^-[^:=]*[:=](.+)$/.exec(part);
      if (m) out.push(m[1]);
    } else if (part) out.push(part);
  }
  return out;
}

function isSensitiveTok(tok, ctx) {
  return isSensitive(nativePath(tok, ctx), { platform: ctx.platform, home: userHomeOf(ctx), env: ctx.env });
}

function underDataDir(tok, ctx) {
  if (!ctx.dataHome) return false;
  const win = ctx.platform === 'win32';
  const P = win ? path.win32 : path.posix;
  const s = nativePath(tok, ctx);
  if (!P.isAbsolute(s)) return false;
  const fold = win || ctx.platform === 'darwin';
  let a = P.resolve(s);
  let b = P.resolve(ctx.dataHome);
  if (fold) { a = a.toLowerCase(); b = b.toLowerCase(); }
  return a === b || a.startsWith(b.endsWith(P.sep) ? b : b + P.sep);
}

// ---------------------------------------------------------------- classification

function classifyText(text, mode, ctx, res, depth) {
  if (depth > MAX_DEPTH) { addUnique(res.interpreter, 'unparseable'); return; }
  let segs;
  try {
    segs = parse(text, mode, 0, null).segments;
  } catch {
    addUnique(res.interpreter, 'unparseable');
    return;
  }
  classifySegments(segs, mode, ctx, res, depth);
}

function classifySegments(segs, mode, ctx, res, depth) {
  if (depth > MAX_DEPTH) { addUnique(res.interpreter, 'unparseable'); return; }
  for (const seg of segs) classifySegment(seg, mode, ctx, res, depth);
}

function classifySegment(seg, mode, ctx, res, depth) {
  for (const w of seg.words) for (const sub of w.subs) classifySegments(sub, mode, ctx, res, depth + 1);
  const { words, redirs } = splitRedirects(seg.words);
  for (const r of redirs) {
    if (!r.target) continue;
    if (r.op === '<' && pathTokens(r.target.text, mode).some((t) => isSensitiveTok(t, ctx))) addUnique(res.sensitive, r.target.text);
    if (r.op.includes('>') && pathTokens(r.target.text, mode).some((t) => underDataDir(t, ctx))) res.dataDirWrite = true;
  }
  const cmdWords = stripPrefix(words, mode, ctx, res, depth);
  // a variable that starts a PowerShell line is a value, unless it is called
  const runs = mode !== 'ps' || seg.called || cmdWords !== words && words[0].text === '.';
  if (cmdWords.length && runs && namedByShell(cmdWords[0], mode)) res.variableCommand = true;
  if (cmdWords.length) classifyCommand(cmdWords, mode, ctx, res, depth, seg);
}

// Is the name of this program or script only known to the shell? A known file name in an unknown folder is known.
function namedByShell(w, mode) {
  if (w.subs && w.subs.length) return true;
  const last = w.text.replace(/\$\{[^}]*\}/g, '$').split(/[\\/]/).pop();
  return mode === 'cmd' ? /%[^%]+%/.test(last) : last.includes('$');
}

// Drop what comes before the real command: assignments, call operators, keywords, wrappers, sudo.
// Elevation is recorded. Returns the words from the command onward ([] when nothing runs).
function stripPrefix(words, mode, ctx, res, depth) {
  let ws = words;
  for (let guard = 0; guard < 64; guard++) {
    if (!ws.length) return ws;
    const w = ws[0];
    const t = w.text;
    const raw = w.raw === undefined ? t : w.raw; // `A="b c"` is an assignment, `"A=b"` is not
    if (mode === 'bash' && /^[A-Za-z_][A-Za-z0-9_]*\+?=/.test(raw)) { ws = ws.slice(1); continue; }
    if (mode === 'ps' && !w.quoted && /^\$[\w:.]+$/.test(t) && ws[1] && /^[+\-*/]?=$/.test(ws[1].text)) { ws = ws.slice(2); continue; }
    if (mode === 'ps' && /^\$[\w:.]+[+\-*/]?=./.test(raw)) { ws = ws.slice(1); continue; }
    if (!w.quoted && t === '.') { ws = ws.slice(1); continue; }
    if (mode === 'bash' && !w.quoted && BASH_KEYWORDS.has(t)) { ws = ws.slice(1); continue; }
    const name = verbName(w, mode, ctx);
    if (mode === 'cmd' && (name === 'do' || name === 'else')) { ws = ws.slice(1); continue; }
    if (name === 'call') { ws = ws.slice(1); continue; }
    if (name === 'start' && !(mode === 'ps' && ws.some((x) => /^-verb/i.test(x.text)))) {
      let k = 1;
      while (ws[k] && !ws[k].quoted && ws[k].text.startsWith('/')) k++;
      if (ws[k] && ws[k].quoted && ws[k + 1]) k++; // cmd's window title
      ws = ws.slice(k);
      continue;
    }
    if (mode === 'bash' && Object.hasOwn(WRAPPERS, name)) {
      const spec = WRAPPERS[name];
      if (name === 'command' && ws.some((x) => /^-[a-zA-Z]*[vV]/.test(x.text))) return []; // lookup only
      let rest = skipOptions(ws, new Set(spec.vf || []));
      if (spec.pos) rest = rest.slice(spec.pos);
      ws = rest;
      continue;
    }
    if (ELEVATE.has(name)) {
      addUnique(res.elevation, name);
      ws = skipOptions(ws, SUDO_VALUE_FLAGS);
      continue;
    }
    if (name === 'su') {
      addUnique(res.elevation, name);
      const idx = ws.findIndex((x) => /^(-[a-zA-Z]*c|--command)$/.test(x.text));
      if (idx > 0 && ws[idx + 1]) classifyText(ws[idx + 1].text, 'bash', ctx, res, depth + 1);
      return [];
    }
    if (name === 'runas') {
      addUnique(res.elevation, name);
      const rest = ws.slice(1).filter((x) => !x.text.startsWith('/'));
      if (rest.length) classifyText(joinWords(rest, 'cmd'), 'cmd', ctx, res, depth + 1);
      return [];
    }
    return ws;
  }
  return ws;
}

// Classify `words` (a command line fragment) and fold the result in, prefixing destructive verbs.
function nested(words, prefix, mode, ctx, res, depth) {
  const tmp = newRes();
  const cw = stripPrefix(words, mode, ctx, tmp, depth);
  if (cw.length && namedByShell(cw[0], mode)) tmp.variableCommand = true;
  if (cw.length) classifyCommand(cw, mode, ctx, tmp, depth + 1, null);
  mergeRes(res, tmp, prefix);
}

function flagBeforePositional(T, re) {
  for (const t of T) {
    if (re.test(t)) return t;
    if (!t.startsWith('-')) return null;
  }
  return null;
}

function interpreterFor(name, T) {
  if (/^python(\d+(\.\d+)*)?$/.test(name) || name === 'py') return flagBeforePositional(T, /^-[A-Za-z]*c$/) && name + ' -c';
  if (name === 'node' || name === 'nodejs') return flagBeforePositional(T, /^(-[A-Za-z]*[ep]|--(eval|print)(=.*)?)$/) && name + ' -e';
  if (name === 'ruby') return flagBeforePositional(T, /^-[A-Za-z]*e$/) && 'ruby -e';
  if (name === 'perl') return flagBeforePositional(T, /^-[A-Za-z]*[eE]$/) && 'perl -e';
  if (name === 'osascript') return T.includes('-e') ? 'osascript -e' : null;
  if (name === 'invoke-expression' || name === 'iex') return name;
  return null;
}

// python, node, ruby, perl, osascript with no script file and no inline code read their program from
// stdin (heredoc, pipe or the terminal): the code is invisible here, so ask. --version, -h etc. are benign.
const STDIN_INTERPRETERS = [
  [/^python(\d+(\.\d+)*)?$|^py$/, ['-W', '-X', '-Q'], /^-[A-Za-z]*m$/],
  [/^(node|nodejs)$/, ['-r', '--require', '--import', '--loader', '--experimental-loader', '--input-type'], null],
  [/^ruby$/, ['-I', '-r', '-C', '-x'], null],
  [/^perl$/, ['-I', '-M', '-m', '-C'], null],
  [/^osascript$/, ['-l', '-s'], null],
];
function readsStdin(name, T) {
  const spec = STDIN_INTERPRETERS.find(([re]) => re.test(name));
  if (!spec) return false;
  const [, valueFlags, runsModule] = spec;
  for (let k = 0; k < T.length; k++) {
    const t = T[k];
    if (t === '-') return true;
    if (!t.startsWith('-')) return false; // a script file
    if (/^(-[VhvH?]|--(version|help))$/.test(t)) return false;
    if (runsModule && runsModule.test(t)) return false; // python -m module
    if (valueFlags.includes(t)) k++;
  }
  return true;
}

// The plugin's own CLI goes by its name, in whatever folder and however that is written (`cd <plugin>; node bin/pc-care.js`).
// The raw text too: Git Bash eats the backslashes of an unquoted C:\dir path.
const isPcCare = (w) => [w.text, w.raw || ''].some((s) => /(^|[\\/])pc-care(\.js)?$/i.test(s.replace(/["']/g, '')));

// Where node's script can be: the first word that is no option, and past it as long as it can be an option's value
// (`node --require ./x.js script.js`).
function scriptWords(T) {
  const found = [];
  for (let k = 0; k < T.length; k++) {
    if (T[k].startsWith('-')) continue;
    found.push(k);
    if (k === 0 || !T[k - 1].startsWith('-') || T[k - 1].includes('=')) break;
  }
  return found;
}

function addPcCare(words, res) {
  const T = words.map((w) => w.text);
  const two = PCCARE_TWO_WORD.has(T[0]) && T[1] && !T[1].startsWith('-');
  res.pcCareCalls.push({ sub: two ? `${T[0]} ${T[1]}` : T[0] || '', args: T.slice(two ? 2 : 1), appended: false });
  if (T.some((t) => /^--av-scan(=|$)/.test(t))) res.avScan = true;
}

// What a PowerShell host would run from its command line: { encoded, payload: words | null }.
function powershellArgs(args) {
  for (let k = 0; k < args.length; k++) {
    const t = args[k].text;
    if (!t.startsWith('-')) return { encoded: false, payload: args.slice(k) };
    const colon = t.indexOf(':');
    const flag = (colon > 0 ? t.slice(1, colon) : t.slice(1)).toLowerCase();
    if (abbr(flag, 'encodedcommand', 1) || flag === 'ec') return { encoded: true, payload: null };
    if (abbr(flag, 'command', 1)) {
      const inline = colon > 0 && t.slice(colon + 1) ? [{ text: t.slice(colon + 1) }] : [];
      return { encoded: false, payload: inline.concat(args.slice(k + 1)) };
    }
    if (abbr(flag, 'file', 1)) return { encoded: false, payload: null, file: true };
    if (colon < 0 && (PS_VALUE_ALIASES.has(flag) || PS_VALUE_FLAGS.some(([full, min]) => abbr(flag, full, min)))) k++;
  }
  return { encoded: false, payload: null };
}

function startProcess(args, mode, ctx, res, depth) {
  const T = args.map((w) => w.text);
  const vi = T.findIndex((t) => /^-verb(:|$)/i.test(t));
  if (vi >= 0) {
    const v = T[vi].includes(':') ? T[vi].slice(T[vi].indexOf(':') + 1) : T[vi + 1];
    if (v && v.toLowerCase() === 'runas') addUnique(res.elevation, 'start-process -verb runas');
  }
  // Positional -FilePath then -ArgumentList; named values may be anywhere.
  const named = {};
  const positional = [];
  for (let k = 0; k < T.length; k++) {
    const m = /^-(filepath|argumentlist|args?|verb|workingdirectory|windowstyle|credential|redirectstandard\w+)(?::(.*))?$/i.exec(T[k]);
    if (m) {
      const key = /^arg/i.test(m[1]) ? 'argumentlist' : m[1].toLowerCase();
      named[key] = m[2] !== undefined ? m[2] : T[++k];
    } else if (!T[k].startsWith('-')) positional.push(T[k]);
  }
  const file = named.filepath || positional[0];
  const list = named.argumentlist || positional[1];
  if (file) classifyText(quoteFor(file, 'ps') + (list ? ' ' + list.replace(/,/g, ' ') : ''), 'ps', ctx, res, depth + 1);
}

function destructiveChecks(name, args, mode, ctx, res, depth) {
  const T = args.map((w) => w.text);
  const L = T.map((t) => t.toLowerCase());
  const add = (label) => addUnique(res.destructive, label);

  if (PLAIN.has(name) || (mode === 'ps' && PS_ALIASES.has(name))) add(name);

  if (Object.hasOwn(SUBCMDS, name)) {
    let sub;
    if (name === 'git') {
      for (let k = 0; k < T.length; k++) {
        if (T[k] === '-C' || T[k] === '-c') { k++; continue; }
        if (T[k].startsWith('-')) continue;
        sub = T[k];
        break;
      }
    } else {
      sub = firstPositional(L);
    }
    if (sub && SUBCMDS[name].includes(sub.toLowerCase())) add(name + ' ' + sub.toLowerCase());
  }
  if (Object.hasOwn(FLAGGED, name)) { const a = T.find((t) => FLAGGED[name].test(t)); if (a) add(`${name} ${a}`); }
  if (name === 'pacman' && T.some((t) => /^-R/.test(t) || t === '--remove')) add('pacman remove');
  if (name === 'launchctl') {
    const sub = firstPositional(L);
    if (sub && !LAUNCHCTL_READ.has(sub)) add('launchctl ' + sub);
  }
  if (name === 'netsh' && L.some((t) => NETSH_WRITE.has(t))) add('netsh');
  if (name === 'msiexec') { const a = T.find((t) => /^[/-](x|uninstall)/i.test(t)); if (a) add('msiexec /x'); }
  if (name === 'schtasks') { const a = L.find((t) => t === '/delete' || t === '/change'); if (a) add('schtasks ' + a); }
  if (name === 'cipher' && L.some((t) => /^\/w(:|$)/.test(t))) add('cipher /w');
  if (name === 'robocopy') { const a = L.find((t) => /^[/-](mir|mov|move|purge)$/.test(t)); if (a) add('robocopy ' + a); }
  if (name === 'find') {
    if (T.includes('-delete')) add('find -delete');
    for (let k = 0; k < T.length; k++) {
      if (!/^-(exec|execdir|ok|okdir)$/.test(T[k])) continue;
      let e = k + 1;
      while (e < T.length && T[e] !== ';' && T[e] !== '+') e++;
      nested(args.slice(k + 1, e), 'find -exec ', mode, ctx, res, depth);
      k = e;
    }
  }
  if (name === 'xargs') {
    const valueFlags = new Set(['-n', '-I', '-P', '-L', '-s', '-E', '-d', '-a', '-R', '-S']);
    let k = 0;
    while (k < args.length && T[k].startsWith('-')) {
      if (T[k] === '--') { k++; break; }
      k += valueFlags.has(T[k]) ? 2 : 1;
    }
    if (k < args.length) nested(args.slice(k), 'xargs ', mode, ctx, res, depth);
  }
}

function classifyCommand(words, mode, ctx, res, depth, seg) {
  const name = verbName(words[0], mode, ctx);
  const args = words.slice(1);
  const T = args.map((w) => w.text);

  // The plugin's own CLI: classified only as pcCare, unless it is really an interpreter one-liner.
  const interp = interpreterFor(name, T);
  if (interp) addUnique(res.interpreter, interp);
  else if (readsStdin(name, T)) addUnique(res.interpreter, name + ' (stdin)');
  else if (name === 'node' || name === 'nodejs') {
    const scripts = scriptWords(T);
    const cli = scripts.find((k) => isPcCare(args[k]));
    if (cli !== undefined) {
      addPcCare(args.slice(cli + 1), res);
      return;
    }
    if (scripts.some((k) => namedByShell(args[k], mode))) res.variableCommand = true;
  } else if (isPcCare(words[0])) {
    addPcCare(args, res);
    return;
  }

  // Shells and hosts: classify what they would run.
  let heredocMode = null;
  if (name === 'cmd') {
    heredocMode = 'cmd';
    const idx = T.findIndex((t) => /^\/{1,2}[ckr]/i.test(t)); // Git Bash turns //c into /c
    if (idx >= 0) {
      const attached = T[idx].replace(/^\/{1,2}./, '');
      const payload = (attached ? [{ text: attached }] : []).concat(args.slice(idx + 1));
      if (payload.length) classifyText(joinWords(payload, 'cmd'), 'cmd', ctx, res, depth + 1);
    }
  } else if (name === 'powershell' || name === 'pwsh') {
    heredocMode = 'ps';
    const r = powershellArgs(args);
    if (r.encoded) addUnique(res.interpreter, name + ' -EncodedCommand');
    if (r.payload && r.payload.length === 1 && r.payload[0].text === '-') addUnique(res.interpreter, name + ' (stdin)');
    else if (r.payload && r.payload.length) classifyText(joinWords(r.payload, 'ps'), 'ps', ctx, res, depth + 1);
    else if (!r.encoded && !r.file && !(seg && seg.heredocs.length)) addUnique(res.interpreter, name + ' (stdin)');
  } else if (BASH_SHELLS.has(name)) {
    heredocMode = 'bash';
    let runs = false; // -c payload or a script file; otherwise the shell reads its commands from stdin
    for (let k = 0; k < T.length; k++) {
      if (T[k] === '-o' || T[k] === '+o') { k++; continue; }
      if (/^-[a-zA-Z]+$/.test(T[k]) && T[k].includes('c')) {
        runs = true;
        if (args[k + 1]) classifyText(args[k + 1].text, 'bash', ctx, res, depth + 1);
        break;
      }
      if (!T[k].startsWith('-')) { runs = true; break; }
    }
    if (!runs && !(seg && seg.heredocs.length)) addUnique(res.interpreter, name + ' (stdin)');
  } else if (name === 'eval' && mode === 'bash') {
    if (T.length) classifyText(T.join(' '), 'bash', ctx, res, depth + 1);
  } else if (name === 'start-process' || name === 'saps' || name === 'start') {
    startProcess(args, mode, ctx, res, depth);
  }
  if (heredocMode && seg) for (const body of seg.heredocs) classifyText(body, heredocMode, ctx, res, depth + 1);

  destructiveChecks(name, args, mode, ctx, res, depth);

  if (READ_VERBS.has(name)) {
    for (const w of args) if (pathTokens(w.text, mode).some((t) => isSensitiveTok(t, ctx))) addUnique(res.sensitive, w.text);
  }
  if (WRITE_VERBS.has(name) && (name !== 'sc' || mode === 'ps')) {
    if (args.some((w) => pathTokens(w.text, mode).some((t) => underDataDir(t, ctx)))) res.dataDirWrite = true;
  }
}

function finish(res) {
  let pcCare = null;
  if (res.pcCareCalls.length) {
    // Several pc-care commands on one line: report the riskiest, so the hook cannot be fooled by
    // `quarantine list; quarantine purge`.
    const rank = (s) => { const r = PCCARE_RISK.indexOf(s); return r < 0 ? PCCARE_RISK.length : r; };
    const sub = res.pcCareCalls.map((c) => c.sub).reduce((best, s) => (rank(s) < rank(best) ? s : best));
    pcCare = { sub, ...(res.avScan ? { avScan: true } : {}) };
  }
  return {
    destructive: res.destructive,
    interpreter: res.interpreter,
    elevation: res.elevation,
    sensitive: res.sensitive,
    dataDirWrite: res.dataDirWrite,
    pcCare,
    pcCareCalls: res.pcCareCalls,
    variableCommand: res.variableCommand,
  };
}

function classify(command, options) {
  const o = options || {};
  const platform = o.platform || process.platform;
  const ctx = {
    platform,
    dataHome: o.home,
    userHome: o.userHome,
    env: o.env || process.env,
  };
  const res = newRes();
  try {
    classifyText(typeof command === 'string' ? command : '', o.tool === 'PowerShell' ? 'ps' : 'bash', ctx, res, 0);
  } catch {
    addUnique(res.interpreter, 'unparseable'); // e.g. nesting deep enough to overflow the stack: ask
  }
  return finish(res);
}

module.exports = { classify };
