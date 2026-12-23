'use strict';
// An autostart command -> the program it starts and, for a program that only hosts another file, that file.
// Text work only: nothing here touches a path. A path is one clean file path or it is left out: when in doubt
// there is none, and the entry says why it must not be cleared by what little is known:
//   chained:   the command runs more than one thing;
//   uncertain: not understood: something in it is not accounted for (judgeCommand), and `mentions` lists up to
//              five further clean paths it names, so that they can be looked at; `further` are the others and
//              `unlisted` is how many.
const path = require('path');
const { headOf, argsOf } = require('../disk/programs');
const { envGet } = require('../disk/lastused');
const { cleanWin, cleanRooted, cleanPosix } = require('../../clean-path');
const { sensitive } = require('../../mask');
const { runsOthers, takesValue } = require('../../interpreters');

const ENDINGS = 'exe|com|scr|pif|bat|cmd|vbs|vbe|js|jse|wsf|wsh|hta|ps1';
const MAX_MENTIONS = 5;

// windir and SystemRoot are one folder under two names
const expandWin = (s, env) => String(s).replace(/%([^%\r\n]+)%/g, (all, name) => envGet(env, name) || (/^windir$/i.test(name) && envGet(env, 'SystemRoot')) || all);

const baseName = (p) => path.win32.basename(String(p)).toLowerCase().replace(/\.(exe|com)$/, '');

// a script or program name with more after it is a command line, not one file
const AND_MORE = /\.(exe|bat|cmd|com|vbs|vbe|js|jse|wsf|wsh|hta|ps1|sh|py|jar|dll)\s/i;
const file = (value, extensions) => (new RegExp(`\\.(?:${extensions})$`, 'i').test(value || '') && !AND_MORE.test(value) ? cleanWin(value) : undefined);

// ---------------------------------------------------------------- what a command names

// Is the path in a folder of Windows itself that users cannot write to? Program Files is not one: anything
// installed lives there.
function inSystemFolder(p, env = {}) {
  const under = (child, root) => child.startsWith(`${path.win32.normalize(root).toLowerCase()}\\`);
  const n = path.win32.normalize(p).toLowerCase();
  const root = envGet(env, 'SystemRoot') || 'C:\\Windows';
  const system = ['System32', 'SysWOW64'].map((d) => path.win32.join(root, d));
  // folders inside them that users can write to
  if (system.some((s) => ['spool', 'Tasks'].some((d) => under(n, path.win32.join(s, d))))) return false;
  if (path.win32.dirname(n) === path.win32.normalize(root).toLowerCase()) return true;
  return [...system, path.win32.join(root, 'WinSxS'), path.win32.join(root, 'Microsoft.NET')].some((r) => under(n, r));
}

const CLIMBS = /(^|[\\/])\.\.([\\/]|$)/;
const POSIX_SYSTEM = /^\/(dev\/null$|(usr\/(bin|sbin|lib|lib64|libexec|share)|bin|sbin|lib|lib64|System)\/)/;

// A piece that climbs out of a folder is never taken to stay in a system one.
const inSystem = (p, posix, env) => !CLIMBS.test(p) && (posix ? POSIX_SYSTEM.test(p) : /^[A-Za-z]:[\\/]/.test(p) && inSystemFolder(p, env));

// a quoted argument can hold a command line of its own
const HOLDS_PATHS = /\s["']?([A-Za-z]:|\\\\|\.\.[\\/]|[\\/][^\\/\s]*[\\/]|[a-z]{2,}:\/\/)/i;
const URL_PIECE = /[a-z][a-z0-9+.-]{1,30}:\/\//i; // bounded: a long word is read once, not once per letter

function pathLike(p, posix) {
  if (URL_PIECE.test(p) || CLIMBS.test(p)) return true;
  if (posix) return p.startsWith('/') || /^(~\/|\$\{?\w+\}?\/)/.test(p);
  // the home folder or a variable, for any program
  if (/^(~[\\/]|\$\{?(env:)?\w+\}?[\\/])/i.test(p)) return true;
  // a drive with or without a backslash, a share, an unset variable, a path from the root of the drive
  return /^([A-Za-z]:|\\\\|\/\/|%[^%\\/]*%|\\[^\\]|\/[^\\/]*[\\/]|\/[^\\/]+\.\w+$)/.test(p);
}

// The first path in text that may hold more than one thing. Words are joined only while they can still be the
// folders of a Windows path: the next one has a backslash, starts nothing new, and no file name has ended it.
function firstPath(text, posix) {
  const words = text.split(/\s+/);
  let out = words[0];
  for (let i = 1; !posix && i < words.length; i++) {
    if (/\.[A-Za-z0-9]{1,8}$/.test(out) || !words[i].includes('\\') || /^([A-Za-z]:|\\)/.test(words[i])) break;
    out += ` ${words[i]}`;
  }
  return out;
}

// a script or program name followed by more: two files, or a command line
const MORE_FILES = new RegExp(`\\.(?:${ENDINGS}|dll|cpl|ocx|sh|py|jar)\\s*[\\s,;|+]`, 'i');
const ONE_FILE = new RegExp(`\\.(?:${ENDINGS}|dll|cpl|ocx|sh|py|jar)$`, 'i');

// One program or script file by itself, spaces, commas and pluses of its folders included.
function wholeFile(value, posix) {
  if (!ONE_FILE.test(value) || MORE_FILES.test(value)) return false;
  return !!(posix ? !/[:;|]/.test(value) && cleanPosix(value) : cleanWin(value) || cleanRooted(value));
}

const OPTION = /^(--?|\/)([A-Za-z?][\w.-]*)([:=]|$)/;
// what follows one of these is text for a shell to read
const SHELL_FLAG = /^([-/]c|[-/]k|-[a-z]*c[a-z]*|[-/](co|com|comm|comma|comman|command))$/i;

// The arguments as words to look at. Shell text is cut at every space, so that nothing after a path (a name, a
// password) is carried along with it.
function wordsOf(args, posix, known, shell) {
  return args.flatMap((arg, i) => {
    const a = String(arg);
    const text = shell || SHELL_FLAG.test(args[i - 1] || '');
    if (!known(a)) {
      if (text) return a.split(/\s+/).map((word) => ({ word }));
      const option = OPTION.exec(a);
      if (wholeFile(option && option[3] ? a.slice(option[0].length) : a, posix)) return [{ word: a, whole: true }];
    }
    return HOLDS_PATHS.test(a) ? a.split(/\s+/).map((word) => ({ word })) : [{ word: a }];
  });
}

// Every path-like piece of the arguments -> [{ text, secret, whole? }]. `secret`: it followed a secret's name.
function pieces(args, posix, known, shell) {
  const out = [];
  let after = false;
  for (const { word, whole } of wordsOf(args, posix, known, shell)) {
    const option = OPTION.exec(word);
    const assigned = !option && /^([\w.$-]+)=/.exec(word);
    const name = option ? option[2] : assigned ? assigned[1] : '';
    const secret = after || (!!name && sensitive(name));
    after = !!option && !option[3] && sensitive(option[2]);
    const value = option && option[3] ? word.slice(option[0].length) : assigned ? word.slice(assigned[0].length) : word;
    // one argument can hold a list; the program or target itself is left whole
    const list = posix && !URL_PIECE.test(value) ? /[,;|+:]/ : /[,;|+]/;
    for (let p of whole || known(value) ? [value] : value.split(list)) {
      p = p.replace(/^[@<>+"']+|["']+$/g, '');
      // a drive glued to something else: -xC:\dir\file
      const glued = !posix && !URL_PIECE.test(p) && /^.+?([A-Za-z]:\\.*)$/.exec(p);
      if (glued && !/^[A-Za-z]:/.test(p)) p = glued[1];
      if (pathLike(p, posix)) out.push({ text: p, secret, whole });
    }
  }
  return out;
}

// The one decision whether a command is understood, for every kind of entry: the program is one clean local
// path, nothing is chained or otherwise in doubt, and every other path it names is the target or lies in a system
// folder. -> { path, target, chained?, uncertain?, mentions? }
function judgeCommand({ path: program, target, args, chained = false, doubt = false, posix = false, shell = false, env }) {
  const same = (a, b) => !!b && (posix ? a === b : a.toLowerCase() === b.toLowerCase());
  const known = (p) => same(p, program) || same(p, target);
  const extra = pieces(args, posix, known, shell).filter((p) => !known(p.text) && !inSystem(p.text, posix, env));
  const clean = (p) => (posix ? cleanPosix(p) : cleanWin(p) || cleanRooted(p));
  const all = [...new Set(extra.filter((p) => !p.secret).map((p) => (p.whole ? p.text : firstPath(p.text, posix))).filter(clean))];
  // what can be run comes first: data files are not to crowd it out
  const mentions = [...all.filter((p) => ONE_FILE.test(p)), ...all.filter((p) => !ONE_FILE.test(p))].slice(0, MAX_MENTIONS);
  const unsure = doubt || !program || (!posix && /^[\\/]{2}(?![?.][\\/][A-Za-z]:)/.test(program)) || extra.length > 0;
  return {
    path: program,
    target,
    ...(chained ? { chained: true } : unsure ? { uncertain: true } : {}),
    ...(mentions.length ? { mentions } : {}),
    ...(all.length > mentions.length ? { unlisted: all.length - mentions.length, further: all.filter((p) => !mentions.includes(p)) } : {}),
  };
}

const plain = (args) => args.filter((a) => !a.startsWith('/'));

// a short option group with c in it: what follows is text for the shell to read
const SHELL_TEXT = /^-[a-z]*c[a-z]*$/i;

// The single argument after position `at`: the one case in which shell text is surely one path.
const only = (args, at) => (args.length === at + 2 ? args[at + 1] : undefined);

function posixShell(rest, args) {
  for (let i = 0; i < args.length; i++) {
    if (SHELL_TEXT.test(args[i])) return /\s/.test(only(args, i) || ' ') ? undefined : file(only(args, i), '[A-Za-z0-9]{1,8}');
    if (!args[i].startsWith('-')) return file(args[i], '[A-Za-z0-9]{1,8}');
  }
  return undefined;
}

const TARGETS = {
  // rundll32 takes "file,Entry": an unquoted file must end as a library does, so a path with spaces is not cut short
  rundll32: (rest) => {
    const m = /^\s*(?:"([^"]+)"|([^",]+?\.(?:dll|cpl|ocx))(?=\s*,|\s|$))/i.exec(rest);
    return m ? file(m[1] || m[2], '[a-z0-9]{1,5}') : undefined;
  },
  regsvr32: (rest, args) => file(plain(args).pop(), 'dll|ocx'),
  powershell: (rest, args) => {
    for (let i = 0; i < args.length; i++) {
      if (/^[-/]f(i|il|ile)?$/i.test(args[i])) return file(args[i + 1], 'ps1');
      if (/^[-/](c|co|com|comm|comma|comman|command)$/i.test(args[i])) return file(only(args, i), 'ps1');
      if (/^[-/](e|ec|en|enc|enco|encodedcommand)$/i.test(args[i])) return undefined;
      // only the first thing that is no option or option value is what runs
      if (/^[-/](ex\w*|ep|w|wi\w*|v|ve\w*|o|of|ou\w*|if|inp\w*|config\w*|settings\w*)$/i.test(args[i])) i++;
      else if (!/^[-/]/.test(args[i])) return file(args[i], 'ps1');
    }
    return undefined;
  },
  cmd: (rest, args) => {
    const at = args.findIndex((a) => /^\/[ck]$/i.test(a));
    return at < 0 ? undefined : file(only(args, at), 'exe|bat|cmd|com');
  },
  sh: posixShell,
  wscript: (rest, args) => file(plain(args)[0], 'vbs|vbe|js|jse|wsf|wsh|hta'),
  java: (rest, args) => {
    const at = args.indexOf('-jar');
    return at < 0 ? undefined : file(args[at + 1], 'jar');
  },
  python: (rest, args) => {
    for (let i = 0; i < args.length; i++) {
      const a = args[i];
      if (a === '-c' || a === '-m') return undefined;
      if (takesValue('python', a)) i++;
      else if (!a.startsWith('-')) return file(a, 'py|pyw');
    }
    return undefined;
  },
  node: (rest, args) => {
    for (let i = 0; i < args.length; i++) {
      const a = args[i];
      if (/^(-e|-p|--eval|--print)$/.test(a)) return undefined;
      if (takesValue('node', a)) i++;
      else if (!a.startsWith('-')) return file(a, 'js|cjs|mjs');
    }
    return undefined;
  },
};
Object.assign(TARGETS, {
  pwsh: TARGETS.powershell, cscript: TARGETS.wscript, mshta: TARGETS.wscript, javaw: TARGETS.java, pythonw: TARGETS.python,
  bash: posixShell, zsh: posixShell, dash: posixShell,
});

const WIN_SHELLS = new Set(['cmd', 'powershell', 'pwsh', 'sh', 'bash', 'zsh', 'dash', 'wsl']);
// rundll32 entry points that start whatever they are handed
const LAUNCHERS = /ShellExec|FileProtocolHandler|OpenURL|RunHTMLApplication|javascript:/i;

const POSIX_SHELL = /^(sh|bash|zsh|dash|ksh|fish)$/;
const REDIRECTS = /\d?>>?\s*(&\d|"[^"]*"|[^\s&|;]+)|<\s*[^\s&|;]+/g;

// Does a Windows command line run more than one thing? A shell also reads what is inside quotes.
function chainedWin(text, shell) {
  const s = String(text).replace(REDIRECTS, ' ');
  if (shell) return /[&|\n]|;(\s|$)/.test(s);
  return /\s[&|;](\s|$)|&&|\|\|/.test(s.replace(/"[^"]*"|'[^']*'/g, 'q'));
}

// The file a hosting program loads, from what follows it on the command line.
function targetOf(program, rest) {
  const read = TARGETS[baseName(program)];
  if (!read || String(rest).includes('\\"')) return undefined;
  if ((String(rest).match(/"/g) || []).length % 2 !== 0) return undefined;
  return read(String(rest), argsOf(rest));
}

// What is known of a program and what follows it. `program` may be a bare name; `programPath` only a clean path.
function hosted(program, programPath, rest, env) {
  const name = baseName(program);
  const shell = WIN_SHELLS.has(name);
  const chained = chainedWin(rest, shell) || (POSIX_SHELL.test(name) && /`|\$\(/.test(rest));
  const target = chained ? undefined : targetOf(program, rest);
  const doubt = (!target && runsOthers(name) && String(rest).trim() !== '') || LAUNCHERS.test(rest)
    || String(rest).includes('\\"') || (String(rest).match(/"/g) || []).length % 2 !== 0;
  // a shell that is given several commands is still the program that runs; elsewhere the chain has no one program
  return { program, ...judgeCommand({ path: chained && !shell ? undefined : programPath, target, args: argsOf(rest), chained, doubt, shell, env }) };
}

// A whole Windows command line -> { program, path, target, chained?, uncertain?, mentions? }. Variables are
// filled in to work out the paths only.
function winCommand(raw, env) {
  let s = expandWin(raw, env).trim().replace(/^("?)\\\?\?\\UNC\\/i, '$1\\\\').replace(/^("?)\\\?\?\\/, '$1');
  const root = envGet(env, 'SystemRoot') || 'C:\\Windows';
  s = s.replace(/^("?)\\SystemRoot\\/i, (all, quote) => `${quote}${root}\\`);
  if (!s) return { program: '' };
  const head = headOf(s, ENDINGS);
  // without a known ending, the first word only names the program: it is never taken as a path
  const bare = head ? null : /^(\S+)(.*)$/s.exec(s);
  const program = head ? head.exe : bare ? bare[1] : '';
  const rest = head ? head.rest : bare ? bare[2] : '';
  const programPath = head ? cleanWin(head.exe) : undefined;
  const out = hosted(program, programPath, rest, env);
  // a chain has no one program, but what the line names is still worth a look
  if (!programPath && !out.chained && chainedWin(s, false)) return { program, ...judgeCommand({ args: argsOf(s).slice(1), chained: true, env }) };
  return out;
}

// A program and its arguments given apart, as a scheduled task or a shortcut holds them.
const winParts = (program, args, env) => hosted(program, cleanWin(program), args, env);

// Words of a POSIX command line, quotes and backslashes resolved; null when a quote is left open.
function posixWords(s) {
  const words = [];
  let word = null;
  let quote = '';
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (quote) {
      if (c === quote) quote = '';
      else word += c === '\\' && quote === '"' && i + 1 < s.length ? s[++i] : c;
    } else if (c === '"' || c === "'") {
      quote = c;
      word = word || '';
    } else if (/\s/.test(c)) {
      if (word !== null) words.push(word);
      word = null;
    } else {
      word = (word || '') + (c === '\\' && i + 1 < s.length ? s[++i] : c);
    }
  }
  if (word !== null) words.push(word);
  return quote ? null : words;
}

const POSIX_CHAIN = /[;&|\n`]|\$\(/;
const INTERPRETER = /^(sh|bash|zsh|dash|ksh|fish|python[\d.]*|perl|ruby|node|osascript|java)$/;
// programs that run another one they are given
const WRAPPERS = /^(nohup|setsid|sudo|doas|su|env|nice|ionice|xargs|stdbuf|timeout|chroot|systemd-run)$/;
// variables that change what a program loads
const LOADS = /^(LD_PRELOAD|LD_LIBRARY_PATH|DYLD_\w+)$/;

// a class path or another list is not one file
const oneFile = (w) => (/[:;|]/.test(w) ? undefined : cleanPosix(w));

// The arguments of a POSIX program -> { path, target, chained?, uncertain?, mentions? }. `flat`: the words come
// from one string in which quotes are already lost, so where a shell's text ends is not known.
function posixProgram(words, { flat = false, doubt = false } = {}) {
  if (!words) return { uncertain: true };
  const list = [...words];
  const loaded = [];
  while (list.length && /^\w+=/.test(list[0])) {
    const [name, ...value] = list.shift().split('=');
    if (LOADS.test(name)) loaded.push(...value.join('=').split(':'));
  }
  const program = list.shift() || '';
  if (!program) return {};
  const name = path.posix.basename(program);
  let target;
  let chained = false;
  if (INTERPRETER.test(name)) {
    const shell = POSIX_SHELL.test(name);
    for (let i = 0; i < list.length; i++) {
      const a = list[i];
      if (shell && SHELL_TEXT.test(a)) {
        const text = flat ? list.slice(i + 1).join(' ') : list[i + 1] || '';
        chained = POSIX_CHAIN.test(text.replace(REDIRECTS, ' '));
        if (!chained && !/\s/.test(text)) target = oneFile(text);
        break;
      }
      if (!shell && /^(-c|-e|-m|--eval)$/.test(a)) break;
      if (a.startsWith('-')) continue;
      target = oneFile(a);
      break;
    }
  }
  const wrapped = WRAPPERS.test(name) || (name === 'find' && list.some((a) => /^-(exec|execdir|ok|okdir)$/.test(a)));
  const unsure = doubt || wrapped || loaded.length > 0 || (INTERPRETER.test(name) && list.length > 0 && !target);
  return judgeCommand({ path: cleanPosix(program), target, args: [...loaded, ...list], chained, doubt: unsure, posix: true, shell: POSIX_SHELL.test(name) });
}

// Does this program only run what it is given (a shell, a script host, a loader)?
const hostsOthers = (p, platform) => (platform === 'win32' ? runsOthers(baseName(p)) || baseName(p) === 'svchost' : [INTERPRETER, WRAPPERS].some((re) => re.test(path.posix.basename(p))));

// A line that a shell will read (cron, a .desktop Exec=).
function posixLine(line) {
  const text = String(line);
  const s = text.replace(REDIRECTS, ' ');
  // a shell substitutes inside double quotes too; only single quotes keep it from that
  const substitutes = /`|\$\(/.test(s.replace(/'[^']*'/g, 'q'));
  const chained = substitutes || /[;&|\n]/.test(s.replace(/"[^"]*"|'[^']*'/g, 'q'));
  const words = posixWords(s);
  // an interpreter that reads its program from a redirection
  const fed = /<(?![^"']*["'])/.test(text) && words && words.some((w) => INTERPRETER.test(path.posix.basename(w)));
  const out = posixProgram(words, { doubt: !!fed });
  if (!chained) return out;
  const shell = out.path && POSIX_SHELL.test(path.posix.basename(out.path));
  return { path: shell ? out.path : undefined, chained: true, ...(out.mentions ? { mentions: out.mentions } : {}), ...(out.unlisted ? { unlisted: out.unlisted, further: out.further } : {}) };
}

module.exports = { winCommand, winParts, targetOf, expandWin, cleanWin, cleanPosix, inSystemFolder, judgeCommand, baseName, posixWords, posixProgram, posixLine, hostsOthers };
