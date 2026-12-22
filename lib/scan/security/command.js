'use strict';
// An autostart command -> the program it starts and, for a program that only hosts another file, that file.
// Text work only: nothing here touches a path. A path is one clean file path or it is left out: when in doubt
// there is none, and the entry says why it must not be cleared by what little is known:
//   chained:   the command runs more than one thing;
//   uncertain: the program or the file it loads cannot be told for sure.
const path = require('path');
const { headOf, argsOf } = require('../disk/programs');
const { envGet } = require('../disk/lastused');

const WIN_ABSOLUTE = /^([A-Za-z]:[\\/]|\\\\|\/\/)/;
const ENDINGS = 'exe|com|scr|pif|bat|cmd|vbs|vbe|js|jse|wsf|wsh|hta|ps1';
const MAX_PATH = 1024;

// windir and SystemRoot are one folder under two names
const expandWin = (s, env) => String(s).replace(/%([^%\r\n]+)%/g, (all, name) => envGet(env, name) || (/^windir$/i.test(name) && envGet(env, 'SystemRoot')) || all);

const baseName = (p) => path.win32.basename(String(p)).toLowerCase().replace(/\.(exe|com)$/, '');

// One Windows file path and nothing else. `strict` is for a path that stood unquoted in running text, where an
// option or a second path may have been taken for part of it.
function cleanWin(p, strict) {
  if (!p || p.length > MAX_PATH || !WIN_ABSOLUTE.test(p)) return undefined;
  const body = p.replace(/^[\\/]{2}\?[\\/]/, '').replace(/^[A-Za-z]:/, '');
  // no drive or stream after the first, no wildcard, redirection, quote or control character, no unset variable
  if (/[\x00-\x1f"<>|*?:]|%[^%\\/]*%|&&/.test(body)) return undefined;
  if (strict && /\s[-/]|\s\\\\|\s[&;]/.test(body)) return undefined;
  return p;
}

const file = (value, extensions, strict = false) => (new RegExp(`\\.(?:${extensions})$`, 'i').test(value || '') ? cleanWin(value, strict) : undefined);

const cleanPosix = (w) => (w && w.startsWith('/') && w.length <= MAX_PATH && !/[$`*?\n]|\s-/.test(w) ? w : undefined);

const plain = (args) => args.filter((a) => !a.startsWith('/'));

// a short option group with c in it: what follows is text for the shell to read
const SHELL_TEXT = /^-[a-z]*c[a-z]*$/i;

// The single argument after position `at`: the one case in which shell text is surely one path.
const only = (args, at) => (args.length === at + 2 ? args[at + 1] : undefined);

function posixShell(rest, args) {
  for (let i = 0; i < args.length; i++) {
    if (SHELL_TEXT.test(args[i])) return /\s/.test(only(args, i) || ' ') ? undefined : file(only(args, i), '[A-Za-z0-9]{1,8}', true);
    if (!args[i].startsWith('-')) return file(args[i], '[A-Za-z0-9]{1,8}', true);
  }
  return undefined;
}

const TARGETS = {
  // rundll32 takes "file,Entry": an unquoted file must end as a library does, so a path with spaces is not cut short
  rundll32: (rest) => {
    const m = /^\s*(?:"([^"]+)"|([^",]+?\.(?:dll|cpl|ocx))(?=\s*,|\s|$))/i.exec(rest);
    return m ? file(m[1] || m[2], '[a-z0-9]{1,5}', !m[1]) : undefined;
  },
  regsvr32: (rest, args) => file(plain(args).pop(), 'dll|ocx'),
  powershell: (rest, args) => {
    for (let i = 0; i < args.length; i++) {
      if (/^[-/]f(i|il|ile)?$/i.test(args[i])) return file(args[i + 1], 'ps1');
      if (/^[-/](c|co|com|comm|comma|comman|command)$/i.test(args[i])) return file(only(args, i), 'ps1', true);
      if (/^[-/](e|ec|en|enc|enco|encodedcommand)$/i.test(args[i])) return undefined;
      if (/\.ps1$/i.test(args[i])) return file(args[i], 'ps1');
    }
    return undefined;
  },
  cmd: (rest, args) => {
    const at = args.findIndex((a) => /^\/[ck]$/i.test(a));
    return at < 0 ? undefined : file(only(args, at), 'exe|bat|cmd|com', true);
  },
  sh: posixShell,
  wscript: (rest, args) => file(plain(args)[0], 'vbs|vbe|js|jse|wsf|wsh|hta'),
  java: (rest, args) => {
    const at = args.indexOf('-jar');
    return at < 0 ? undefined : file(args[at + 1], 'jar');
  },
  python: (rest, args) => {
    for (const a of args) {
      if (a === '-c' || a === '-m') return undefined;
      if (!a.startsWith('-')) return file(a, 'py|pyw');
    }
    return undefined;
  },
  node: (rest, args) => {
    for (const a of args) {
      if (/^(-e|-p|--eval|--print)$/.test(a)) return undefined;
      if (!a.startsWith('-')) return file(a, 'js|cjs|mjs');
    }
    return undefined;
  },
};
Object.assign(TARGETS, {
  pwsh: TARGETS.powershell, cscript: TARGETS.wscript, mshta: TARGETS.wscript, javaw: TARGETS.java, pythonw: TARGETS.python,
  bash: posixShell, zsh: posixShell, dash: posixShell,
});

const WIN_SHELLS = new Set(['cmd', 'powershell', 'pwsh', 'sh', 'bash', 'zsh', 'dash', 'wsl']);
// programs that run something else they are given
const HOSTS = new Set([...Object.keys(TARGETS), 'wsl', 'conhost', 'forfiles', 'explorer', 'msiexec', 'pcalua', 'msbuild', 'installutil', 'regasm']);
// rundll32 entry points that start whatever they are handed
const LAUNCHERS = /ShellExec|FileProtocolHandler|OpenURL|RunHTMLApplication|javascript:/i;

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
function hosted(program, programPath, rest) {
  const name = baseName(program);
  const shell = WIN_SHELLS.has(name);
  const chained = chainedWin(rest, shell);
  const target = chained ? undefined : targetOf(program, rest);
  const unsure = !programPath || (!target && HOSTS.has(name) && String(rest).trim() !== '') || LAUNCHERS.test(rest);
  return {
    program,
    // a shell that is given several commands is still the program that runs; elsewhere the chain has no one program
    path: chained && !shell ? undefined : programPath,
    target,
    ...(chained ? { chained: true } : unsure ? { uncertain: true } : {}),
  };
}

// A whole Windows command line -> { program, path, target, chained?, uncertain? }. Variables are filled in to
// work out the paths only.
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
  const programPath = head ? cleanWin(head.exe, s[0] !== '"') : undefined;
  const out = hosted(program, programPath, rest);
  if (!programPath && !out.chained && chainedWin(s, false)) return { program, chained: true };
  return out;
}

// A program and its arguments given apart, as a scheduled task or a shortcut holds them.
const winParts = (program, args) => hosted(program, cleanWin(program, false), args);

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

const POSIX_SHELL = /^(sh|bash|zsh|dash|ksh|fish)$/;
const INTERPRETER = /^(sh|bash|zsh|dash|ksh|fish|python[\d.]*|perl|ruby|node|osascript|java)$/;
const POSIX_CHAIN = /[;&|\n`]|\$\(/;

// The arguments of a POSIX program -> { path, target, chained?, uncertain? }. `flat`: the words come from one
// string in which quotes are already lost, so where a shell's text ends is not known.
function posixProgram(words, { flat = false } = {}) {
  if (!words) return { uncertain: true };
  const list = [...words];
  while (list.length && (/^\w+=/.test(list[0]) || /(^|\/)env$/.test(list[0]))) list.shift();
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
        if (!chained && !/\s/.test(text)) target = cleanPosix(text);
        break;
      }
      if (!shell && /^(-c|-e|-m|--eval)$/.test(a)) break;
      if (a.startsWith('-')) continue;
      target = cleanPosix(a);
      break;
    }
  }
  const programPath = cleanPosix(program);
  const unsure = !programPath || (INTERPRETER.test(name) && list.length > 0 && !target);
  return { path: programPath, target, ...(chained ? { chained: true } : unsure ? { uncertain: true } : {}) };
}

// A line that a shell will read (cron, a .desktop Exec=).
function posixLine(line) {
  const s = String(line).replace(REDIRECTS, ' ');
  const chained = POSIX_CHAIN.test(s.replace(/"[^"]*"|'[^']*'/g, 'q'));
  const out = posixProgram(posixWords(s));
  if (!chained) return out;
  const shell = out.path && POSIX_SHELL.test(path.posix.basename(out.path));
  return { path: shell ? out.path : undefined, chained: true };
}

module.exports = { winCommand, winParts, targetOf, expandWin, cleanWin, baseName, posixWords, posixProgram, posixLine };
