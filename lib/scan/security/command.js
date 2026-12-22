'use strict';
// An autostart command -> the program it starts and, for a program that only hosts another file, that file.
// Text work only: nothing here touches a path. What cannot be read for sure is left undefined, never guessed.
const path = require('path');
const { headOf, argsOf } = require('../disk/programs');
const { envGet } = require('../disk/lastused');

const WIN_ABSOLUTE = /^([A-Za-z]:[\\/]|\\\\|\/\/)/;
const RUNNABLE = 'exe|com|scr|pif|bat|cmd';

// windir and SystemRoot are one folder under two names
const expandWin = (s, env) => String(s).replace(/%([^%\r\n]+)%/g, (all, name) => envGet(env, name) || (/^windir$/i.test(name) && envGet(env, 'SystemRoot')) || all);

const baseName = (p) => path.win32.basename(String(p)).toLowerCase().replace(/\.(exe|com)$/, '');

const file = (value, extensions) => (value && WIN_ABSOLUTE.test(value) && new RegExp(`\\.(?:${extensions})$`, 'i').test(value) ? value : undefined);

const plain = (args) => args.filter((a) => !a.startsWith('/'));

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
      if (/^[-/](c|co|com|comm|comma|comman|command|e|ec|en|enc|enco|encodedcommand)$/i.test(args[i])) return undefined;
      if (/\.ps1$/i.test(args[i])) return file(args[i], 'ps1');
    }
    return undefined;
  },
  cmd: (rest, args) => {
    const at = args.findIndex((a) => /^\/[ck]$/i.test(a));
    return at < 0 ? undefined : file(args[at + 1], 'exe|bat|cmd|com');
  },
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
};
Object.assign(TARGETS, { pwsh: TARGETS.powershell, cscript: TARGETS.wscript, mshta: TARGETS.wscript, javaw: TARGETS.java, pythonw: TARGETS.python });

// The file a hosting program loads, from what follows it on the command line.
function targetOf(program, rest) {
  const read = TARGETS[baseName(program)];
  if (!read || String(rest).includes('\\"')) return undefined;
  if ((String(rest).match(/"/g) || []).length % 2 !== 0) return undefined;
  return read(String(rest), argsOf(rest));
}

// A whole Windows command line -> { program, path, target }. `program` is the name it was started by.
function winCommand(raw, env) {
  let s = expandWin(raw, env).trim().replace(/^("?)\\\?\?\\/, '$1');
  const root = envGet(env, 'SystemRoot') || 'C:\\Windows';
  s = s.replace(/^("?)\\SystemRoot\\/i, (all, quote) => `${quote}${root}\\`);
  const head = headOf(s, RUNNABLE);
  // without a known ending, the first word only names the program: it is never taken as a path
  const bare = head ? null : /^(\S+)(.*)$/s.exec(s);
  const program = head ? head.exe : bare ? bare[1] : '';
  const rest = head ? head.rest : bare ? bare[2] : '';
  return { program, path: head && WIN_ABSOLUTE.test(head.exe) ? head.exe : undefined, target: targetOf(program, rest) };
}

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

const POSIX_HOST = /^(sh|bash|zsh|dash|fish|python[\d.]*|perl|ruby|node|osascript|java)$/;
const absolute = (w) => (w && w.startsWith('/') && !w.includes('$') ? w : undefined);

// The words of a POSIX command -> { path, target }.
function posixProgram(words) {
  const list = [...(words || [])];
  while (list.length && (/^\w+=/.test(list[0]) || /(^|\/)env$/.test(list[0]))) list.shift();
  const program = list.shift() || '';
  let target;
  if (POSIX_HOST.test(path.posix.basename(program))) {
    for (const a of list) {
      if (a === '-c' || a === '-e') break;
      if (a.startsWith('-')) continue;
      target = absolute(a);
      break;
    }
  }
  return { path: absolute(program), target };
}

module.exports = { winCommand, targetOf, expandWin, baseName, posixWords, posixProgram };
