'use strict';
// Which programs a command line starts, read as the shell in it would: `cmd /c echo a&C:\x.exe` starts two. Used to
// name them in a prompt, never to decide that something is harmless: when in doubt a word counts as started.
//   startsIn(text or words, { shell }) -> { started: [word, ...], own, variable, unread }
//     started: in order, as written, without quotes. variable: a program is named by a variable, so its name is not
//     known. own: words the shell carries out itself. unread: the command was too long or too nested to be read whole.
// `shell`: the text itself is for a shell (a crontab line); otherwise it is one program with arguments, and only what
// a shell among them is given is read that way.
const { runsOthers, takesValue } = require('./interpreters');

const MAX_DEPTH = 6;
const MAX_WORK = 1000000; // characters and words looked at for one command

const words = (s) => s.split(' ');
const nameOf = (p) => p.split(/[\\/]/).pop().toLowerCase().replace(/\.(exe|com)$/, '');
const SKIPPED = new Set(['else', 'then', 'do', 'elif', 'while', 'until', '!', '{', '}', 'time', '&', '\n']);
const STARTERS = new Set(words('start call exec eval . source nohup setsid sudo doas env nice ionice timeout stdbuf xargs command start-process saps invoke-item ii iex invoke-expression'));
// words a shell carries out itself. Only as they stand and without quotes: C:\x\echo.exe and "echo" are programs
const CMD_WORDS = words('assoc break cd chdir cls color copy date del dir dpath echo endlocal erase exit ftype goto keys md mkdir mklink move path pause popd prompt pushd rd rem ren rename rmdir set setlocal shift title type ver verify vol');
const SH_WORDS = words('echo set cd exit export true false test [ [[ fi done esac case : in unset alias unalias umask ulimit trap wait shift return read printf local declare typeset shopt pwd break continue');
const EITHER = ['1', '0', '%'];
const SILENT = { cmd: new Set([...CMD_WORDS, ...EITHER]), sh: new Set([...SH_WORDS, ...EITHER]), ps: new Set([...CMD_WORDS, ...SH_WORDS, ...EITHER]) };
// cmd takes some characters right behind such a word: `echo.`; a backslash only where a folder is meant: `cd\`
const CMD_GLUED = new RegExp(`^(?:(?:${CMD_WORDS.join('|')})[.:,;=+(\\[\\]]|(?:cd|chdir|dir|md|mkdir|pushd|rd|rmdir)\\\\)`, 'i');
const CMD_OPTIONS = new RegExp(`^((?:.*?[\\\\/])?cmd(?:\\.exe)?|start|call|${CMD_WORDS.join('|')})(/(?:[a-z?](?=$|[/:"])|[ckr]|min|max|wait).*)$`, 'is');
const TO_RUN = /^((?:\/[a-z?](?::[a-z0-9]*)?)*?)\/[ckr]/i; // /c, /d/c, /s/c, /t:0a/c
const OF_SYSTEM = /^(?:\/usr)?\/s?bin\/|^(?:[a-z]:\\windows|%systemroot%|%windir%)\\/i;
const POSIX_SHELL = /^(sh|bash|zsh|dash|ksh|fish)$/;
const CAN_RUN = /\.(exe|com|scr|pif|dll|cpl|ocx|ps1|bat|cmd|vbs|vbe|js|mjs|cjs|jse|wsf|wsh|hta|jar|py|pyw|pl|rb|php|ahk|au3|lua|sh|msi|lnk)$/i;
const OPTION = /^(--?|\/)[A-Za-z?][\w.-]*([:=].*)?$/s;
const VARIABLE = { cmd: /%[^%]+%|![^!]+!|^%%?~?\w+$/, sh: /\$[\w{]/, ps: /^\$\{?[\w:]+\}?$/ };

// Outside quotes: the words, and an array for each operator between two commands. `how`: cmd, sh or ps (PowerShell).
// Every character is looked at once, or twice when it is in quotes.
function tokens(text, { how, operators }) {
  const out = [];
  let word = '';
  let last = ''; // of the word; reading it from the word itself would copy it each time
  let open = 0;
  const closes = { '"': true, "'": true }; // until none is found: then there is none further on either
  const add = (s) => {
    word += s;
    last = s[s.length - 1];
  };
  const end = () => {
    if (word) out.push(word);
    word = '';
    last = '';
  };
  const operator = () => {
    end();
    out.push([]);
  };
  const closing = (c, from) => {
    if (!closes[c]) return -1;
    let escaped = false;
    for (let j = from; j < text.length; j++) {
      if (text[j] === c && !escaped) return j;
      escaped = c === '"' && how !== 'cmd' && text[j] === '\\' && !escaped;
    }
    closes[c] = false;
    return -1;
  };
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === '"' || (c === "'" && how !== 'cmd' && !/[A-Za-z0-9]/.test(text[i - 1] || ' '))) {
      const j = closing(c, i + 1);
      if (j > 0) {
        add(text.slice(i, j + 1));
        i = j;
      } else add(c); // it never closes
    } else if (operators && c === { cmd: '^', sh: '\\', ps: '`' }[how]) {
      // the next character is an ordinary one here; a shell that is given the text reads it again
      const next = text[++i];
      if (next !== undefined && next !== '\n') {
        if (/\s/.test(next)) end();
        else add(next);
      }
    } else if (c === '\n') {
      if (operators) operator();
      else {
        end();
        out.push(c); // kept for the shell that reads it
      }
    } else if (/\s/.test(c)) end();
    else if (!operators) add(c);
    else if (c === '&' && last === '>') add(c);
    else if (/[&|;`]/.test(c)) operator();
    else if (c === '(' && (!word || '$<>@=({&'.includes(last)) && !/^\(x86\)[\\/]/i.test(text.slice(i, i + 6))) {
      word = word.replace(/[$<@=]+$/, '');
      open++;
      operator();
    } else if (c === ')' && open > 0) {
      open--;
      operator();
    } else add(c);
  }
  end();
  return out;
}

const outer = (w) => (/^(["'])[\s\S]*\1$/.test(w) && w.length > 1 ? w.slice(1, -1) : w);
const plain = (w, how) => outer(w).replace(how === 'cmd' ? /"/g : /["']/g, '');

function withoutEnd(s) {
  let end = s.length;
  while (end > 0 && (s[end - 1] === ')' || s[end - 1] === '}')) end--;
  return s.slice(0, end);
}

// How many words after `if`, from `at` on, belong to its question; a POSIX one is a command itself.
function condition(w, at) {
  let k = at;
  while (/^(\/i|not)$/i.test(w[k] || '')) k++;
  if (/^(exist|defined|errorlevel|cmdextversion)$/i.test(w[k] || '')) return k + 2 - at;
  if (/^(equ|neq|lss|leq|gtr|geq|==)$/i.test(w[k + 1] || '')) return k + 3 - at;
  if (/==/.test(w[k] || '')) return k + (/==$/.test(w[k]) ? 2 : 1) - at;
  return (/^==/.test(w[k + 1] || '') ? k + 2 : k) - at;
}

function startsIn(input, { shell = false } = {}) {
  const found = [];
  const own = new Set();
  let variable = false;
  let unread = false;
  let work = 0;
  const push = (w) => {
    if (w) found.push(w);
  };
  const tooMuch = (more, depth) => {
    work += more;
    if (work > MAX_WORK || depth > MAX_DEPTH) unread = true;
    return work > MAX_WORK || depth > MAX_DEPTH;
  };

  // `given`: the words of one command
  function command(given, how, depth) {
    if (!given.length || tooMuch(given.length + 10, depth)) return;
    const bare = given.map((w) => plain(w.replace(/^[@,=({]+(?=.)/, ''), how));
    const quoted = (text) => (how === 'cmd' ? /"/ : /["']/).test(text);
    let i = 0;
    for (; i < given.length; i++) {
      const w = bare[i].toLowerCase();
      const redirect = /^\d?(?:>>?|<)&?(.*)$/s.exec(bare[i]);
      if (redirect) i += redirect[1] ? 0 : 1;
      else if (w === 'if' && !quoted(given[i])) i += condition(bare, i + 1);
      else if (w === 'for' && !quoted(given[i])) return;
      else if (w && (!SKIPPED.has(w) || quoted(given[i])) && (how === 'cmd' || !/^[A-Za-z_]\w*=/.test(w))) break;
    }
    if (i >= given.length) return;
    let program = /[({]/.test(bare[i]) ? bare[i] : withoutEnd(bare[i]);
    const rest = given.slice(i + 1);
    const args = bare.slice(i + 1);
    const glued = how === 'cmd' && CMD_OPTIONS.exec(program); // cmd/c, start/min
    let written = given[i].replace(/^[@,=({]+(?=.)/, '');
    if (glued) {
      program = glued[1];
      let at = 0;
      for (let left = program.length; left > 0; at++) if (written[at] !== '"') left--;
      rest.unshift(written.slice(at).replace(/^"(?=\/)/, '')); // the options, with the quotes that follow them
      args.unshift(glued[2]);
      written = written.slice(0, at);
    }
    const asWord = !quoted(written);
    const comspec = how === 'cmd' && /^%comspec%$/i.test(program); // Windows itself says that this is cmd
    const name = comspec ? 'cmd' : nameOf(program);
    const alone = !/[\\/]/.test(program) && !CAN_RUN.test(program); // no file is meant
    if (asWord && ((alone && SILENT[how].has(program.toLowerCase())) || (how === 'cmd' && (program[0] === ':' || (CMD_GLUED.test(program) && !CAN_RUN.test(program)))))) {
      own.add(program);
      return;
    }
    if (STARTERS.has(name)) {
      if ((!asWord || !alone) && !OF_SYSTEM.test(program)) push(program); // a program that only has such a name
      let k = 0;
      if (name === 'start' && /^"/.test(rest[0] || '') && rest.length > 1) k = 1; // the title of the window
      while (k < rest.length && (OPTION.test(args[k]) || /^\d+[smhd]?$/.test(args[k]))) k += /^(\/d|-u|-n|-argumentlist)$/i.test(args[k]) ? 2 : 1;
      // one quoted text is a command of its own
      if (rest.length === k + 1 && /\s/.test(args[k])) line(outer(rest[k]), how, depth + 1);
      command(rest.slice(k), how, depth + 1);
      push(args.slice(k).find((a) => CAN_RUN.test(a) && !OPTION.test(a)));
      return;
    }
    const file = program.split(/[\\/]/).pop();
    if (!comspec && VARIABLE[how].test(file)) {
      if (how === 'ps' && /^[-+*/]?=/.test(args[0] || '')) return; // it is given a value
      variable = true;
      if (file === program) return;
    }
    if (!comspec) push(program);
    if (!runsOthers(name) && !POSIX_SHELL.test(name)) return;
    if (name === 'cmd') {
      const k = args.findIndex((a) => TO_RUN.test(a));
      if (k < 0) return;
      const from = TO_RUN.test(rest[k]) ? rest[k] : args[k];
      forCmd([from.slice(TO_RUN.exec(from)[0].length), ...rest.slice(k + 1)].join(' ').trim(), depth + 1);
      return;
    }
    const isPowerShell = name === 'powershell' || name === 'pwsh';
    const k = args.findIndex((a) => (isPowerShell ? /^[-/](c|co|com|comm|comma|comman|command)$/i : /^-[a-z]*c[a-z]*$/i).test(a));
    if ((isPowerShell || POSIX_SHELL.test(name)) && k >= 0) {
      line(isPowerShell && rest.length > k + 2 ? rest.slice(k + 1).join(' ') : outer(rest[k + 1] || ''), isPowerShell ? 'ps' : 'sh', depth + 1);
      return;
    }
    // the shell another program is given, or the first file it can run
    const other = args.findIndex((a) => POSIX_SHELL.test(nameOf(a)) || /^(cmd|powershell|pwsh)$/.test(nameOf(a)));
    if (other >= 0) command(rest.slice(other), how, depth + 1);
    push(args.find((a, n) => CAN_RUN.test(a) && !OPTION.test(a) && !takesValue(name, args[n - 1])));
  }

  // What follows /c. cmd takes the first and the last quote off, unless there are just these two, around the name of a
  // program with nothing special in it. Whether that program is there is not looked up: where it matters both
  // readings count.
  function forCmd(text, depth) {
    if (text[0] !== '"') {
      line(text, 'cmd', depth);
      return;
    }
    const end = text.lastIndexOf('"');
    const inside = end > 0 ? text.slice(1, end) + text.slice(end + 1) : text.slice(1);
    const [, first = ''] = /^"([^"]*)"/.exec(text) || [];
    if (!CAN_RUN.test(first) || /[&|]\s*(?:[A-Za-z]:|[\\%.])/.test(first)) {
      line(inside, 'cmd', depth);
      return;
    }
    line(text, 'cmd', depth);
    if (text.indexOf('"', 1) === end && !/[&<>()@^|]/.test(first)) return;
    const from = found.length;
    line(inside, 'cmd', depth);
    // half of the program's name, or it with what follows, is no other program
    for (const w of found.splice(from)) if (w === first || (!first.startsWith(`${w} `) && !w.startsWith(first))) push(w);
  }

  // text for a shell
  function line(text, how, depth) {
    if (!text || tooMuch(text.length, depth)) return;
    const segments = [[]];
    for (const t of tokens(text, { how, operators: true })) {
      if (Array.isArray(t)) segments.push([]);
      else segments[segments.length - 1].push(t);
    }
    let list = null; // the parentheses of `for ... in (...)`
    for (const part of segments.filter((s) => s.length)) {
      // $(...) and `...` are also read inside double quotes
      if (how !== 'cmd') for (const w of part) for (const m of w.matchAll(/\$\(([^)]*)\)?|`([^`]*)`/g)) line(m[1] || m[2] || '', how, depth + 1);
      if (list) {
        if (list === 'run') line(outer(part.join(' ')), how, depth + 1);
        list = null;
        continue;
      }
      const at = part.findIndex((w) => /^@?for$/i.test(w));
      if (at >= 0 && /^in$/i.test(part[part.length - 1])) list = part.some((w) => /^\/f$/i.test(w)) ? 'run' : 'data';
      command(part, how, depth);
    }
  }

  if (Array.isArray(input)) command(input, input.length && /^[A-Za-z]:|\\/.test(input[0]) ? 'cmd' : 'sh', 0);
  else if (shell) line(input, 'sh', 0);
  else {
    const head = /^\s*((?:[A-Za-z]:\\|%[\w()]+%\\)[^"]*?\.(?:exe|com|scr|bat|cmd))(?=[\s/]|$)/i.exec(input);
    command(tokens(head ? `"${head[1]}"${input.slice(head[0].length)}` : input, { how: 'cmd', operators: false }), 'cmd', 0);
  }
  const started = [...new Set(found)];
  return { started, own: [...own].filter((w) => !started.includes(w)), variable, unread };
}

module.exports = { startsIn };
