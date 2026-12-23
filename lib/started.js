'use strict';
// Which programs a command line starts, read as the shell in it would: `cmd /c echo a&C:\x.exe` starts two. Used to
// name them in a prompt, never to decide that something is harmless: when in doubt a word counts as started.
//   startsIn(text or words, { shell }) -> [word, ...] in order, as written, without quotes
// `shell`: the text itself is for a shell (a crontab line); otherwise it is one program with arguments, and only what
// a shell among them is given is read that way.
const { runsOthers, takesValue } = require('./interpreters');

const MAX_DEPTH = 6;

const nameOf = (p) => p.split(/[\\/]/).pop().toLowerCase().replace(/\.(exe|com)$/, '');
const SKIPPED = new Set(['else', 'then', 'do', 'elif', 'while', 'until', '!', '{', '}', 'time', '&', '\n']);
const STARTERS = new Set(['start', 'call', 'exec', 'eval', '.', 'source', 'nohup', 'setsid', 'sudo', 'doas', 'env', 'nice', 'ionice', 'timeout', 'stdbuf', 'xargs', 'command', 'start-process', 'saps', 'invoke-item', 'ii', 'iex', 'invoke-expression']);
const SILENT = new Set(['echo', 'set', 'cd', 'chdir', 'rem', 'exit', 'goto', 'pause', 'title', 'cls', 'export', 'true', 'false', 'test', '[', '[[', 'fi', 'done', 'esac', 'case', ':', 'in', '%', '1', '0']);
const POSIX_SHELL = /^(sh|bash|zsh|dash|ksh|fish)$/;
const CAN_RUN = /\.(exe|com|scr|pif|dll|cpl|ocx|ps1|bat|cmd|vbs|vbe|js|mjs|cjs|jse|wsf|wsh|hta|jar|py|pyw|pl|rb|php|ahk|au3|lua|sh|msi|lnk)$/i;
const OPTION = /^(--?|\/)[A-Za-z?][\w.-]*([:=].*)?$/s;

// Outside quotes: the words, and an array for each operator between two commands.
function tokens(text, { cmd, operators }) {
  const out = [];
  let word = '';
  let open = 0;
  const end = () => {
    if (word) out.push(word);
    word = '';
  };
  const operator = () => {
    end();
    out.push([]);
  };
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === '"' || (c === "'" && !cmd && !/[A-Za-z0-9]/.test(text[i - 1] || ' '))) {
      let j = text.indexOf(c, i + 1);
      while (c === '"' && !cmd && j > 0 && text[j - 1] === '\\' && text[j - 2] !== '\\') j = text.indexOf(c, j + 1);
      if (j > 0) {
        word += text.slice(i, j + 1);
        i = j;
      } else word += c; // it never closes
    } else if (cmd && c === '^') continue; // hides nothing: what it escapes for one shell the next one reads
    else if (c === '\n') {
      if (operators) operator();
      else {
        end();
        out.push(c); // kept for the shell that reads it
      }
    }
    else if (/\s/.test(c)) end();
    else if (!operators) word += c;
    else if (c === '&' && word.endsWith('>')) word += c;
    else if (/[&|;`]/.test(c)) operator();
    else if (c === '(' && /^$|[$<>@=({&]$/.test(word) && !/^\(x86\)[\\/]/i.test(text.slice(i, i + 6))) {
      word = word.replace(/[$<@=]+$/, '');
      open++;
      operator();
    } else if (c === ')' && open > 0) {
      open--;
      operator();
    } else word += c;
  }
  end();
  return out;
}

const outer = (w) => (/^(["'])[\s\S]*\1$/.test(w) && w.length > 1 ? w.slice(1, -1) : w);
const plain = (w, cmd) => outer(w).replace(cmd ? /"/g : /["']/g, '');

function startsIn(input, { shell = false } = {}) {
  const found = [];
  const push = (w) => {
    if (w) found.push(w);
  };

  // `words` of one command
  function command(words, cmd, depth) {
    if (depth > MAX_DEPTH) return;
    const bare = words.map((w) => plain(w.replace(/^[@,=({]+(?=.)/, ''), cmd));
    let i = 0;
    for (; i < words.length; i++) {
      const w = bare[i].toLowerCase();
      const redirect = /^\d?(?:>>?|<)&?(.*)$/s.exec(bare[i]);
      if (redirect) i += redirect[1] ? 0 : 1;
      else if (w === 'if') i += condition(bare.slice(i + 1));
      else if (w === 'for') return;
      else if (w && !SKIPPED.has(w) && (cmd || !/^[A-Za-z_]\w*=/.test(w))) break;
    }
    if (i >= words.length) return;
    const program = bare[i].replace(/[)}]+$/, (end) => (/[({]/.test(bare[i]) ? end : ''));
    const name = nameOf(program);
    const rest = words.slice(i + 1);
    const args = bare.slice(i + 1);
    if (SILENT.has(name)) return;
    if (STARTERS.has(name)) {
      let k = 0;
      if (name === 'start' && /^"/.test(rest[0] || '') && rest.length > 1) k = 1; // the title of the window
      while (k < rest.length && (OPTION.test(args[k]) || /^\d+[smhd]?$/.test(args[k]))) k += /^(\/d|-u|-n|-argumentlist)$/i.test(args[k]) ? 2 : 1;
      // one quoted text is a command of its own
      if (rest.length === k + 1 && /\s/.test(args[k])) line(outer(rest[k]), cmd, depth + 1);
      command(rest.slice(k), cmd, depth + 1);
      push(args.slice(k).find((a) => CAN_RUN.test(a) && !OPTION.test(a)));
      return;
    }
    push(program);
    if (!runsOthers(name) && !POSIX_SHELL.test(name)) return;
    if (name === 'cmd') {
      const k = args.findIndex((a) => /^\/[ckr]/i.test(a));
      if (k < 0) return;
      const text = [rest[k].slice(rest[k].search(/\/[ckr]/i) + 2), ...rest.slice(k + 1)].join(' ').trim();
      // cmd takes the outer quotes off
      const first = /^"([^"]*)"/.exec(text);
      line(first && /[\s&|;(]/.test(first[1]) && !CAN_RUN.test(first[1]) ? text.slice(1).replace(/"([^"]*)$/, '$1') : text, true, depth + 1);
      // `"C:\a.exe&C:\b.exe"` ends as a file name does
      if (first && /[&|]/.test(first[1])) line(first[1], true, depth + 1);
      return;
    }
    const isPowerShell = name === 'powershell' || name === 'pwsh';
    const k = args.findIndex((a) => (isPowerShell ? /^[-/](c|co|com|comm|comma|comman|command)$/i : /^-[a-z]*c[a-z]*$/i).test(a));
    if ((isPowerShell || POSIX_SHELL.test(name)) && k >= 0) {
      line(isPowerShell && rest.length > k + 2 ? rest.slice(k + 1).join(' ') : outer(rest[k + 1] || ''), false, depth + 1);
      return;
    }
    // the shell another program is given, or the first file it can run
    const other = args.findIndex((a) => POSIX_SHELL.test(nameOf(a)) || /^(cmd|powershell|pwsh)$/.test(nameOf(a)));
    if (other >= 0) command(rest.slice(other), cmd, depth + 1);
    push(args.find((a, n) => CAN_RUN.test(a) && !OPTION.test(a) && !takesValue(name, args[n - 1])));
  }

  // how many words after `if` belong to its question; a POSIX one is a command itself
  function condition(w) {
    let k = 0;
    while (/^(\/i|not)$/i.test(w[k] || '')) k++;
    if (/^(exist|defined|errorlevel|cmdextversion)$/i.test(w[k] || '')) return k + 2;
    if (/^(equ|neq|lss|leq|gtr|geq|==)$/i.test(w[k + 1] || '')) return k + 3;
    if (/==/.test(w[k] || '')) return k + (/==$/.test(w[k]) ? 2 : 1);
    return /^==/.test(w[k + 1] || '') ? k + 2 : k;
  }

  // text for a shell
  function line(text, cmd, depth) {
    if (depth > MAX_DEPTH) return;
    const segments = [[]];
    for (const t of tokens(text, { cmd, operators: true })) {
      if (Array.isArray(t)) segments.push([]);
      else segments[segments.length - 1].push(t);
    }
    let list = null; // the parentheses of `for ... in (...)`
    for (const words of segments.filter((s) => s.length)) {
      // $(...) and `...` are also read inside double quotes
      if (!cmd) for (const w of words) for (const m of w.matchAll(/\$\(([^)]*)\)?|`([^`]*)`/g)) line(m[1] || m[2] || '', false, depth + 1);
      if (list) {
        if (list === 'run') line(outer(words.join(' ')), cmd, depth + 1);
        list = null;
        continue;
      }
      const at = words.findIndex((w) => /^@?for$/i.test(w));
      if (at >= 0 && /^in$/i.test(words[words.length - 1])) list = words.some((w) => /^\/f$/i.test(w)) ? 'run' : 'data';
      command(words, cmd, depth);
    }
  }

  if (Array.isArray(input)) command(input, false, 0);
  else if (shell) line(input, false, 0);
  else {
    const head = /^\s*((?:[A-Za-z]:\\|%[\w()]+%\\)[^"]*?\.(?:exe|com|scr|bat|cmd))(?=\s|$)/i.exec(input);
    command(tokens(head ? `"${head[1]}"${input.slice(head[0].length)}` : input, { cmd: true, operators: false }), true, 0);
  }
  return [...new Set(found)];
}

module.exports = { startsIn };
