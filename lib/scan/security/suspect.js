'use strict';
// Is a command encoded, or does it fetch something from the network and run it? Text only; the answer is a short
// label that holds nothing of the command, so it can be kept when the command itself is masked.
//   suspect(command) -> 'encoded PowerShell' | 'download run by a shell' | 'script fetched from an address' | null
//   overlong(command) -> whether part of it is too far behind to be judged
const { tidy } = require('../../text');

const MAX = 8000;

// Padding and characters that cannot be seen are taken out first, line by line: a second line is a second command.
const readable = (command) => String(command || '').split(/[\r\n]+/).map(tidy).filter(Boolean).join('\n');

const word = (names) => `(?<![\\w-])(?:${names})(?:\\.exe)?(?![\\w-])`;
const POWERSHELL = new RegExp(word('powershell|pwsh'), 'i');
// the same as a program to start, not as a folder or part of a file name
const STARTED = /(?<![\w-])(?:powershell|pwsh)(?:\.exe)?(?![\w.\\/-])/gi;
// -e, -ec and every longer start of -EncodedCommand (-ep and -ex are the execution policy), then the base64
const ENCODED = /(?<![\w-])[-/](?:e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)[\s:]+["']?[A-Za-z0-9+/=]{16,}/i;
const EVAL = new RegExp(word('iex|invoke-expression'), 'i');
const FETCH = new RegExp(`downloadstring|downloaddata|${word('iwr|irm|invoke-webrequest|invoke-restmethod')}`, 'i');
const PIPED = new RegExp(`${word('curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod')}[^\\n]*?\\|\\s*(?:sudo\\s+(?:-\\S+\\s+)*)?${word('iex|invoke-expression|sh|bash|zsh|dash|powershell|pwsh|cmd')}`, 'i');
// the download is itself the command text: `sh -c "$(curl …)"`, `eval "$(…)"`, `bash <(…)`; kept in a variable, it is not run
const SUBSTITUTED = new RegExp(`${word('sh|bash|zsh|dash|eval|source')}(?:\\s+-[\\w-]+)*\\s+["']?(?:\\$\\(|<\\(|\`)\\s*(?:curl|wget)(?![\\w-])`, 'i');
// what follows -File or -Command belongs to the script or the command, not to PowerShell
const OWN_ARGUMENTS = /(?<![\w-])[-/](?:f|fi|fil|file|c|co|com|comm|comma|comman|command)(?![\w-])/i;
const REMOTE = new RegExp(`${word('mshta|regsvr32')}[^\\n]*?(?:https?|ftp)://`, 'i');

function suspect(command) {
  const s = readable(command).slice(0, MAX);
  // each PowerShell in the line has switches of its own, up to the next one
  const starts = [...s.matchAll(STARTED)].map((m) => m.index);
  const encoded = starts.some((at, i) => ENCODED.test(s.slice(at, starts[i + 1]).split(OWN_ARGUMENTS)[0]));
  if (encoded || (POWERSHELL.test(s) && /frombase64string/i.test(s) && EVAL.test(s))) return 'encoded PowerShell';
  if (PIPED.test(s) || SUBSTITUTED.test(s) || (EVAL.test(s) && FETCH.test(s))) return 'download run by a shell';
  return REMOTE.test(s) ? 'script fetched from an address' : null;
}

const overlong = (command) => readable(command).length > MAX;

module.exports = { suspect, overlong };
