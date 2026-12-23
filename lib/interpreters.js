'use strict';
// The Windows programs that only run what they are given: shells, script hosts, runtimes and loaders. One list for
// the scan (what such a program loads is judged, not the program itself) and for uninstall commands (such a program
// is no uninstaller).
const NAMES = new Set([
  'cmd', 'powershell', 'pwsh', 'sh', 'bash', 'zsh', 'dash', 'wsl',
  'wscript', 'cscript', 'mshta', 'rundll32', 'regsvr32',
  'java', 'javaw', 'jrunscript', 'node', 'deno', 'bun', 'python', 'pythonw', 'py', 'pyw', 'perl', 'wperl', 'ruby', 'rubyw', 'php', 'lua', 'tclsh', 'wish',
  'autoit3', 'autohotkey',
  'conhost', 'forfiles', 'explorer', 'msiexec', 'pcalua', 'msbuild', 'installutil', 'regasm',
]);
// also with a version or word size right behind the name: python3.12, AutoHotkey64. With a dash there it is an
// installer: python-3.12.1.exe
const VERSIONED = /^(python|pythonw|perl|ruby|rubyw|php|lua|tclsh|wish|node|java|autoit|autohotkey)([\d._][\d._-]*)?(u?(32|64)|_x64)?$/;

// `name`: a file name in lower case, without .exe
const runsOthers = (name) => NAMES.has(name) || VERSIONED.test(name);

// An option of a runtime that takes the next word as its value: that word is not the script that is run.
const VALUES = {
  node: /^(-r|--require|--import|--loader|--experimental-loader|-C|--conditions|--env-file|--title)$/,
  python: /^-[WX]$/,
};
function takesValue(name, option) {
  const of = /^node/.test(name) ? VALUES.node : /^(python|pythonw|py|pyw)[\d.]*$/.test(name) ? VALUES.python : null;
  return !!of && of.test(option);
}

module.exports = { runsOthers, takesValue };
