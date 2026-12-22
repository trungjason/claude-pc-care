'use strict';
// What the security actions share: how a refusal is worded, how a value is quoted for a command the user types, and
// where Windows' own tools are. pc-care never elevates: what needs more rights is refused with the command for it.
const path = require('path');
const { isAdmin } = require('../admin');
const { hasUnsafeChars } = require('../text');
const { envGet } = require('../scan/disk/lastused');

// An error whose message is meant for the user: act shows it (`explain`), not just its code.
const refuse = (code, message) => Object.assign(new Error(message), { code, explain: true });

// A command for the user stands on a line of its own, so that nothing else is copied with it; `how` goes before it.
const AS_ADMIN = 'in PowerShell as administrator';
const yourself = (what, command, how = 'in a terminal') => `${what}. To do it yourself, run this ${how}:\n${command}`;
const needsAdmin = (what, command, how) => refuse('E_NEEDS_ADMIN', yourself(`${what} needs administrator rights, which pc-care does not take`, command, how));

// Windows' own tool by its full path, so that a file of the same name elsewhere is never run.
const system32 = (ctx, exe) => path.win32.join(envGet(ctx.env || {}, 'SystemRoot') || 'C:\\Windows', 'System32', exe);

// A name that becomes one argument of a tool. `bad`: characters this tool could read as something else.
function plainName(value, what, bad = /"/) {
  if (typeof value !== 'string' || !value || value.length > 1024 || hasUnsafeChars(value) || bad.test(value)) {
    throw refuse('E_UNSAFE_NAME', `its ${what} has characters that cannot be passed on safely`);
  }
  return value;
}

// One argument for PowerShell. It also takes the typographic single quotes for quotes, so each is doubled.
const psQuote = (s) => `'${String(s).replace(/['\u2018\u2019\u201a\u201b]/g, '$&$&')}'`;
// One argument for a POSIX shell.
const shQuote = (s) => (/^[\w@%+=:,./-]+$/.test(s) ? String(s) : `'${String(s).replace(/'/g, "'\\''")}'`);

const adminOf = async (ctx) => (ctx.isAdmin !== undefined ? ctx.isAdmin : isAdmin(ctx.platform, ctx.exec));

const uidOf = (ctx) => (ctx.uid !== undefined ? ctx.uid : typeof process.getuid === 'function' ? process.getuid() : null);

module.exports = { AS_ADMIN, yourself, refuse, needsAdmin, system32, plainName, psQuote, shQuote, adminOf, uidOf };
