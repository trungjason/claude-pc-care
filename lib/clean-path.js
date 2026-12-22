'use strict';
// "One clean file path or nothing": the single check behind every path and target a row names. Text work only.
const MAX_PATH = 1024;

// no drive or stream after the first, no wildcard, redirection, quote or control character, no unset variable,
// and no sign that an option or a second path was taken for part of it
function cleanBody(body) {
  return !/[\x00-\x1f"<>|*?:]|%[^%\\/]*%|&&/.test(body) && !/\s[-/]|\s\\\\|\s[&;]/.test(body);
}

const stripped = (p) => p.replace(/^[\\/]{2}\?[\\/]/, '').replace(/^[A-Za-z]:/, '');

// Absolute: a drive or a share.
function cleanWin(p) {
  if (!p || p.length > MAX_PATH || !/^([A-Za-z]:[\\/]|\\\\|\/\/)/.test(p)) return undefined;
  return cleanBody(stripped(p)) ? p : undefined;
}

// Also a path from the root of the current drive: good enough to look at, not to run.
const cleanRooted = (p) => (p && p.length <= MAX_PATH && /^[\\/][^\\/]/.test(p) && cleanBody(p) ? p : undefined);

const cleanPosix = (p) => (p && p.startsWith('/') && p.length <= MAX_PATH && !/[\x00-\x1f"<>|$`*?]|\s[-/]|\s[&;]/.test(p) ? p : undefined);

module.exports = { cleanWin, cleanRooted, cleanPosix, MAX_PATH };
