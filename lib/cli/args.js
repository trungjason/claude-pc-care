'use strict';

// Tiny argv parser: positionals in `_`, `--name value` / `--name=value` / bare `--name` in `flags`.
// A flag given more than once collects its values into an array.
function parseArgs(argv) {
  const out = { _: [], flags: {} };
  const set = (name, value) => {
    if (!(name in out.flags)) out.flags[name] = value;
    else if (Array.isArray(out.flags[name])) out.flags[name].push(value);
    else out.flags[name] = [out.flags[name], value];
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (!a.startsWith('--') || a === '--') {
      out._.push(a);
      continue;
    }
    const eq = a.indexOf('=');
    if (eq > 0) {
      set(a.slice(2, eq), a.slice(eq + 1));
    } else if (i + 1 < argv.length && !argv[i + 1].startsWith('--')) {
      set(a.slice(2), argv[++i]);
    } else {
      set(a.slice(2), true);
    }
  }
  return out;
}

// A flag the caller must give at most once, as a string; null when absent or valueless.
// Throws a user-facing message when it is repeated.
function single(flags, name) {
  const v = flags[name];
  if (Array.isArray(v)) throw new Error(`--${name} given more than once`);
  return typeof v === 'string' ? v : null;
}

module.exports = { parseArgs, single };
