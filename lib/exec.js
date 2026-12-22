'use strict';
// Child processes: never throws on a non-zero exit, always kills the child on timeout (default 60 s).
const fs = require('fs');
const path = require('path');
const { spawn, spawnSync } = require('child_process');
const { StringDecoder } = require('string_decoder');

const DEFAULT_TIMEOUT_MS = 60000;
const MAX_OUTPUT = 1 << 20; // keep at most 1 MB of each stream
const PS_ARGS = ['-NoProfile', '-NonInteractive', '-Command', '-'];

// Windows CreateProcess does not apply PATHEXT, so `npm` (npm.cmd) is not found by name: look it up.
function winResolve(cmd, env) {
  const exts = (env.PATHEXT || '.COM;.EXE;.BAT;.CMD').split(';').filter(Boolean);
  const hasExt = exts.some((e) => cmd.toLowerCase().endsWith(e.toLowerCase()));
  const names = hasExt ? [cmd] : exts.map((e) => cmd + e);
  const dirs = /[\\/]/.test(cmd) ? [''] : (env.PATH || env.Path || '').split(';').filter(Boolean);
  for (const d of dirs) {
    for (const n of names) {
      const full = d ? path.win32.join(d, n) : n;
      try {
        if (fs.statSync(full).isFile()) return full;
      } catch {
        // not here
      }
    }
  }
  return null;
}

// .cmd/.bat files cannot be spawned directly (Node refuses them); run them through cmd.exe with
// quoted arguments. Arguments that cmd.exe would still interpret inside quotes are refused.
function cmdWrapper(file, args) {
  const bad = args.find((a) => /["%\r\n]/.test(a));
  if (bad !== undefined) {
    const e = new Error(`argument not allowed for a .cmd tool: ${bad}`);
    e.code = 'E_UNSAFE_ARG';
    throw e;
  }
  const line = [file, ...args].map((a) => `"${a}"`).join(' ');
  return { file: 'cmd.exe', args: ['/d', '/s', '/c', `"${line}"`], verbatim: true };
}

function killTree(child) {
  try {
    if (process.platform === 'win32' && child.pid) {
      spawnSync('taskkill', ['/pid', String(child.pid), '/T', '/F'], { timeout: 10000, windowsHide: true, stdio: 'ignore' });
    }
    child.kill('SIGKILL');
  } catch {
    // already gone
  }
}

// This process's environment with `env` on top. Windows ignores the case of a name, so an inherited spelling of
// a given name must go, or the child could get the old value.
function childEnv(env) {
  const merged = { ...process.env };
  if (process.platform === 'win32') {
    const given = new Set(Object.keys(env).map((k) => k.toLowerCase()));
    for (const k of Object.keys(merged)) if (given.has(k.toLowerCase())) delete merged[k];
  }
  return { ...merged, ...env };
}

// Windows PowerShell's own module folders. Started from PowerShell 7 it would inherit that one's module path and
// fail to load its own modules (Get-AuthenticodeSignature among them).
function winPsEnv(env = process.env) {
  const join = path.win32.join;
  return {
    PSModulePath: [
      join(env.SystemRoot || 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'Modules'),
      join(env.ProgramFiles || 'C:\\Program Files', 'WindowsPowerShell', 'Modules'),
    ].join(';'),
  };
}

// `env` is added on top of this process's environment; `maxOutput` raises the per-stream cap.
function run(cmd, args = [], { timeoutMs = DEFAULT_TIMEOUT_MS, input, cwd, env, maxOutput = MAX_OUTPUT } = {}) {
  return new Promise((resolve) => {
    let settled = false;
    let timedOut = false;
    let timer;
    // Each stream has its own streaming decoder, so a multi-byte character split across two chunks is not
    // garbled, and a flag for output cut at the cap (callers that need the whole output treat it as failed).
    const streams = { out: { text: '', cut: false, dec: new StringDecoder('utf8') }, err: { text: '', cut: false, dec: new StringDecoder('utf8') } };
    const take = (st, str) => {
      if (st.text.length >= maxOutput) {
        if (str.length > 0) st.cut = true;
        return;
      }
      if (st.text.length + str.length > maxOutput) {
        st.text += str.slice(0, maxOutput - st.text.length);
        st.cut = true;
      } else {
        st.text += str;
      }
    };
    const feed = (st, chunk) => take(st, st.dec.write(chunk));
    const flush = (st) => take(st, st.dec.end());
    const finish = (r) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve({ code: -1, stdout: streams.out.text, stderr: streams.err.text, timedOut, ...(streams.out.cut || streams.err.cut ? { truncated: true } : {}), ...r });
    };
    let child;
    try {
      let spec = { file: cmd, args, verbatim: false };
      if (process.platform === 'win32') {
        const full = winResolve(cmd, process.env);
        if (full && /\.(cmd|bat)$/i.test(full)) spec = cmdWrapper(full, args);
        else if (full) spec.file = full;
      }
      child = spawn(spec.file, spec.args, { cwd, ...(env ? { env: childEnv(env) } : {}), windowsHide: true, windowsVerbatimArguments: spec.verbatim, shell: false });
    } catch (e) {
      finish({ stderr: e.message, error: e.code });
      return;
    }
    child.stdout.on('data', (c) => feed(streams.out, c));
    child.stderr.on('data', (c) => feed(streams.err, c));
    child.stdin.on('error', () => {}); // the child may exit before reading its input
    child.on('error', (e) => finish({ stderr: e.message, error: e.code }));
    child.on('close', (code) => {
      flush(streams.out);
      flush(streams.err);
      finish({ code: code === null ? -1 : code });
    });
    timer = setTimeout(() => {
      timedOut = true;
      killTree(child);
      finish({});
    }, timeoutMs);
    child.stdin.end(input === undefined ? undefined : String(input));
  });
}

// PowerShell with the script on stdin (no quoting problems, nothing on the command line).
const ps = (script, opts = {}) => run('powershell.exe', PS_ARGS, { ...opts, env: { ...winPsEnv(), ...opts.env }, input: script });

// Start a program with its own window and leave it running: an uninstaller, which talks to the user itself. `line`
// is the text of its arguments exactly as it is to arrive (win32: no quoting is added or lost, and no shell reads it).
// -> { started: true } | { started: false, error }
function start(file, line = '') {
  return new Promise((resolve) => {
    let child;
    try {
      child = spawn(file, line ? [line] : [], {
        argv0: `"${file}"`, windowsVerbatimArguments: true, detached: true, stdio: 'ignore', shell: false,
      });
    } catch (e) {
      resolve({ started: false, error: e.code || 'failed' });
      return;
    }
    child.once('error', (e) => resolve({ started: false, error: e.code || 'failed' }));
    child.once('spawn', () => {
      child.unref();
      resolve({ started: true });
    });
  });
}

module.exports = { run, ps, start, winPsEnv, PS_ARGS, DEFAULT_TIMEOUT_MS };
