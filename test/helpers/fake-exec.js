'use strict';
const { PS_ARGS } = require('../../lib/exec');

// A stand-in for lib/exec.js. `map` is an object whose keys are "<cmd> <args joined by space>"
// (a PowerShell call is "powershell.exe -NoProfile -NonInteractive -Command -", script in opts.input)
// and whose values are a result or a function (cmd, args, opts) => result; or `map` is that function.
// Any call that matches nothing throws. Results default to a clean exit. `calls` records every call.
function fakeExec(map) {
  const calls = [];
  const run = async (cmd, args = [], opts = {}) => {
    const key = [cmd, ...args].join(' ');
    calls.push({ cmd, args, opts, key });
    const hit = typeof map === 'function' ? map : map[key];
    if (hit === undefined) throw new Error(`fakeExec: unexpected call: ${key}`);
    const r = typeof hit === 'function' ? await hit(cmd, args, opts) : hit;
    return { code: 0, stdout: '', stderr: '', timedOut: false, ...r };
  };
  const ps = (script, opts = {}) => run('powershell.exe', PS_ARGS, { ...opts, input: script });
  // starting an uninstaller: recorded like any other call, as "start <file> <argument text>"
  const start = async (file, line = '') => {
    const { code, stdout, stderr, timedOut, ...r } = await run('start', [file, line]);
    return { started: true, ...r };
  };
  return { run, ps, start, calls };
}

module.exports = { fakeExec };
