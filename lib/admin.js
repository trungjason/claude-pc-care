'use strict';
// Is this process elevated? Only asked, never changed: pc-care does not self-elevate.
const SCRIPT = '([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)';

// A query that fails counts as "no": the scan then only lists what needs admin.
async function isAdmin(platform, exec) {
  if (platform !== 'win32') return typeof process.getuid === 'function' && process.getuid() === 0;
  try {
    const r = await exec.ps(SCRIPT, { timeoutMs: 30000 });
    return r.code === 0 && !r.timedOut && /^true$/i.test(String(r.stdout).trim());
  } catch {
    return false;
  }
}

module.exports = { isAdmin };
