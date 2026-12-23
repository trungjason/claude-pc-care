'use strict';
// The full name behind this account, as every program may read it: nothing is asked of another computer and nothing
// needs an administrator. Used to take it out of what is shared, never stored.
//   fullNamesOf({ platform, exec }) -> [name, ...], or null when it is not known
const TIMEOUT_MS = 20000;

const SCRIPT = [
  '[Console]::OutputEncoding = [System.Text.Encoding]::UTF8',
  "$ErrorActionPreference = 'SilentlyContinue'",
  '$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value',
  '$names = @((Get-LocalUser -SID $sid).FullName)',
  "$last = Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication\\LogonUI'",
  'if ($last.LastLoggedOnUserSID -eq $sid) { $names += $last.LastLoggedOnDisplayName }',
  'ConvertTo-Json -Compress -InputObject @($names | Where-Object { $_ })',
].join('\n');

async function fullNamesOf({ platform, exec }) {
  // an account without a full name and one that does not say it look the same
  const clean = (list) => {
    const names = [...new Set(list.filter((x) => typeof x === 'string').map((x) => x.trim()).filter(Boolean))];
    return names.length ? names : null;
  };
  try {
    if (platform === 'win32') {
      const r = await exec.ps(SCRIPT, { timeoutMs: TIMEOUT_MS });
      return r.code === 0 ? clean([].concat(JSON.parse(String(r.stdout).replace(/^\uFEFF/, '')))) : null;
    }
    if (platform === 'darwin') {
      const r = await exec.run('id', ['-F'], { timeoutMs: TIMEOUT_MS });
      return r.code === 0 ? clean([r.stdout]) : null;
    }
    return []; // Linux: /etc/passwd has it, which redaction reads
  } catch {
    return null;
  }
}

module.exports = { fullNamesOf };
