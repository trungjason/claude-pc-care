'use strict';
// Who signed a program file (spec 8.1). Read-only: nothing here runs, opens for writing or changes a file.
//   signatureOf(paths, ctx) -> Map<path, { status: 'valid'|'unsigned'|'invalid'|'unknown', signer?, issuer?, notarized? }>
// Only an explicit valid answer is 'valid'; a file the check could not answer for is 'unknown', and so is a
// relative path (it would be looked up against the current folder). `signer` is what the certificate claims:
// it means something only when status is 'valid'.
//   win32:  Get-AuthenticodeSignature (covers catalog-signed system files), in batches;
//   darwin: codesign, verified against an Apple anchor; spctl says whether it is notarized;
//   linux:  no file signatures: 'valid' means a package owns the path (dpkg -S, rpm -qf). The contents
//           are not compared with the package's.
const path = require('path');
const { runTool, parseJson } = require('./scan/disk/lastused');

const BATCH_PATHS = 50; // about half a second a file, and an answer far below the 1 MB output cap
const BATCH_CHARS = 32000;
const CHECK_TIMEOUT_MS = 120000;
const UNKNOWN = { status: 'unknown' };

// One argument to -Command, so no double quotes. The paths arrive on stdin as base64 JSON: data, never script.
const SIGNATURE_SCRIPT = [
  "$ErrorActionPreference = 'Stop'",
  'try {',
  '[Console]::OutputEncoding = [System.Text.Encoding]::UTF8',
  '$paths = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String([Console]::In.ReadToEnd().Trim())) | ConvertFrom-Json',
  '$i = -1',
  '$out = @(foreach ($p in @($paths)) { $i++; try { $s = Get-AuthenticodeSignature -LiteralPath $p; $c = $s.SignerCertificate; [pscustomobject]@{ i = $i; s = [string]$s.Status; subject = [string]$c.Subject; issuer = [string]$c.Issuer } } catch { [pscustomobject]@{ i = $i; s = \'Error\' } } })',
  'ConvertTo-Json -InputObject @($out) -Compress',
  '} catch { ConvertTo-Json -InputObject ([pscustomobject]@{ errors = 1 }) -Compress }',
].join('\n');

const WIN_STATUS = new Map([['Valid', 'valid'], ['HashMismatch', 'invalid'], ['NotTrusted', 'invalid'], ['NotSigned', 'unsigned']]);

// The CN of a distinguished name ('CN="Example, Inc.", O=..., C=US'), or undefined. Quoted values may hold
// separators and "CN=", so the name is read part by part rather than searched.
function subjectName(dn) {
  const parts = /\s*([\w.]+)=("(?:[^"]|"")*"|[^,;+"]*)\s*(?:[,;+]|$)/y;
  const s = String(dn || '');
  for (let m = parts.exec(s); m; m = parts.exec(s)) {
    if (m[1].toUpperCase() !== 'CN') continue;
    const v = m[2].startsWith('"') ? m[2].slice(1, -1).replace(/""/g, '"') : m[2].trim();
    return v || undefined;
  }
  return undefined;
}

function batches(list) {
  const out = [];
  let size = 0;
  for (const p of list) {
    if (out.length === 0 || out[out.length - 1].length >= BATCH_PATHS || size + p.length > BATCH_CHARS) {
      out.push([]);
      size = 0;
    }
    out[out.length - 1].push(p);
    size += p.length;
  }
  return out;
}

async function winSignatures(list, ctx, found) {
  for (const batch of batches(list)) {
    const r = await runTool(ctx, 'powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', SIGNATURE_SCRIPT], {
      input: Buffer.from(JSON.stringify(batch), 'utf8').toString('base64'), timeoutMs: CHECK_TIMEOUT_MS,
    });
    const j = r.ok ? parseJson(r.out) : { ok: false };
    if (!j.ok || !Array.isArray(j.value)) continue; // the whole batch stays unknown
    for (const a of j.value) {
      if (!a || !Number.isInteger(a.i) || a.i < 0 || a.i >= batch.length) continue;
      const signer = subjectName(a.subject);
      const issuer = subjectName(a.issuer);
      found.set(batch[a.i], { status: WIN_STATUS.get(a.s) || 'unknown', ...(signer ? { signer } : {}), ...(issuer ? { issuer } : {}) });
    }
  }
}

// codesign writes to stderr, which runTool drops on success: call exec directly.
async function darwinTool(ctx, cmd, args) {
  try {
    const r = await ctx.exec.run(cmd, args, { timeoutMs: CHECK_TIMEOUT_MS });
    return r.error || r.timedOut || r.truncated ? { code: -1, out: '' } : { code: r.code, out: `${r.stdout}\n${r.stderr}` };
  } catch {
    return { code: -1, out: '' };
  }
}

// -dv only displays what a signature says, so it never decides 'valid' on its own.
async function darwinSignature(file, ctx) {
  const shown = await darwinTool(ctx, 'codesign', ['-dv', '--verbose=2', file]);
  if (/code object is not signed at all/.test(shown.out)) return { status: 'unsigned' };
  if (shown.code !== 0) return UNKNOWN;
  if (/^Signature=adhoc$/m.test(shown.out)) return { status: 'unsigned' }; // no identity behind it
  const signer = (/^Authority=(.+)$/m.exec(shown.out) || [])[1];
  const claimed = signer ? { signer: signer.trim() } : {};
  const verified = await darwinTool(ctx, 'codesign', ['--verify', '--strict', '-R=anchor apple generic', file]);
  if (verified.code !== 0) {
    const bad = /invalid signature|a sealed resource is missing or invalid|failed to satisfy specified code requirement/.test(verified.out);
    return { status: bad ? 'invalid' : 'unknown', ...claimed };
  }
  const assessed = await darwinTool(ctx, 'spctl', ['-a', '-vv', file]);
  return { status: 'valid', ...claimed, ...(/^source=Notarized/m.test(assessed.out) ? { notarized: true } : {}) };
}

async function darwinSignatures(list, ctx, found) {
  for (const file of list) found.set(file, await darwinSignature(file, ctx));
}

const owned = (name) => ({ status: 'valid', signer: `package:${name}` });

// On merged-/usr systems a package may record /bin/x for what runs as /usr/bin/x.
const spellings = (file) => (/^\/usr\/(s?bin|lib(32|64)?)\//.test(file) ? [file, file.slice(4)] : [file]);

async function linuxSignatures(list, ctx, found) {
  // dpkg reads * ? [ \ as a pattern, which could match another file
  const plain = list.filter((f) => !/[*?[\\\r\n]/.test(f));
  for (const batch of batches(plain)) {
    // exit 1 just means some path is not owned
    const r = await runTool(ctx, 'dpkg', ['-S', ...batch.flatMap(spellings)], { anyExit: true, timeoutMs: CHECK_TIMEOUT_MS });
    if (r.absent) return rpmSignatures(list, ctx, found);
    const owners = new Map();
    for (const line of r.out.split(/\r?\n/)) {
      const m = /^([a-z0-9][a-z0-9+.:, -]*): (\/.*)$/.exec(line);
      if (m && !line.startsWith('diversion ')) owners.set(m[2], m[1].split(',')[0].split(':')[0]);
    }
    for (const file of batch) {
      const hit = spellings(file).find((s) => owners.has(s));
      if (hit) found.set(file, owned(owners.get(hit)));
    }
  }
  return undefined;
}

// One file a call: rpm prints no paths, and a file with two owners would shift every later answer.
async function rpmSignatures(list, ctx, found) {
  for (const file of list) {
    const r = await runTool(ctx, 'rpm', ['-qf', '--qf', '%{NAME}\n', file], { timeoutMs: 30000 });
    if (r.absent) return;
    const name = r.ok ? r.out.split(/\r?\n/)[0].trim() : '';
    if (/^[\w+.-]+$/.test(name)) found.set(file, owned(name));
  }
}

async function signatureOf(paths, ctx) {
  const wanted = [...new Set((paths || []).filter((p) => typeof p === 'string' && p))];
  const absolute = ctx.platform === 'win32' ? (p) => /^[A-Za-z]:[\\/]|^\\\\/.test(p) : (p) => path.posix.isAbsolute(p);
  const found = new Map();
  const read = { win32: winSignatures, darwin: darwinSignatures, linux: linuxSignatures }[ctx.platform];
  if (read) await read(wanted.filter(absolute), ctx, found);
  return new Map(wanted.map((p) => [p, { ...(found.get(p) || UNKNOWN) }]));
}

module.exports = { signatureOf, subjectName, SIGNATURE_SCRIPT };
