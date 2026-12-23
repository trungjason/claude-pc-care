'use strict';
// Who signed a program file (spec 8.1). Read-only: nothing here runs, opens for writing or changes a file.
//   signatureOfDetailed(paths, ctx) -> { map, complete, failed: string[] }
//   signatureOf(paths, ctx)         -> its map: path -> { status, reason?, signer?, issuer?, notarized? }
// status: 'valid'     an explicit yes for exactly this file; the only status that clears it
//         'unsigned', 'invalid'
//         'untrusted' a certificate is there but the system gives no trust: self-made, unknown root, broken
//                     chain, expired or revoked. Never show its signer without saying it is untrusted.
//         'unknown'   any doubt, with `reason`: 'relative-path', 'control-characters' (also separators and
//                     invisible format characters), 'path-form' (win32 could open a neighbouring file), 'network', 'no-drive', 'no-certificate', 'no-verdict',
//                     'unresolved', 'not-packaged', 'check-failed'
// `signer` is what the certificate claims: it means something only when status is 'valid'.
// `complete` is false, and `failed` says why, when a check could not run; files refused by rule are not failures.
// For running processes use signProcesses in scan/security/processes.js: a path alone can name another file.
//   win32:  Get-AuthenticodeSignature (covers catalog-signed system files), in batches. It may fetch certificates
//           or revocation lists over the network, and has no offline switch;
//   darwin: codesign only, verified against an Apple anchor, and the ticket kept on the machine for notarization;
//   linux:  no file signatures: 'valid' means a package owns the file the path resolves to (dpkg -S, rpm -qf).
//           The contents are not compared with the package's.
const nodeFs = require('fs');
const path = require('path');
const { winPsEnv } = require('./exec');
const { runTool, parseJson } = require('./scan/disk/lastused');

const BATCH_PATHS = 50; // about half a second a file, and an answer far below the 1 MB output cap
const BATCH_CHARS = 32000;
const CHECK_TIMEOUT_MS = 120000;
const C_LOCALE = { LC_ALL: 'C' };
const unknown = (reason) => ({ status: 'unknown', reason });

// One argument to -Command, so no double quotes. The paths arrive on stdin as base64 JSON: data, never script.
// The drive type is asked locally first: a mapped drive is another computer. The paths come in the \\?\ form,
// which Windows opens as written: without it a name ending in a dot, a space or a no-break space can open the
// file beside it, and `.Path` only repeats the question. The module is loaded before the loop, so that a check
// that cannot run fails the batch instead of every file on its own.
const SIGNATURE_SCRIPT = [
  "$ErrorActionPreference = 'Stop'",
  'try {',
  '[Console]::OutputEncoding = [System.Text.Encoding]::UTF8',
  'Import-Module -Name Microsoft.PowerShell.Security',
  '$paths = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String([Console]::In.ReadToEnd().Trim())) | ConvertFrom-Json',
  '$i = -1',
  "$out = @(foreach ($p in @($paths)) { $i++; try { if ($p -notmatch '([A-Za-z]):') { throw 'no drive' }; $t = [string][System.IO.DriveInfo]::new($Matches[1]).DriveType; if ($t -eq 'Network') { [pscustomobject]@{ i = $i; s = 'Network' } } elseif (@('Fixed', 'Removable', 'CDRom', 'Ram') -notcontains $t) { [pscustomobject]@{ i = $i; s = 'NoDrive' } } else { $s = Get-AuthenticodeSignature -LiteralPath $p; $c = $s.SignerCertificate; [pscustomobject]@{ i = $i; s = [string]$s.Status; cert = $null -ne $c; subject = [string]$c.Subject; issuer = [string]$c.Issuer } } } catch { [pscustomobject]@{ i = $i; s = 'Error' } } })",
  'ConvertTo-Json -InputObject @($out) -Compress',
  '} catch { ConvertTo-Json -InputObject ([pscustomobject]@{ errors = 1 }) -Compress }',
].join('\n');

const WIN_STATUS = new Map([['Valid', 'valid'], ['HashMismatch', 'invalid'], ['NotTrusted', 'invalid'], ['NotSigned', 'unsigned']]);
const WIN_REASON = new Map([['Network', 'network'], ['NoDrive', 'no-drive'], ['Error', 'check-failed']]);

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

// failed checks, counted per cause: never a path
const note = (failed, cause, files) => failed.set(cause, (failed.get(cause) || 0) + files);

function winAnswer(a) {
  const signer = subjectName(a.subject);
  const issuer = subjectName(a.issuer);
  const claimed = { ...(signer ? { signer } : {}), ...(issuer ? { issuer } : {}) };
  // Windows says UnknownError, not NotTrusted, for most certificates it does not trust
  if (a.s === 'UnknownError') return a.cert === true ? { status: 'untrusted', ...claimed } : unknown('no-certificate');
  const status = WIN_STATUS.get(a.s);
  return status ? { status, ...claimed } : unknown(WIN_REASON.get(a.s) || 'no-verdict');
}

const literal = (p) => (p.startsWith('\\\\?\\') ? p : `\\\\?\\${path.win32.normalize(p.replace(/^[\\/]{2}\?[\\/]/, ''))}`);

async function winSignatures(list, ctx, found, failed) {
  for (const batch of batches(list)) {
    const r = await runTool(ctx, 'powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', SIGNATURE_SCRIPT], {
      input: Buffer.from(JSON.stringify(batch.map(literal)), 'utf8').toString('base64'), timeoutMs: CHECK_TIMEOUT_MS, env: winPsEnv(),
    });
    const j = r.ok ? parseJson(r.out) : { ok: false };
    if (!j.ok || !Array.isArray(j.value)) {
      note(failed, `Get-AuthenticodeSignature: ${r.why || 'query failed'}`, batch.length);
      continue;
    }
    for (const a of j.value) {
      if (a && Number.isInteger(a.i) && a.i >= 0 && a.i < batch.length) found.set(batch[a.i], winAnswer(a));
    }
    const missing = batch.filter((p) => !found.has(p)).length;
    if (missing) note(failed, 'Get-AuthenticodeSignature: no answer', missing);
    // one unreadable file is possible; every file that was looked at is a check that does not work.
    // Files on another computer or in an empty drive were never looked at.
    const looked = j.value.filter((a) => a && a.s !== 'Network' && a.s !== 'NoDrive');
    if (looked.length > 1 && j.value.length === batch.length && looked.every((a) => a.s === 'Error')) {
      note(failed, 'Get-AuthenticodeSignature: every file answered with an error', looked.length);
    }
  }
}

// codesign writes to stderr, so exec is called directly. code -1: it did not finish.
async function codesign(ctx, args) {
  try {
    const r = await ctx.exec.run('codesign', args, { timeoutMs: CHECK_TIMEOUT_MS });
    return r.error || r.timedOut || r.truncated ? { code: -1, out: '' } : { code: r.code, out: `${r.stdout}\n${r.stderr}` };
  } catch {
    return { code: -1, out: '' };
  }
}

// -dv only displays what a signature says, so it never decides 'valid' on its own.
async function darwinSignature(file, ctx, failed) {
  const unfinished = () => {
    note(failed, 'codesign: did not finish', 1);
    return unknown('check-failed');
  };
  const shown = await codesign(ctx, ['-dv', '--verbose=2', file]);
  if (shown.code === -1) return unfinished();
  if (/code object is not signed at all/.test(shown.out)) return { status: 'unsigned' };
  if (shown.code !== 0) return unknown('check-failed');
  // only a real line break starts a line: the `m` flag would also take U+2028 inside a name for one
  const lines = shown.out.split(/\r?\n/);
  if (lines.includes('Signature=adhoc')) return { status: 'unsigned' }; // no identity behind it
  // Identifier= is the signer's own text and is printed before Authority=: it may hold line breaks and forge lines.
  // It did not when exactly one Format= line follows it directly.
  const id = lines.findIndex((l) => l.startsWith('Identifier='));
  if (id < 0 || !String(lines[id + 1]).startsWith('Format=') || lines.filter((l) => l.startsWith('Format=')).length !== 1) return unknown('no-verdict');
  const signer = (lines.find((l) => l.startsWith('Authority=')) || '').slice('Authority='.length).trim();
  const claimed = signer ? { signer } : {};
  const verified = await codesign(ctx, ['--verify', '--strict', '-R=anchor apple generic', file]);
  if (verified.code === -1) return unfinished();
  if (verified.code !== 0) {
    if (/invalid signature|a sealed resource is missing or invalid/.test(verified.out)) return { status: 'invalid', ...claimed };
    // the file is as it was signed, but not with a certificate from Apple
    if (/failed to satisfy specified code requirement/.test(verified.out)) return { status: 'untrusted', ...claimed };
    return { ...unknown('check-failed'), ...claimed };
  }
  // the requirement alone reads the local ticket; spctl and --check-notarization may ask Apple's servers
  const notarized = await codesign(ctx, ['--verify', '-R=notarized', file]);
  return { status: 'valid', ...claimed, ...(notarized.code === 0 ? { notarized: true } : {}) };
}

async function darwinSignatures(list, ctx, found, failed) {
  for (const file of list) found.set(file, await darwinSignature(file, ctx, failed));
}

const owned = (name) => ({ status: 'valid', signer: `package:${name}` });

async function realPathOf(file, ctx) {
  try {
    return await (ctx.fs || nodeFs).promises.realpath(file);
  } catch {
    return null;
  }
}

// The names a package may have recorded a real file under: on merged-/usr systems also /bin/x for /usr/bin/x,
// but only when that is the same file.
async function spellings(real, ctx) {
  if (!/^\/usr\/(s?bin|lib(32|64)?)\//.test(real)) return [real];
  const alias = real.slice(4);
  return (await realPathOf(alias, ctx)) === real ? [real, alias] : [real];
}

async function linuxSignatures(list, ctx, found, failed) {
  const files = []; // { file, names }
  for (const file of list) {
    const real = await realPathOf(file, ctx);
    if (real === null) found.set(file, unknown('unresolved'));
    else if (CONTROL.test(real)) found.set(file, unknown('control-characters'));
    // dpkg reads * ? [ \ as a pattern, which could match another file
    else if (/[*?[\\]/.test(real)) found.set(file, unknown('not-packaged'));
    else files.push({ file, names: await spellings(real, ctx) });
  }
  const byPath = new Map(files.map((f) => [f.file, f]));
  for (const batch of batches([...byPath.keys()])) {
    const names = [...new Set(batch.flatMap((f) => byPath.get(f).names))];
    // exit 1 just means some path is not owned
    const r = await runTool(ctx, 'dpkg', ['-S', ...names], { anyExit: true, timeoutMs: CHECK_TIMEOUT_MS, env: C_LOCALE });
    if (r.absent) return rpmSignatures(files, ctx, found, failed);
    const broken = r.ok ? r.code > 1 : r.why !== 'exit 1';
    if (broken) note(failed, `dpkg: ${r.why || `exit ${r.code}`}`, batch.length);
    const owners = new Map();
    for (const line of r.out.split(/\r?\n/)) {
      const m = /^([a-z0-9][a-z0-9+.:, -]*): (\/.*)$/.exec(line);
      if (m && !line.startsWith('diversion ')) owners.set(m[2], m[1].split(',')[0].split(':')[0]);
    }
    for (const file of batch) {
      const hit = byPath.get(file).names.find((n) => owners.has(n));
      found.set(file, hit ? owned(owners.get(hit)) : unknown(broken ? 'check-failed' : 'not-packaged'));
    }
  }
  return undefined;
}

// One file a call: rpm prints no paths, and a file with two owners would shift every later answer.
async function rpmSignatures(files, ctx, found, failed) {
  for (const { file, names } of files) {
    let result = unknown('not-packaged');
    for (const n of names) {
      const r = await runTool(ctx, 'rpm', ['-qf', '--qf', '%{NAME}\n', n], { timeoutMs: 30000, env: C_LOCALE });
      if (r.absent) {
        failed.set('no package manager', 0);
        return;
      }
      if (!r.ok && r.why !== 'exit 1') {
        note(failed, `rpm: ${r.why}`, 1);
        result = unknown('check-failed');
      }
      const name = r.ok ? r.out.split(/\r?\n/)[0].trim() : '';
      if (/^[\w+.-]+$/.test(name)) {
        result = owned(name);
        break;
      }
    }
    found.set(file, result);
  }
}

const CONTROL = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u; // controls, format characters, line and paragraph separators

const EDGE = /^\p{White_Space}|[.\p{White_Space}]$/u;
// A win32 path with a part that ends in a dot or whitespace, or starts with whitespace: Windows and .NET trim
// such names in places, and so could open a neighbour of the file that is meant.
const oddPathForm = (p) => String(p).split(/[\\/]/).some((part) => part !== '.' && part !== '..' && EDGE.test(part));

// Why a path must not be looked at at all, or null. Decided from the text alone, before any I/O.
function refusal(p, platform) {
  if (CONTROL.test(p)) return 'control-characters'; // a newline could fake a line of a tool's answer
  if (platform !== 'win32') return path.posix.isAbsolute(p) ? null : 'relative-path';
  // UNC and device paths: opening one contacts another computer, possibly with the user's sign-in
  if (/^[\\/]{2}/.test(p) && !/^[\\/]{2}\?[\\/][A-Za-z]:[\\/]/.test(p)) return 'network';
  if (!/^([\\/]{2}\?[\\/])?[A-Za-z]:[\\/]/.test(p)) return 'relative-path';
  if (oddPathForm(p)) return 'path-form';
  return null;
}

async function signatureOfDetailed(paths, ctx) {
  const wanted = [...new Set((paths || []).filter((p) => typeof p === 'string' && p))];
  const found = new Map();
  const failed = new Map();
  const read = { win32: winSignatures, darwin: darwinSignatures, linux: linuxSignatures }[ctx.platform];
  if (read) {
    const list = [];
    for (const p of wanted) {
      const reason = refusal(p, ctx.platform);
      if (reason) found.set(p, unknown(reason));
      else list.push(p);
    }
    await read(list, ctx, found, failed);
  } else {
    failed.set(`unsupported platform: ${ctx.platform}`, 0);
  }
  return {
    map: new Map(wanted.map((p) => [p, { ...(found.get(p) || unknown('check-failed')) }])),
    complete: failed.size === 0,
    failed: [...failed].map(([cause, files]) => (files ? `${cause} (${files} files)` : cause)),
  };
}

const signatureOf = async (paths, ctx) => (await signatureOfDetailed(paths, ctx)).map;

module.exports = { signatureOf, signatureOfDetailed, subjectName, oddPathForm, pathRefusal: refusal, SIGNATURE_SCRIPT };
