'use strict';
// What the security scan, its findings and its actions ask of a file path or a socket. Read-only.
const nodeFs = require('fs');
const path = require('path');
const H = require('./heuristics');
const { isPublicBind } = require('./ports');

const libOf = (platform) => (platform === 'win32' ? path.win32 : path.posix);
const keyOf = (p, platform) => {
  const n = libOf(platform).normalize(p.replace(/^[\\/]{2}\?[\\/](?=[A-Za-z]:)/, ''));
  return platform === 'linux' ? n : n.toLowerCase();
};
const extensionOf = (p) => (/\.([^.\\/]+)$/.exec(p) || [])[1]?.toLowerCase() || '';

const SCRIPTS = new Set([...H.DATA.scriptKinds, ...H.DATA.hostSignedKinds]);

// Does this file carry a signature, so that having none says something?
//   image:   it is run or loaded as a program, whatever its name (a running program, a library that rundll32,
//            regsvr32 or a service loads)
//   runners: the programs that start it: Windows calls a plain script unsigned. .vbs, .vbe, .wsf, .wsh and .hta
//            are only ever a Windows script host's, however they are started; .js, .jse and .ps1 count only when a
//            script host or PowerShell is seen to read them
function signable(p, platform, { image = false, runners } = {}) {
  const ext = extensionOf(p);
  // there it is asked whether a package owns the file, which a script has an answer to as well
  if (platform === 'linux') return true;
  if (platform !== 'win32') return image || !H.DATA.signedKinds.neverDarwin.includes(ext);
  // what is run or loaded as a program is one, whatever its name says
  if (image || H.DATA.alwaysHostedKinds.includes(ext)) return true;
  // PowerShell reads .ps1 files; the other script kinds are the Windows script hosts'
  if (H.DATA.hostSignedKinds.includes(ext)) return [...(runners || [])].some((r) => H.DATA.scriptHosts.includes(r) && (ext === 'ps1') === (r === 'powershell' || r === 'pwsh'));
  if (H.DATA.scriptKinds.includes(ext)) return false;
  return H.DATA.signedKinds.win32.includes(ext);
}

// A file a command names besides what it runs: only programs, libraries and scripts are looked at, never data.
function namedKind(p, platform) {
  const ext = extensionOf(p);
  return SCRIPTS.has(ext) || (platform === 'win32' ? H.DATA.signedKinds.win32.includes(ext) : !H.DATA.signedKinds.neverDarwin.includes(ext));
}

// -> { newest, state } | { gone } : only the entry itself is looked at, never followed or opened. `state` tells later
// whether the file at this place is still the same one.
async function lookAt(ctx, file) {
  try {
    const st = await (ctx.fs || nodeFs).promises.lstat(file);
    const state = Object.fromEntries(['size', 'mtimeMs', 'ctimeMs', 'birthtimeMs', 'ino'].filter((k) => Number.isFinite(st[k]) && (k !== 'ino' || st[k] > 0)).map((k) => [k, st[k]]));
    return { newest: Math.max(st.mtimeMs || 0, st.birthtimeMs || 0), state };
  } catch (e) {
    return e && (e.code === 'ENOENT' || e.code === 'ENOTDIR') ? { gone: true } : {};
  }
}

// Does this socket offer something to the network? A UDP row says only that a port is open: one the system handed
// out is a program's own end of a conversation it started, and the discovery ports are used by ordinary programs.
function exposed(port, platform) {
  if (!isPublicBind(port.localAddress)) return false;
  if (port.proto !== 'udp') return port.state === 'Listen';
  const { ephemeralFrom, discoveryPorts } = H.DATA.udpNotServices;
  return port.state === 'Unconn' && port.localPort < (ephemeralFrom[platform] || 49152) && !discoveryPorts.includes(port.localPort);
}

module.exports = { SCRIPTS, libOf, keyOf, extensionOf, signable, namedKind, lookAt, exposed };
