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

// Is this a kind of file that carries a signature, so that having none says something?
function signable(p, platform) {
  if (platform === 'win32') return H.DATA.signedKinds.win32.includes(extensionOf(p));
  return !H.DATA.signedKinds.neverDarwin.includes(extensionOf(p));
}

// -> { times } | { gone } : only the entry itself is looked at, never followed or opened.
async function lookAt(ctx, file) {
  try {
    const st = await (ctx.fs || nodeFs).promises.lstat(file);
    return { newest: Math.max(st.mtimeMs || 0, st.birthtimeMs || 0) };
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

module.exports = { libOf, keyOf, extensionOf, signable, lookAt, exposed };
