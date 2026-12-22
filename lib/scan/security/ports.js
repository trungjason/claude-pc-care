'use strict';
// Listening ports and connections with their owning process (spec 8.1). Read-only.
//   listPortsDetailed(ctx) -> { items, complete, failed: string[], ownersUnknown }
//   listPorts(ctx)         -> its items
// Port = { proto: 'tcp'|'udp', localAddress, localPort, remoteAddress?, remotePort?, state, pid, ownerUnknown? }
//   state uses the Windows names on every OS (Listen, Established, TimeWait, ...; Unconn for UDP).
//   pid is null when there is no owner (a closing connection) or when the OS hides it: then ownerUnknown is true.
// `complete` is false when a query failed, partly failed (lsof exits 1 with an error), was cut, printed junk or found nothing (a running PC has sockets),
// and on macOS without root, where lsof lists only this user's sockets.
const { runPs, runTool, parseJson, PS_HEADER } = require('../disk/lastused');

const MAX_LIST = 16 << 20;

// Each query reports its own failure: its list stays null.
const PORT_SCRIPT = [
  ...PS_HEADER,
  '$tcp = $null; $udp = $null',
  'try { $tcp = @(Get-NetTCPConnection -ErrorAction Stop | ForEach-Object { [pscustomobject]@{ la = $_.LocalAddress; lp = $_.LocalPort; ra = $_.RemoteAddress; rp = $_.RemotePort; s = [string]$_.State; pid = $_.OwningProcess } }) } catch { }',
  'try { $udp = @(Get-NetUDPEndpoint -ErrorAction Stop | ForEach-Object { [pscustomobject]@{ la = $_.LocalAddress; lp = $_.LocalPort; pid = $_.OwningProcess } }) } catch { }',
  'ConvertTo-Json -InputObject ([pscustomobject]@{ tcp = $tcp; udp = $udp }) -Compress -Depth 4',
].join('\n');

const STATES = Object.fromEntries(['Listen', 'Established', 'TimeWait', 'CloseWait', 'SynSent', 'SynReceived', 'FinWait1', 'FinWait2', 'Closing', 'LastAck', 'Closed', 'Bound', 'Unconn']
  .map((s) => [s.toUpperCase(), s]));
Object.assign(STATES, { ESTAB: 'Established', SYNRECV: 'SynReceived', CLOSE: 'Closed' });

// LISTEN, ESTAB, TIME-WAIT, SYN_SENT -> one spelling
const stateOf = (s) => STATES[String(s).replace(/[-_]/g, '').toUpperCase()] || String(s);

function row({ proto, localAddress, localPort, remoteAddress, remotePort, state, pid, hidden }) {
  return {
    proto,
    localAddress,
    localPort,
    ...(remotePort > 0 ? { remoteAddress, remotePort } : {}),
    state,
    pid: pid > 0 ? pid : null,
    ...(hidden ? { ownerUnknown: true } : {}),
  };
}

const portNumber = (s) => (/^\d+$/.test(s) ? Number(s) : null);

// "127.0.0.1:80", "[::1]:80", ":::80", "[fe80::1]%eth0:546", "*:*" -> { address, port }, else null.
function endpoint(s) {
  const at = String(s).lastIndexOf(':');
  if (at <= 0) return null;
  const port = s.slice(at + 1);
  if (!/^(\d+|\*)$/.test(port)) return null;
  return { address: s.slice(0, at).replace(/[[\]]/g, ''), port: portNumber(port) };
}

const failure = (why) => ({ items: [], failed: [why] });

async function readWin(ctx) {
  const r = await runPs(ctx, PORT_SCRIPT, 60000, { maxOutput: MAX_LIST });
  const j = r.ok ? parseJson(r.out) : { ok: false };
  if (!j.ok || !j.value || typeof j.value !== 'object') return failure(`network query: ${r.why || 'query failed'}`);
  const items = [];
  const failed = [];
  for (const proto of ['tcp', 'udp']) {
    const list = j.value[proto];
    if (!Array.isArray(list)) {
      failed.push(proto);
      continue;
    }
    for (const c of list) {
      if (!c || typeof c.la !== 'string' || !Number.isInteger(c.lp)) {
        failed.push(`${proto}: unreadable rows`);
        continue;
      }
      items.push(row({
        proto, localAddress: c.la, localPort: c.lp, remoteAddress: c.ra, remotePort: c.rp, state: proto === 'udp' ? 'Unconn' : stateOf(c.s), pid: c.pid,
      }));
    }
  }
  // a PC with UDP endpoints has TCP listeners too: an empty list is a failed query
  if (Array.isArray(j.value.tcp) && j.value.tcp.length === 0) failed.push('tcp: nothing returned');
  return { items, failed: [...new Set(failed)] };
}

// Netid State Recv-Q Send-Q Local Peer [users:(("name",pid=1,fd=2),...)]
async function readLinux(ctx) {
  const r = await runTool(ctx, 'ss', ['-tunap'], { maxOutput: MAX_LIST });
  if (!r.ok) return failure(`ss: ${r.why}`);
  const items = [];
  let bad = 0;
  for (const line of r.out.split(/\r?\n/)) {
    if (!line.trim() || line.startsWith('Netid')) continue;
    const m = /^(tcp|udp)\s+(\S+)\s+\d+\s+\d+\s+(\S+)\s+(\S+)(?:\s+(.*))?$/s.exec(line); // `s`: a U+2028 in a process name is not a line end
    const local = m && endpoint(m[3]);
    const peer = m && endpoint(m[4]);
    if (!local || !peer) {
      bad++;
      continue;
    }
    const state = stateOf(m[2]);
    const base = { proto: m[1], localAddress: local.address, localPort: local.port, remoteAddress: peer.address, remotePort: peer.port, state };
    const pids = [...new Set([...String(m[5] || '').matchAll(/pid=(\d+)/g)].map((x) => Number(x[1])))];
    // without root, ss leaves out the owner of other users' sockets; a closing connection has none
    if (pids.length === 0) items.push(row({ ...base, hidden: state !== 'TimeWait' }));
    else for (const pid of pids) items.push(row({ ...base, pid }));
  }
  return { items, failed: bad ? ['ss: unreadable lines'] : [] };
}

// COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME [(STATE)]
async function readDarwin(ctx) {
  // lsof exits 1 when one of the two kinds has nothing to show
  const r = await runTool(ctx, 'lsof', ['-nP', '-iTCP', '-iUDP'], { anyExit: true, maxOutput: MAX_LIST });
  if (!r.ok) return failure(`lsof: ${r.why}`);
  const items = [];
  let bad = 0;
  for (const line of r.out.split(/\r?\n/)) {
    if (!line.trim() || line.startsWith('COMMAND')) continue;
    const m = /^\S+\s+(\d+)\s.*?\sIPv[46]\s.*?\s(TCP|UDP)\s+(\S+)(?:\s+\(([^)]*)\))?\s*$/s.exec(line);
    const [from, to] = m ? m[3].split('->') : [];
    const local = m && endpoint(from);
    if (!local) {
      bad++;
      continue;
    }
    const peer = to ? endpoint(to) : null;
    items.push(row({
      proto: m[2].toLowerCase(), localAddress: local.address, localPort: local.port,
      remoteAddress: peer && peer.address, remotePort: peer && peer.port, state: m[4] ? stateOf(m[4]) : 'Unconn', pid: Number(m[1]),
    }));
  }
  const failed = bad ? ['lsof: unreadable lines'] : [];
  if (r.code !== 0 && r.stderr.trim()) failed.push('lsof: errors reported');
  if (!ctx.isAdmin) failed.push("lsof: without root only this user's sockets are listed");
  return { items, failed };
}

async function listPortsDetailed(ctx) {
  const read = { win32: readWin, darwin: readDarwin, linux: readLinux }[ctx.platform];
  const r = read ? await read(ctx) : failure(`unsupported platform: ${ctx.platform}`);
  if (r.items.length === 0 && r.failed.length === 0) r.failed.push('network query returned nothing');
  return { items: r.items, complete: r.failed.length === 0, failed: r.failed, ownersUnknown: r.items.filter((p) => p.ownerUnknown).length };
}

const listPorts = async (ctx) => (await listPortsDetailed(ctx)).items;

// ---- addresses

// Without brackets, zone and the ::ffff: prefix of a mapped IPv4 address; every spelling of :: as "::".
function bareAddress(address) {
  const a = String(address || '').replace(/[[\]]/g, '').replace(/%.*$/, '').toLowerCase().replace(/^::ffff:(?=\d+\.)/, '');
  return a.includes(':') && /^[0:]+$/.test(a) ? '::' : a;
}

// Bound on all interfaces, so reachable from the network unless a firewall stops it.
const isPublicBind = (address) => ['0.0.0.0', '::', '*'].includes(bareAddress(address));

// Reachable from this machine only.
const isLoopback = (address) => {
  const a = bareAddress(address);
  return a === '::1' || /^127(\.\d+){3}$/.test(a);
};

module.exports = { listPorts, listPortsDetailed, isPublicBind, isLoopback, PORT_SCRIPT };
