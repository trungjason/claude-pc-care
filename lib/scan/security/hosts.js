'use strict';
// Entries of the hosts file that the system did not put there (spec 8.1). Read-only.
//   hostsEntriesDetailed(ctx) -> { items, complete, failed: string[] }
//   hostsEntries(ctx)         -> its items
// Item = { address, names, line, lineNumber }, or for more than 20 lines pointing names at 0.0.0.0 or
// 127.0.0.1 (ad blocking) one row { address: '0.0.0.0 / 127.0.0.1', names: [], blocked: count }. Lines naming a
// security vendor or a system or browser update host (data/security-hosts.json) are never folded into it.
const os = require('os');
const path = require('path');
const { envGet } = require('../disk/lastused');
const { cleanText } = require('../../text');
const { maskSecrets, readSmall } = require('./common');
const PROTECTED = require('../../../data/security-hosts.json');

const MAX_BLOCK_ROWS = 20;
const LOOPBACK = new Set(['127.0.0.1', '::1', 'fe80::1%lo0']);
const LOCAL = new Set(['localhost', 'localhost.localdomain', 'localhost4', 'localhost4.localdomain4', 'localhost6', 'localhost6.localdomain6', 'ip6-localhost', 'ip6-loopback']);
const FIXED = new Set(['255.255.255.255 broadcasthost', 'fe00::0 ip6-localnet', 'ff00::0 ip6-mcastprefix', 'ff02::1 ip6-allnodes', 'ff02::2 ip6-allrouters', 'ff02::3 ip6-allhosts']);

const guards = (name) => {
  const n = name.toLowerCase().replace(/\.$/, '');
  return PROTECTED.some((d) => n === d || n.endsWith(`.${d}`));
};

function isDefault(address, name, ctx) {
  if (LOOPBACK.has(address) && LOCAL.has(name)) return true;
  if (FIXED.has(`${address} ${name}`)) return true;
  if (ctx.platform === 'linux' && address === '127.0.1.1') {
    const host = String(ctx.hostname || os.hostname()).toLowerCase().split('.')[0];
    return name === host || name.startsWith(`${host}.`);
  }
  return false;
}

function fileOf(ctx) {
  if (ctx.platform !== 'win32') return '/etc/hosts';
  return path.win32.join(envGet(ctx.env, 'SystemRoot') || 'C:\\Windows', 'System32', 'drivers', 'etc', 'hosts');
}

async function hostsEntriesDetailed(ctx) {
  const r = await readSmall(ctx, fileOf(ctx));
  if (r.why) return { items: [], complete: false, failed: [`hosts: ${r.why}`] };
  const items = [];
  const blocking = [];
  String(r.text || '').split('\n').forEach((raw, i) => {
    const [address, ...names] = raw.replace(/#.*$/s, '').trim().split(/\s+/);
    const added = names.filter((n) => !isDefault(address.toLowerCase(), n.toLowerCase(), ctx));
    if (!address || added.length === 0) return;
    const item = { address: cleanText(address), names: added.slice(0, 50).map((n) => cleanText(n)), line: maskSecrets(raw.trim()), lineNumber: i + 1 };
    ((address === '0.0.0.0' || address === '127.0.0.1') && !added.some(guards) ? blocking : items).push(item);
  });
  if (blocking.length > MAX_BLOCK_ROWS) items.push({ address: '0.0.0.0 / 127.0.0.1', names: [], blocked: blocking.length });
  else items.push(...blocking);
  items.sort((a, b) => (a.lineNumber || Infinity) - (b.lineNumber || Infinity));
  return { items, complete: true, failed: [] };
}

const hostsEntries = async (ctx) => (await hostsEntriesDetailed(ctx)).items;

module.exports = { hostsEntries, hostsEntriesDetailed };
