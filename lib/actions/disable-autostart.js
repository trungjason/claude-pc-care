'use strict';
// disable-autostart: switch startup entries off so that they can be put back exactly as they were (lib/reenable.js).
// Every entry is listed again first: it must still be there, run the same command and be on, with a state that is
// fully known, and must not be the system's own.
const nodeFs = require('fs');
const { listPersistenceDetailed, fingerprintOf } = require('../scan/security/persistence');
const { canDisable } = require('../scan/security/actions');
const { hostsOthers } = require('../scan/security/command');
const { signatureOfDetailed } = require('../signature');
const H = require('../scan/security/heuristics');
const { KINDS } = require('../autostart');
const { switchOff } = require('../reenable');
const { refuse } = require('./_security');

const keyOf = (e) => JSON.stringify([e.kind, e.location, e.name]);

// The startup entries as they are now. WMI subscriptions are left out: none can be switched off here.
async function liveEntries(ctx) {
  const { items } = await listPersistenceDetailed({ ...ctx, isAdmin: false });
  const byKey = new Map();
  for (const e of items) byKey.set(keyOf(e), [...(byKey.get(keyOf(e)) || []), e]);
  return {
    // -> { entry, rows, fingerprint }: a task has a row for each of its actions, all with one fingerprint
    find(e) {
      const rows = byKey.get(keyOf(e));
      return rows && { entry: rows[0], rows, fingerprint: fingerprintOf(rows[0]) };
    },
  };
}

// The files that decide whose entry it is: its program and what that loads. Of a system program that only runs what
// it is given, also the files its command names.
function filesOf(rows, ctx) {
  const all = rows.flatMap((e) => {
    const hosting = !e.path || (H.isSystemPath(e.path, ctx) && hostsOthers(e.path, ctx.platform));
    return [e.path, e.target, ...(hosting ? e.mentions || [] : [])];
  });
  return [...new Set(all.filter((p) => typeof p === 'string' && p && !H.isSystemPath(p, ctx)))];
}

// Throws when all that the entry runs is part of the system. An encoded or downloading command is judged by what it
// says, not by the system's shell that runs it.
async function refuseSystem(rows, ctx) {
  if (rows.some((e) => e.suspect)) return;
  const files = filesOf(rows, ctx);
  if (files.length === 0) throw refuse('E_SYSTEM_ENTRY', 'all it is known to run belongs to the system');
  const there = files.filter((p) => {
    try {
      (ctx.fs || nodeFs).lstatSync(p);
      return true;
    } catch {
      return false; // nothing signed there; the entry can still be switched off
    }
  });
  if (there.length === 0) return;
  const signed = await signatureOfDetailed(there, ctx);
  if (there.length === files.length && files.every((p) => H.isOsVendor(signed.map.get(p)))) throw refuse('E_SYSTEM_ENTRY', 'what it runs is signed by the maker of the system');
  if (!signed.complete) throw refuse('E_NOT_CHECKED', 'who signed its program could not be checked just now; try again');
}

async function disable(approved, live, item, ctx) {
  const now = live.find(approved);
  if (!now) throw refuse('E_GONE', 'the entry is not there any more, or the startup entries could not be read');
  if (typeof approved.fingerprint !== 'string' || approved.fingerprint !== now.fingerprint) {
    throw refuse('E_CHANGED', 'it runs something else than when it was scanned; scan again');
  }
  const { entry, rows } = now;
  if (entry.enabled === false) throw refuse('E_ALREADY_OFF', 'it is switched off already');
  if (entry.enabled !== true || (ctx.platform !== 'linux' && entry.reenable.stateKnown !== true)) {
    throw refuse('E_STATE_UNKNOWN', 'its present state could not be read, so it could not be put back exactly as it is');
  }
  if (!canDisable(entry) || !Object.hasOwn(KINDS, entry.kind)) throw refuse('E_UNSUPPORTED', 'pc-care cannot switch off this kind of entry');
  await refuseSystem(rows, ctx);
  await KINDS[entry.kind].blocked(entry, ctx);
  return switchOff(entry, now.fingerprint, { findingId: item.findingId, ctx });
}

async function execute(item, ctx) {
  const entries = Array.isArray(item.action.entries) ? item.action.entries : [];
  if (entries.length === 0) throw refuse('E_NOT_CHECKED', 'the approved action names no entry');
  const live = await liveEntries(ctx);
  const failed = [];
  const notes = [];
  const reenable = [];
  for (const e of entries) {
    const name = `${e.name} (${e.kind})`;
    try {
      const r = await disable(e, live, item, ctx);
      reenable.push(r.reenable);
      notes.push(`switched off ${name}${r.note ? `: ${r.note}` : ''}`);
    } catch (error) {
      failed.push({ path: name, error });
    }
  }
  if (reenable.length === 0) throw failed[0].error;
  notes.push(`to put it back: restore ${ctx.runId} ${item.findingId}`);
  return { freedBytes: 0, heldBytes: 0, note: notes.join('; '), reenable, ...(failed.length ? { failed } : {}) };
}

module.exports = { execute, liveEntries };
