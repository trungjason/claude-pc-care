'use strict';
// The record of the startup entries a run switched off, and putting them back. It is a file of the run
// (runs/<id>/switched-off.json), written before each change, so a restore works after a restart, in another session,
// and when pc-care was stopped in the middle.
//   Record = { findingId, at, state, entry: { kind, name, location }, fingerprint, before, error?, restoredAt? }
//     state: 'started' (the change was about to be made, or it is not known whether it was), 'done', 'failed' (it was
//     not made), 'restored'. entry and before hold no command text.
//   restoreRun({ runId, ids, ctx }) -> { restored, renamed, failed, enabled, notes, held }: quarantined items and
//     switched off entries. held: ids of security items, which are only put back when their id is named.
const nodeFs = require('fs');
const path = require('path');
const { runDir, writeAtomic } = require('./runs');
const { restore } = require('./quarantine');
const { KINDS } = require('./autostart');
const { refuse } = require('./actions/_security');

const fileOf = (env, runId) => path.join(runDir(env, runId), 'switched-off.json');

// [] when the run has none; throws when there is a file that cannot be read (it is never overwritten then).
function readRecords(env, runId) {
  let raw;
  try {
    raw = nodeFs.readFileSync(fileOf(env, runId), 'utf8');
  } catch (e) {
    if (e.code === 'ENOENT') return [];
    throw e;
  }
  const list = JSON.parse(raw);
  if (!Array.isArray(list)) throw new Error('switched-off.json is not a list');
  return list;
}

// Adds a record (no `at` given) or changes the one at that place. -> its place
function writeRecord(env, runId, record, at) {
  const list = readRecords(env, runId);
  const place = at === undefined ? list.length : at;
  list[place] = { ...list[place], ...record };
  writeAtomic(fileOf(env, runId), JSON.stringify(list, null, 2));
  return place;
}

const pending = (r) => !!r && (r.state === 'done' || r.state === 'started');

// Switches one entry off. The record is on disk before anything changes; if it cannot be written, nothing does.
async function switchOff(e, fingerprint, { findingId, ctx }) {
  const kind = KINDS[e.kind];
  const before = await kind.before(e, ctx);
  const record = { findingId, at: new Date().toISOString(), state: 'started', entry: { kind: e.kind, name: e.name, location: e.location }, fingerprint, before };
  let at;
  try {
    at = writeRecord(ctx.env, ctx.runId, record);
  } catch (error) {
    throw refuse('E_NO_RECORD', `what is needed to put it back could not be written down, so nothing was changed (${error.code || 'unreadable record'})`);
  }
  try {
    const out = await kind.off(record, ctx);
    writeRecord(ctx.env, ctx.runId, { state: 'done', ...(out.before ? { before: out.before } : {}) }, at);
    return { note: out.note, reenable: { ...record.entry, ...(out.before || before) } };
  } catch (error) {
    const why = { state: error.unsure ? 'started' : 'failed', error: String(error.explain ? error.message : error.code || error.message).slice(0, 500) };
    try {
      writeRecord(ctx.env, ctx.runId, why, at);
    } catch {
      // the record then still says 'started', which a restore looks into
    }
    throw error;
  }
}

async function switchOn(record, live, ctx) {
  const kind = Object.hasOwn(KINDS, record.entry.kind) ? KINDS[record.entry.kind] : null;
  if (!kind || !kind.on) throw refuse('E_NOT_CHECKED', 'the record names no known kind of entry');
  if (!kind.live) return kind.on(record, undefined, ctx);
  const now = live.find(record.entry);
  if (!now) throw refuse('E_GONE', 'the entry is not there any more, or the startup entries could not be read');
  if (now.fingerprint !== record.fingerprint) throw refuse('E_CHANGED', 'the entry runs something else now, so it was not switched on');
  if (now.entry.enabled === true) return { note: 'it was on already' };
  if (now.entry.enabled !== false) throw refuse('E_STATE_UNKNOWN', 'whether it is on or off could not be read');
  return kind.on(record, now.entry, ctx);
}

async function restoreRun({ runId, ids, ctx: given }) {
  const { liveEntries } = require('./actions/disable-autostart');
  const ctx = { ...given, exec: given.exec || require('./exec'), runId };
  const want = Array.isArray(ids) && ids.length > 0 ? new Set(ids.map(String)) : null;
  const moved = restore({ runId, ids, ctx });
  const out = { restored: moved.restored, renamed: moved.renamed, failed: moved.failed, enabled: [], notes: [], held: moved.held || [] };
  let records;
  try {
    records = readRecords(ctx.env, runId);
  } catch {
    out.failed.push({ id: '*', reason: 'the record of switched off startup entries cannot be read' });
    return out;
  }
  const mine = records.map((r, at) => ({ r, at })).filter(({ r }) => pending(r) && (!want || want.has(r.findingId)));
  if (!want) {
    out.held = [...new Set([...out.held, ...mine.map(({ r }) => r.findingId)])];
    return out;
  }
  const known = new Set(mine.map(({ r }) => r.findingId));
  out.failed = out.failed.filter((f) => !(known.has(f.id) && f.reason === 'not in quarantine'));
  const back = new Set(out.restored);

  let live = null;
  for (const { r, at } of mine) {
    const name = `${r.entry.name} (${r.entry.kind})`;
    try {
      // an entry that is a file is back when its file is, under its own name
      const file = r.entry.kind === 'systemd' ? null : r.before.file;
      if (file && out.renamed.some((x) => x.from === file)) throw refuse('E_CHANGED', 'another file has its name now, so its own file was put beside it and it was not switched on');
      if (file && !back.has(file) && !(ctx.fs || nodeFs).existsSync(file)) throw refuse('E_GONE', 'its file could not be put back');
      if (KINDS[r.entry.kind] && KINDS[r.entry.kind].live && !live) live = await liveEntries(ctx);
      const done = await switchOn(r, live, ctx);
      writeRecord(ctx.env, runId, { state: 'restored', restoredAt: new Date().toISOString() }, at);
      out.enabled.push(name);
      if (done.note) out.notes.push(`${name}: ${done.note}`);
    } catch (e) {
      out.failed.push({ id: r.findingId, reason: `${name}: ${e.explain ? e.message : e.code || e.message}` });
    }
  }
  return out;
}

module.exports = { readRecords, pending, switchOff, restoreRun };
