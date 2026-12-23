'use strict';
// The record of the startup entries a run switched off, and putting them back. It is a file of the run
// (runs/<id>/switched-off.json), written before each change, so a restore works after a restart, in another session,
// and when pc-care was stopped in the middle.
//   Record = { findingId, at, state, entry: { kind, name, location }, fingerprint, before, error?, restoredAt? }
//     state: 'started' (the change was about to be made, or it is not known whether it was), 'done', 'failed' (it was
//     not made), 'restored'. entry and before hold no command text. asideAt: where a restore put the file of the
//     entry when another file had taken its name.
//   restoreRun({ runId, ids, ctx }) -> { restored, renamed, failed, enabled, notes, held }: quarantined items and
//     switched off entries. held: ids of security items, which are only put back when their id is named.
const nodeFs = require('fs');
const path = require('path');
const { runDir, writeAtomic } = require('./runs');
const { restore } = require('./quarantine');
const { KINDS, hashOf } = require('./autostart');
const { pathRefusal } = require('./signature');
const { showText, showPath } = require('./text');
const { refuse, yourself, AS_ADMIN } = require('./actions/_security');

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

const pending = (r) => r.state === 'done' || r.state === 'started';

const isText = (...values) => values.every((v) => typeof v === 'string' && v);
const sound = (r) => !!r && typeof r === 'object' && isText(r.findingId, r.state, r.fingerprint) && !!r.entry && isText(r.entry.kind, r.entry.name, r.entry.location)
  && Object.hasOwn(KINDS, r.entry.kind) && !!KINDS[r.entry.kind].on && !!r.before && typeof r.before === 'object';

// -> { open: [{ r, at }], damaged: [{ at, id }] }: what can still be put back, and records that cannot be used.
function openRecords(env, runId) {
  const all = readRecords(env, runId).map((r, at) => ({ r, at }));
  return {
    open: all.filter(({ r }) => sound(r) && pending(r)),
    damaged: all.filter(({ r }) => !sound(r)).map(({ r, at }) => ({ at, id: r && isText(r.findingId) ? r.findingId : null })),
  };
}

const shownName = (entry) => `${showText(entry.name, 150)} (${showText(entry.kind, 40)})`;

// Switches one entry off -> { record, at, note, recorded }. The record is on disk before anything changes; if it cannot
// be written, nothing does. `recorded` false: only the note that it is done could not be added.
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
  // the record then still says 'started', which a restore takes as a change that may have been made
  const note = (change) => {
    try {
      writeRecord(ctx.env, ctx.runId, change, at);
      return true;
    } catch {
      return false;
    }
  };
  let out;
  try {
    out = await kind.off(record, ctx);
  } catch (error) {
    note({ state: error.unsure ? 'started' : 'failed', error: String(error.explain ? error.message : error.code || error.message).slice(0, 500) });
    throw error;
  }
  return { record, at, note: out.note, recorded: note({ state: 'done' }) };
}

// Reads back what came of it -> { off: true | null, note? }; throws when the entry is still on.
async function confirmOff({ record, at }, entry, live, ctx) {
  const kind = KINDS[entry.kind];
  let r;
  try {
    r = await kind.confirm(record, live, ctx);
  } catch {
    r = { off: null };
  }
  if (r.off !== false) return r;
  const error = refuse('E_STILL_ON', 'it is still on after the change');
  try {
    const command = kind.byHand(entry);
    if (command) error.message = yourself(r.still || 'it is still on, though Windows reported no error', command, entry.kind === 'systemd' ? undefined : AS_ADMIN);
  } catch {
    // a name that cannot be shown in a command
  }
  try {
    writeRecord(ctx.env, ctx.runId, { state: 'started', error: 'still on after the change' }, at);
  } catch {
    // 'done' leads a restore the same way
  }
  throw error;
}

async function switchOn(record, live, ctx) {
  const kind = KINDS[record.entry.kind];
  if (!kind.live) return kind.on(record, undefined, ctx);
  const now = live.find(record.entry);
  if (!now) throw refuse('E_GONE', 'the entry is not there any more, or the startup entries could not be read');
  if (now.fingerprint !== record.fingerprint) throw refuse('E_CHANGED', 'the entry runs something else now, so it was not switched on');
  if (now.entry.enabled === true) return { note: 'it was on already' };
  if (now.entry.enabled !== false) throw refuse('E_STATE_UNKNOWN', 'whether it is on or off could not be read');
  return kind.on(record, now.entry, ctx);
}

// An entry that is a file is switched on only when that very file is back: the one that was moved away, by its hash,
// or, where none was taken, the one this restore put there.
function checkFile(r, at, moved, ctx, runId) {
  const { fileOf } = KINDS[r.entry.kind];
  if (!fileOf) return;
  const file = fileOf(r.entry);
  if (r.before.file !== file) throw refuse('E_CHANGED', 'its record names another file than its entry, so it was not used');
  if (pathRefusal(file, ctx.platform)) throw refuse('E_NOT_CHECKED', 'its file is on another computer or written in an unusual way');
  const beside = moved.renamed.find((x) => x.from === file);
  if (beside) {
    try {
      writeRecord(ctx.env, runId, { asideAt: beside.to }, at);
    } catch {
      // only a later restore then cannot say where it is
    }
  }
  const asideAt = beside ? beside.to : r.asideAt;
  const back = isText(r.before.sha256) ? hashOf(file, ctx) === r.before.sha256 : moved.restored.includes(file);
  if (back) return;
  const where = isText(asideAt) ? `its own file was put at ${showPath(asideAt)}` : 'its own file is not in quarantine any more';
  throw refuse('E_CHANGED', `another file has its place, or none, so it was not switched on; ${where}`);
}

async function restoreRun({ runId, ids, ctx: given }) {
  const { liveEntries } = require('./actions/disable-autostart');
  const ctx = { ...given, exec: given.exec || require('./exec'), runId };
  const want = Array.isArray(ids) && ids.length > 0 ? new Set(ids.map(String)) : null;
  const moved = restore({ runId, ids, ctx });
  const out = { restored: moved.restored, renamed: moved.renamed, failed: moved.failed, enabled: [], notes: [], held: moved.held || [] };
  let records;
  try {
    records = openRecords(ctx.env, runId);
  } catch {
    out.failed.push({ id: '*', reason: 'the record of switched off startup entries cannot be read' });
    return out;
  }
  const mine = records.open.filter(({ r }) => !want || want.has(r.findingId));
  const known = new Set(mine.map(({ r }) => r.findingId));
  out.failed = out.failed.filter((f) => !(known.has(f.id) && f.reason === 'not in quarantine'));
  for (const { at, id } of records.damaged) {
    if (!want || id === null || want.has(id)) out.failed.push({ id: id || '*', reason: `record ${at + 1} of the switched off startup entries is damaged, so what it stands for was not put back` });
  }
  if (!want) {
    out.held = [...new Set([...out.held, ...known])];
    return out;
  }

  let live = null;
  for (const { r, at } of mine) {
    const name = shownName(r.entry);
    try {
      checkFile(r, at, moved, ctx, runId);
      if (KINDS[r.entry.kind].live && !live) live = await liveEntries(ctx);
      const done = await switchOn(r, live, ctx);
      out.enabled.push(name);
      if (done.note) out.notes.push(`${name}: ${done.note}`);
      try {
        writeRecord(ctx.env, runId, { state: 'restored', restoredAt: new Date().toISOString() }, at);
      } catch {
        out.notes.push(`${name}: its record could not be completed, so it is still listed as switched off`);
      }
    } catch (e) {
      out.failed.push({ id: r.findingId, reason: `${name}: ${e.explain ? e.message : e.code || e.message}` });
    }
  }
  return out;
}

module.exports = { readRecords, openRecords, shownName, switchOff, confirmOff, restoreRun };
