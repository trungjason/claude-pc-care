'use strict';
// The act engine (spec 6.3): runs the approved plan, and nothing else. This is the only code path
// that changes the user's files, so every path is re-checked right before it is touched and every
// item is judged on its own: one failure never stops the others.
const nodeFs = require('fs');
const os = require('os');
const path = require('path');
const { paths } = require('./home');
const { runDir } = require('./runs');
const { pathRefusal } = require('./signature');
const { stripUnsafe } = require('./text');
const { isProtected, normalizeTarget } = require('./protect');
const { volumeRootOf } = require('./volume');
const realExec = require('./exec');
const { openRun, readFindings, readPlan, writePlan, evaluateSelection, noQuarantineTried } = require('./plan');

let dispatch = null;

// action type -> execute(item, ctx), built from lib/actions/<type>.js (files starting with _ are helpers).
function actionTable() {
  if (dispatch) return dispatch;
  const table = Object.create(null);
  const dir = path.join(__dirname, 'actions');
  for (const f of nodeFs.readdirSync(dir)) {
    if (!f.endsWith('.js') || f.startsWith('_')) continue;
    const mod = require(path.join(dir, f));
    if (typeof mod.execute === 'function') table[f.slice(0, -3)] = mod.execute;
  }
  dispatch = table;
  return table;
}

// Error -> the reason shown in the report (ruling R4).
function reasonOf(e) {
  // a refusal that is worded for the user, a command to run by hand included
  if (e && e.explain && typeof e.code === 'string') return `${e.code.replace(/^E_/, '').toLowerCase().replace(/_/g, '-')}: ${e.message}`;
  switch (e && e.code) {
    case 'EBUSY': return 'in-use';
    case 'EPERM':
    case 'EACCES': return 'no-permission';
    case 'ENOENT': return 'gone';
    case 'E_NO_QUARANTINE': return 'no-quarantine';
    default:
      if (e && typeof e.code === 'string') return e.code.toLowerCase();
      return `failed: ${String((e && e.message) || e).slice(0, 200)}`;
  }
}

// These touch no file named in the plan: what they stop or switch off is checked by the actions themselves, right
// before it is done (same process or entry, not the system's own).
const NOT_BY_PATH = new Set(['stop-process', 'disable-autostart']);

// A security finding can name a file on another computer: looking at it would contact that computer, possibly with the
// user's sign-in. Such a path is not touched at all.
const SECURITY = new Set([...NOT_BY_PATH, 'quarantine-file']);
function offLimits(p, item, platform) {
  if (typeof p !== 'string' || !item.action) return false;
  const why = pathRefusal(p, platform);
  return why === 'network' ? SECURITY.has(item.action.type) || item.action.type === 'uninstall' : !!why && SECURITY.has(item.action.type);
}

const sameJson = (a, b) => JSON.stringify(a) === JSON.stringify(b);

// Would approval still produce exactly this item from the finding? The recorded selector is replayed
// through the same rules (action choice, irreversible gating, individuallyPicked), so a hand-edited
// plan can neither widen what approval allowed nor switch to another action.
function matchesFinding(item, finding, byId, noQuarantine) {
  if (!finding || !Array.isArray(item.paths) || !Array.isArray(finding.paths)) return false;
  if (!item.paths.every((p) => finding.paths.includes(p))) return false;
  const ev = evaluateSelection(finding, item.selector, byId, noQuarantine);
  return ev.ok && ev.allowed && sameJson(ev.action, item.action) && item.individuallyPicked === ev.individuallyPicked;
}

function freeBytes(fs, root) {
  try {
    const s = fs.statfsSync(root);
    const n = Number(s.bavail) * Number(s.bsize);
    return Number.isFinite(n) ? n : null;
  } catch {
    return null; // statfsSync is missing or fails on this platform or volume
  }
}

// A tool that cleans up by itself does not say what it freed: the free space on its volume is measured around it.
function measureRoot(item, finding, { platform, home, fs }) {
  const at = item.paths[0] || (finding.evidence && finding.evidence.location) || home;
  try {
    if (item.action.type === 'empty-bin' && item.action.drive) return `${item.action.drive}:\\`;
    return item.action.type === 'native-clean' ? volumeRootOf(normalizeTarget(at, platform), { platform, fs }) : null;
  } catch {
    return null;
  }
}

// Is this still the file the scan recorded? Not recorded counts as no.
function sameFile(fs, p, size, mtimeMs) {
  try {
    const st = fs.lstatSync(p, { bigint: true });
    return st.isFile() && Number(st.size) === size && Number(st.mtimeMs) === mtimeMs;
  } catch {
    return false;
  }
}

function appendJsonl(file, line, ctx) {
  try {
    nodeFs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
    nodeFs.appendFileSync(file, JSON.stringify(line) + '\n', { mode: 0o600 });
  } catch (e) {
    if (ctx.log) ctx.log(`could not write ${file}: ${e.message}`);
  }
}

async function act({ env, sessionId, ctx = {} }) {
  const now = ctx.now || new Date();
  const run = openRun({ env, sessionId, now });
  const plan = readPlan(env, run.id);
  if (!plan) throw new Error('No approved plan for this run: approve one first');
  if (plan.runId !== run.id) throw new Error('The plan belongs to a different run');
  if (plan.executedAt) throw new Error('This plan was already executed: approve a new one first');
  const findings = new Map(readFindings(env, run.id).filter((f) => f && typeof f.id === 'string').map((f) => [f.id, f]));

  const platform = ctx.platform || process.platform;
  const fs = ctx.fs || nodeFs;
  const home = ctx.home || os.homedir();
  // runId/scope/exec travel with ctx to the actions; env is always the caller's, so every file lands in one data dir.
  const actx = { ...ctx, env, platform, home, fs, now, exec: ctx.exec || realExec, runId: run.id, scope: run.scope, skill: run.skill };
  const table = actionTable();
  const noQuarantine = noQuarantineTried(env, run.id); // as it stood before this act records anything

  const logFiles = [path.join(runDir(env, run.id), 'actions.jsonl'), path.join(paths(env).root, 'log.jsonl')];
  const record = (item, outcome, extra) => {
    const line = { at: new Date().toISOString(), runId: run.id, findingId: item.findingId, action: item.action && item.action.type, outcome, ...extra };
    for (const f of logFiles) appendJsonl(f, line, actx);
  };

  // From here the plan counts as executed, so an interrupted run is never silently repeated.
  writePlan(env, run.id, { ...plan, executedAt: new Date().toISOString() });

  const result = { freedBytes: 0, heldBytes: 0, done: [], skipped: [] };
  const skip = (item, reason, extra) => {
    result.skipped.push({ id: item.findingId, reason, ...(reason === 'no-quarantine' && run.skill === 'security-scan' ? { security: true } : {}) });
    record(item, 'skipped', { reason, ...extra });
  };

  for (const item of plan.items) {
    const tried = []; // the plan's paths that reach the action, spelled as the plan has them
    try {
      const finding = findings.get(item.findingId);
      if (!item.action || !matchesFinding(item, finding, findings, noQuarantine)) {
        skip(item, 'plan-mismatch');
        continue;
      }
      const execute = Object.hasOwn(table, item.action.type) ? table[item.action.type] : null;
      if (!execute) {
        skip(item, 'unsupported-action');
        continue;
      }

      // Re-check every path now, not when the plan was approved. Bins are emptied by the OS, not by path.
      const targets = [];
      const dropped = [];
      const byPath = !NOT_BY_PATH.has(item.action.type);
      if (!byPath) targets.push(...item.paths);
      for (const raw of item.action.type === 'empty-bin' || !byPath ? [] : item.paths) {
        const target = normalizeTarget(raw, platform);
        let reason = offLimits(target, item, platform) ? 'not-checked: its path is on another computer or written in an unusual way' : null;
        if (!reason) {
          try {
            fs.lstatSync(target);
          } catch (e) {
            reason = e.code === 'ENOENT' || e.code === 'ENOTDIR' ? 'gone' : reasonOf(e);
          }
        }
        if (!reason) {
          const p = isProtected(target, {
            platform, home, env, scope: run.scope, finding, individuallyPicked: item.individuallyPicked === true, action: item.action.type,
          });
          if (p.protected) reason = p.reason === 'link target outside scope' ? 'link-outside-scope' : `protected: ${p.reason}`;
        }
        // edited since the scan: it may hold something no other copy has
        if (!reason && finding.kind === 'duplicate') {
          const was = ((finding.evidence && finding.evidence.copies) || []).find((c) => c.path === raw);
          if (!was || !sameFile(fs, target, was.size, was.mtimeMs)) reason = 'changed';
        }
        if (reason) dropped.push({ path: target, reason });
        else {
          targets.push(target);
          tried.push(raw);
        }
      }
      if (item.paths.length > 0 && item.action.type !== 'empty-bin' && targets.length === 0) {
        skip(item, dropped[0].reason);
        continue;
      }

      // without the copy that stays the others are not copies of anything
      if (finding.kind === 'duplicate' && !sameFile(fs, finding.evidence.kept, finding.evidence.keptSize, finding.evidence.keptMtimeMs)) {
        skip(item, 'kept-copy-changed');
        continue;
      }

      const root = measureRoot(item, finding, actx);
      const before = root && freeBytes(fs, root);
      const out = await execute({ ...item, paths: targets }, { ...actx, finding });
      let freed = Number.isFinite(out && out.freedBytes) ? out.freedBytes : 0;
      if (out && out.measure) {
        const after = root && freeBytes(fs, root);
        const gain = Number.isFinite(before) && Number.isFinite(after) ? after - before : 0;
        if (gain > 0) freed += gain;
        else result.unmeasured = [...(result.unmeasured || []), item.findingId];
      }
      const held = Number.isFinite(out && out.heldBytes) ? out.heldBytes : 0;
      const notes = [];
      if (out && out.note) notes.push(out.note);
      if (dropped.length > 0) notes.push(`${dropped.length} of ${item.paths.length} paths not touched (${dropped[0].reason})`);
      result.freedBytes += freed;
      result.heldBytes += held;
      result.done.push(item.findingId);
      record(item, 'done', {
        freedBytes: freed, heldBytes: held, ...(item.action.kind ? { kind: item.action.kind } : {}), ...(out && out.partial ? { partial: true } : {}), ...(out && out.unconfirmed ? { unconfirmed: true } : {}),
        ...(notes.length ? { note: notes.join('; ') } : {}), ...(out && out.reenable ? { reenable: out.reenable } : {}),
      });
      if (finding.skill === 'security-scan' || item.action.type === 'uninstall') {
        if (out && out.note) result.notes = [...(result.notes || []), { id: item.findingId, note: out.note }];
      }
      // A path that was refused or failed is never hidden behind its item's success: it is reported too.
      for (const d of dropped) skip(item, `partial: ${stripUnsafe(d.path)}: ${d.reason}`);
      for (const f of (out && out.failed) || []) {
        skip(item, `partial: ${stripUnsafe(f.path)}: ${reasonOf(f.error)}${f.count > 1 ? ` (+${f.count - 1} more)` : ''}`);
      }
    } catch (e) {
      const reason = reasonOf(e);
      // the record that unlocks <id>@delete-permanent names exactly what was tried
      skip(item, reason, reason === 'no-quarantine' ? { paths: tried } : {});
    }
  }

  return result;
}

module.exports = { act, reasonOf };
