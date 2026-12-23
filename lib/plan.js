'use strict';
// Plan approval (spec 6.3): turns the user's picks into runs/<id>/plan.json. `pc-care act` runs
// nothing that is not in that file, and only this module writes it.
const fs = require('fs');
const path = require('path');
const { activeRun, runDir, writeAtomic } = require('./runs');
const { TIERS, SEVERITIES, isIrreversible, mustBeNamed } = require('./findings');
const { formatBytes } = require('./report');
const { showText, showPath, namesFile, holdsHidden, tidy } = require('./text');
const { maskList, shownLine, MAX_LINE } = require('./mask');
const { inMemory } = require('./volume');

const NO_RUN = 'No open pc-care run for this session';

const planFile = (env, runId) => path.join(runDir(env, runId), 'plan.json');

function readJson(file, what) {
  let raw;
  try {
    raw = fs.readFileSync(file, 'utf8');
  } catch (e) {
    if (e.code === 'ENOENT') return null;
    throw new Error(`cannot read ${what}: ${e.code || e.message}`);
  }
  try {
    return JSON.parse(raw);
  } catch {
    throw new Error(`${what} is not valid JSON`);
  }
}

// The run's findings.json as a list; throws when it is missing (nothing was scanned).
function readFindings(env, runId) {
  const doc = readJson(path.join(runDir(env, runId), 'findings.json'), 'findings.json');
  if (!doc) throw new Error('No findings for this run: scan first');
  const list = Array.isArray(doc) ? doc : doc.findings;
  if (!Array.isArray(list)) throw new Error('findings.json has no findings list');
  return list;
}

function readPlan(env, runId) {
  return readJson(planFile(env, runId), 'plan.json');
}

function writePlan(env, runId, plan) {
  writeAtomic(planFile(env, runId), JSON.stringify(plan, null, 2));
}

function openRun({ env, sessionId, now }) {
  const run = activeRun({ env, sessionId, now });
  if (!run) throw new Error(NO_RUN);
  return run;
}

// Selector -> { kind: 'tier'|'severity'|'id', value }. Throws on anything else.
function parseSelector(s) {
  if (typeof s !== 'string' || !s.trim()) throw new Error('selectors must be non-empty strings');
  const m = /^(tier|severity):(.*)$/.exec(s);
  if (!m) return { kind: 'id', value: s };
  if (m[1] === 'tier') {
    if (m[2] === 'handsoff') throw new Error('handsoff findings are shown for information only and are never acted on');
    if (!TIERS.includes(m[2])) throw new Error(`unknown tier: ${m[2]} (use ${TIERS.filter((t) => t !== 'handsoff').join(', ')})`);
  } else if (!SEVERITIES.includes(m[2])) {
    throw new Error(`unknown severity: ${m[2]} (use ${SEVERITIES.join(', ')})`);
  }
  return { kind: m[1], value: m[2] };
}

const actionable = (f) => !!f && f.tier !== 'handsoff' && f.kind !== 'suspicious-hint' && Array.isArray(f.actions) && f.actions.length > 0;

// Which selector string named finding f, if it did: "<id>" or "<id>@<action type>".
function namedBy(sel, f, byId) {
  if (typeof sel !== 'string' || byId.has(sel)) return null;
  const at = sel.lastIndexOf('@');
  return at > 0 && sel.slice(0, at) === f.id ? sel.slice(at + 1) : null;
}

// Finding id -> the paths act tried, for findings whose latest result in the run's own actions.jsonl (written
// by act) is a `no-quarantine` skip. Only for these may a finding that is normally quarantined be deleted for
// good (spec 6.3), and only while it holds that same set of paths: a rescan can add paths under the same id.
function noQuarantineTried(env, runId) {
  let raw;
  try {
    raw = fs.readFileSync(path.join(runDir(env, runId), 'actions.jsonl'), 'utf8');
  } catch {
    return new Map(); // nothing acted yet, or unreadable: offer nothing
  }
  const latest = new Map();
  for (const text of raw.split('\n')) {
    try {
      const line = JSON.parse(text);
      if (line.runId !== runId) continue;
      const skipped = line.outcome === 'skipped' && line.reason === 'no-quarantine';
      latest.set(line.findingId, skipped && Array.isArray(line.paths) ? line.paths : []);
    } catch {
      // an empty or half-written line says nothing
    }
  }
  return new Map([...latest].filter(([, tried]) => tried.length > 0));
}

function samePathSet(a, b) {
  if (!Array.isArray(a) || !Array.isArray(b)) return false;
  const x = new Set(a);
  const y = new Set(b);
  return x.size === y.size && [...x].every((p) => y.has(p));
}

// What a selector string means for finding f. Used by approval, and again by act on the recorded
// selector, so a plan can only hold what approval would have produced.
//   { ok: false, error }                       the selector cannot have produced an item for f
//   { ok: true, action, individuallyPicked, allowed, reason }
// allowed is false when the action is irreversible and the selector is not one that may include it.
function evaluateSelection(f, selector, byId, noQuarantine = new Map()) {
  if (!actionable(f)) return { ok: false, error: 'finding is not actionable' };
  if (typeof selector !== 'string') return { ok: false, error: 'no selector' };
  let action = f.actions[0];
  let named = false;
  let viaRollup = false;
  let safeTier = false;
  const tierSel = /^(tier|severity):(.*)$/.exec(selector);
  if (tierSel) {
    if ((tierSel[1] === 'tier' ? f.tier : f.severity) !== tierSel[2]) return { ok: false, error: 'selector does not match the finding' };
    safeTier = selector === 'tier:safe' && f.tier === 'safe';
  } else if (selector === f.id) {
    named = true;
  } else if (byId.has(selector)) {
    const r = byId.get(selector);
    if (!(r.kind === 'rollup' && Array.isArray(r.members) && r.members.includes(f.id))) return { ok: false, error: 'selector does not name this finding' };
    if (mustBeNamed(f)) return { ok: false, error: `finding ${f.id} must be named by its own id` };
    viaRollup = true;
  } else {
    const type = namedBy(selector, f, byId);
    if (type === null) return { ok: false, error: 'selector does not name this finding' };
    if (type === 'delete-permanent' && f.actions[0].type === 'quarantine') {
      if (!samePathSet(noQuarantine.get(f.id), f.paths)) {
        return { ok: false, error: `${f.id}@delete-permanent is only offered after act skipped that item with no-quarantine in this run, with the same paths as it has now: approve ${f.id} and run act first` };
      }
      action = { type: 'delete-permanent', reversible: false };
    } else {
      action = f.actions.find((a) => a && a.type === type);
    }
    if (!action) return { ok: false, error: `finding ${f.id} has no ${type} action` };
    named = true;
  }
  let allowed = true;
  let reason;
  if (action.type === 'empty-bin' && !named) {
    allowed = false;
    reason = 'emptying a bin needs its id named';
  } else if (f.skill === 'security-scan' && !named) {
    // one finding, one decision: a severity or tier pick never takes what a security scan offers
    allowed = false;
    reason = 'security actions are approved one at a time, name its id';
  } else if (f.needsOwnId && !named) {
    allowed = false;
    reason = 'a tier pick does not reach its folder, name its id to include it';
  } else if (isIrreversible(action) && !(named || viaRollup || safeTier)) {
    allowed = false;
    reason = 'irreversible, name its id to include it';
  }
  return { ok: true, action, individuallyPicked: named, allowed, reason };
}

// Returns { plan, leftOut }. leftOut lists findings a tier/severity selector matched but could not
// take because their action is irreversible and needs its id named.
function approvePlanDetailed({ env, sessionId, selectors, now }) {
  const run = openRun({ env, sessionId, now });
  if (!Array.isArray(selectors) || selectors.length === 0) throw new Error('give at least one finding id, <id>@<action>, tier:<tier> or severity:<sev>');
  const parsed = [...new Set(selectors)].map(parseSelector);
  const findings = readFindings(env, run.id);
  const byId = new Map(findings.filter((f) => f && typeof f.id === 'string').map((f) => [f.id, f]));

  const noQuarantine = noQuarantineTried(env, run.id);

  // findingId -> selector strings that picked it, in order
  const picks = new Map();
  const pick = (f, sel) => {
    if (!picks.has(f.id)) picks.set(f.id, []);
    picks.get(f.id).push(sel);
  };
  const members = (r, sel) => {
    for (const id of r.members || []) {
      const m = byId.get(id);
      if (!m) throw new Error(`roll-up ${r.id} lists member ${id}, which is not in this run's findings`);
      if (m.tier === 'handsoff') throw new Error(`finding ${id} is hands off and is never acted on`);
      pick(m, sel);
    }
  };

  for (const s of parsed) {
    if (s.kind === 'id') {
      let f = byId.get(s.value);
      if (!f) {
        const at = s.value.lastIndexOf('@');
        f = at > 0 ? byId.get(s.value.slice(0, at)) : undefined;
        if (!f) throw new Error(`unknown finding id: ${s.value}`);
        if (f.kind === 'rollup') throw new Error(`roll-up ${f.id} cannot take an @action`);
      }
      if (f.tier === 'handsoff') throw new Error(`finding ${f.id} is hands off and is never acted on`);
      if (!Array.isArray(f.actions) || f.actions.length === 0) throw new Error(`finding ${f.id} has no action to take`);
      if (f.kind === 'rollup') {
        // checked here as well as in rollUp: findings.json may hold a roll-up that should not exist
        const own = (f.members || []).filter((id) => byId.has(id) && mustBeNamed(byId.get(id)));
        if (own.length > 0) throw new Error(`roll-up ${f.id} cannot be approved as one: name the items themselves: ${own.join(', ')}`);
        members(f, f.id);
      } else {
        const ev = evaluateSelection(f, s.value, byId, noQuarantine);
        if (!ev.ok) throw new Error(ev.error);
        pick(f, s.value);
      }
      continue;
    }
    for (const f of findings) {
      if (!actionable(f) || (s.kind === 'tier' ? f.tier !== s.value : f.severity !== s.value)) continue;
      const sel = `${s.kind}:${s.value}`;
      if (f.kind === 'rollup') members(f, sel);
      else pick(f, sel);
    }
  }

  // The strongest selector wins: naming the id, then naming its roll-up, then tier:safe, then any other.
  const rank = (ev, sel) => (ev.individuallyPicked ? 3 : byId.has(sel) ? 2 : sel === 'tier:safe' ? 1 : 0);
  const items = [];
  const leftOut = [];
  for (const f of findings) {
    const sels = f && picks.get(f.id);
    if (!sels) continue;
    if (!actionable(f)) continue; // a roll-up member without an action
    const named = [...new Set(sels.filter((x) => x === f.id || namedBy(x, f, byId) !== null))];
    if (named.length > 1) throw new Error(`conflicting selectors for ${f.id}: ${named.join(', ')}`);
    let best = null;
    for (const sel of sels) {
      const ev = evaluateSelection(f, sel, byId, noQuarantine);
      if (ev.ok && (!best || rank(ev, sel) > rank(best.ev, best.sel))) best = { ev, sel };
    }
    if (!best) continue;
    if (!best.ev.allowed) {
      leftOut.push({ findingId: f.id, title: f.title, reason: best.ev.reason });
      continue;
    }
    items.push({
      findingId: f.id,
      title: f.title,
      action: JSON.parse(JSON.stringify(best.ev.action)),
      paths: [...f.paths],
      sizeBytes: f.sizeBytes,
      individuallyPicked: best.ev.individuallyPicked,
      selector: best.sel,
    });
  }
  if (items.length === 0) {
    const why = leftOut.map((l) => `${l.findingId} (${l.reason})`).join(', ');
    throw new Error(`Nothing to approve${why ? `; left out: ${why}` : ''}`);
  }
  const plan = { runId: run.id, approvedAt: now.toISOString(), items };
  writePlan(env, run.id, plan);
  return { plan, leftOut };
}

const approvePlan = (o) => approvePlanDetailed(o).plan;

// The run's plan, or null when none was approved. Requires an open run for the session.
function loadPlan({ env, sessionId, now }) {
  const run = openRun({ env, sessionId, now });
  return readPlan(env, run.id);
}

const MAX_FILES = 10;

// The files a command runs or names that its text does not show whole, whether masked, filled in or behind a cut.
// `unlisted`: how many more there are, or those files themselves, to be counted. `started`: what the command starts;
// all of it is named, before anything else.
function filesBeside(text, started, files, unlisted = 0) {
  const unseen = (list) => [...new Set(list.filter((f) => typeof f === 'string' && f).map(tidy))].filter((f) => !namesFile(text, f));
  const first = unseen(started);
  const rest = unseen(files).filter((f) => !first.includes(f));
  const all = [...first, ...rest];
  const room = Math.max(0, MAX_FILES - first.length);
  const others = Array.isArray(unlisted) ? unseen(unlisted).filter((f) => !all.includes(f)).length : Number(unlisted) || 0;
  const more = Math.max(0, rest.length - room) + others;
  if (all.length === 0) return more ? `; it names ${more} more file${more === 1 ? '' : 's'}` : '';
  return `; it runs or names ${[...first, ...rest.slice(0, room)].map(showPath).join(', ')}${more ? ` and ${more} more` : ''}`;
}

// what is known about started programs beside the ones that are named
const startNotes = ({ startedMore: n, startedVariable, startedUnread }) => [
  n && `it starts ${n} more program${n === 1 ? '' : 's'} that ${n === 1 ? 'is' : 'are'} not named here`,
  startedVariable && 'it starts a program named by a variable',
  startedUnread && 'its command is too long or too nested to be read whole: it may start other programs too',
].filter(Boolean);

// The arguments of an uninstaller, masked. A stand-in for the program's name, so that a long one takes no room.
const PROGRAM = 'u.exe';
function startsText({ command, argLine }) {
  const [exe, ...args] = command.map(String);
  if (args.length === 0) return showPath(exe);
  // the paths masking hides, and which of them is the script, as the scan reads a command
  const { winParts } = require('./scan/security/command');
  const run = winParts(exe, typeof argLine === 'string' ? argLine : args.join(' '), {});
  const m = maskList([PROGRAM, ...args], { program: exe });
  const { text, files, started: all, unnamed, variable, unread, beyond } = shownLine(m, PROGRAM.length + 1 + 200);
  const started = all.filter((f) => f !== exe);
  const rest = text.slice(PROGRAM.length);
  const notes = startNotes({ startedMore: unnamed + Math.max(0, started.length - MAX_FILES), startedVariable: variable, startedUnread: unread });
  return `${showPath(exe)}${rest}${filesBeside(rest, [run.target, ...started.slice(0, MAX_FILES)], [...files.filter((f) => f !== exe && !started.includes(f)), ...(run.mentions || [])], [...(run.further || []), ...beyond])}${notes.map((x) => `; ${x}`).join('')}`;
}

// What of something shown holds characters that cannot be seen and are left out: { label: text or true }.
function hidden(parts) {
  const which = Object.entries(parts).filter(([, v]) => v === true || [].concat(v).some((x) => typeof x === 'string' && holdsHidden(x))).map(([label]) => label);
  if (which.length === 0) return '';
  const list = which.length > 1 ? `${which.slice(0, -1).join(', ')} and ${which[which.length - 1]}` : which[0];
  return `; its ${list} ${which.length > 1 ? 'hold' : 'holds'} hidden characters`;
}

const MAX_ALSO = 10;

// What one action of a startup entry runs. Text and names are already masked and cut when they were read; the file
// that is started comes before the ones that are only named.
function runs(e, verb) {
  const text = showText(e.command, MAX_LINE);
  return text ? `${verb}: ${text}${filesBeside(text, [e.path, e.target, ...(e.started || [])], [...(e.mentions || []), ...(e.behind || [])], e.unlisted)}` : '';
}

// A startup entry that is switched off, with everything it runs: a task can have several actions, and all of them stop.
function entryLines(e) {
  const main = runs(e, 'which runs');
  const lines = [`      disable autostart ${showText(e.name, 150)} (${showText(e.kind, 40)} in ${showPath(e.location)}${hidden({
    'real name': e.name, place: e.location, path: [e.path, e.target], command: e.hiddenCommand === true })})${main ? `, ${main}` : ''}`];
  lines.push(...startNotes(e).map((x) => `        ${x}`));
  const also = e.also || [];
  for (const a of also.slice(0, MAX_ALSO)) {
    lines.push(`        ${runs(a, 'also runs') || 'also runs something that is not a command'}${hidden({ path: [a.path, a.target], command: a.hiddenCommand === true })}`);
    lines.push(...startNotes(a).map((x) => `          ${x}`));
  }
  if (also.length > MAX_ALSO) lines.push(`        and ${also.length - MAX_ALSO} more actions`);
  if (e.windowsActions) lines.push(`        and ${e.windowsActions} more action${e.windowsActions === 1 ? '' : 's'} that run${e.windowsActions === 1 ? 's' : ''} a part of Windows`);
  return lines;
}

const fileName = (p) => showPath(String(p || '').split(/[\\/]/).pop());

// What the title does not say, as it names only the file: the processes that are stopped, the startup entries an
// action switches off, each by name and place, and the installed program an uninstall removes.
function reached(action) {
  if (action.type === 'stop-process') {
    const byName = new Map(); // a script's processes are those of the hosts that run it
    for (const p of action.processes || []) {
      const name = fileName(p.path || action.path);
      byName.set(name, [...(byName.get(name) || []), p.pid]);
    }
    const what = `${action.scriptHost ? `, the script host running ${showPath(action.path)}` : ''}${hidden({ path: action.path })}`;
    return [...byName].map(([name, pids]) => `      stop process ${name} (pid ${pids.join(', ')})${what}; one that does not close within 5 seconds is ended by force, and unsaved work in it is lost`);
  }
  if (action.type === 'uninstall' && action.name) {
    const starts = ['exe', 'msi'].includes(action.kind) && Array.isArray(action.command) && action.command.length ? ` (starts ${startsText(action)})${hidden({ 'real name': action.name, command: action.command })}` : hidden({ 'real name': action.name });
    return [`      uninstall ${showText(action.name, 150)}${starts}`];
  }
  if (action.type === 'quarantine-file') return [`      move to quarantine ${showPath(action.path)}${hidden({ path: action.path })}; if it is running, stop it first: it keeps running from there`];
  if (action.type !== 'disable-autostart') return [];
  return (action.entries || []).flatMap(entryLines);
}

// Quarantine is on the same file system as the item. On one that is kept in memory (/tmp on many Linux systems) it does
// not outlast a restart. `on` is { platform, fs }, for tests.
const lostAtRestart = (item, on) => /^quarantine/.test(item.action.type) && (item.paths || []).some((p) => inMemory(p, on));

function summarizePlan(plan, on) {
  const items = (plan && plan.items) || [];
  if (items.length === 0) return 'Plan is empty';
  const lines = [];
  for (const [heading, irreversible] of [['Reversible', false], ['Irreversible', true]]) {
    const group = items.filter((i) => isIrreversible(i.action) === irreversible);
    if (group.length === 0) continue;
    lines.push(heading);
    for (const i of group) lines.push(`  ${i.action.type} ${formatBytes(i.sizeBytes)} ${i.title}`, ...reached(i.action), ...(lostAtRestart(i, on) ? ['      its place is held in memory, and quarantine is on the same one: a restart of the PC loses it, and it cannot be put back then'] : []));
  }
  const total = items.reduce((s, i) => s + (Number(i.sizeBytes) || 0), 0);
  lines.push(`Total: ${formatBytes(total)} in ${items.length} item${items.length === 1 ? '' : 's'}`);
  return lines.join('\n');
}

module.exports = { evaluateSelection, noQuarantineTried, approvePlan, approvePlanDetailed, loadPlan, summarizePlan, isIrreversible, readFindings, readPlan, writePlan, openRun, NO_RUN };
