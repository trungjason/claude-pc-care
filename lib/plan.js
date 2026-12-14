'use strict';
// Plan approval (spec 6.3): turns the user's picks into runs/<id>/plan.json. `pc-care act` runs
// nothing that is not in that file, and only this module writes it.
const fs = require('fs');
const path = require('path');
const { activeRun, runDir } = require('./runs');
const { TIERS, SEVERITIES } = require('./findings');
const { formatBytes } = require('./report');

const NO_RUN = 'No open pc-care run for this session';

function isIrreversible(action) {
  // Fail safe: an action counts as reversible only when it says so.
  return !!action && (action.type === 'delete-permanent' || action.type === 'empty-bin' || action.reversible !== true);
}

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

function writeAtomic(dst, data) {
  const tmp = `${dst}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, data);
  fs.renameSync(tmp, dst);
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

// Returns { plan, leftOut }. leftOut lists findings a tier/severity selector matched but could not
// take because their action is irreversible and needs its id named.
function approvePlanDetailed({ env, sessionId, selectors, now }) {
  const run = openRun({ env, sessionId, now });
  if (!Array.isArray(selectors) || selectors.length === 0) throw new Error('give at least one finding id, tier:<tier> or severity:<sev>');
  const parsed = [...new Set(selectors)].map(parseSelector);
  const findings = readFindings(env, run.id);
  const byId = new Map(findings.filter((f) => f && typeof f.id === 'string').map((f) => [f.id, f]));

  // findingId -> { named, viaNamedRollup, safeTier, picked }
  const picks = new Map();
  const pick = (f, how) => {
    const cur = picks.get(f.id) || { named: false, viaNamedRollup: false, safeTier: false, picked: false };
    for (const k of Object.keys(how)) cur[k] = cur[k] || how[k];
    picks.set(f.id, cur);
  };
  const members = (r, how) => {
    for (const id of r.members || []) {
      const m = byId.get(id);
      if (!m) throw new Error(`roll-up ${r.id} lists member ${id}, which is not in this run's findings`);
      if (m.tier === 'handsoff') throw new Error(`finding ${id} is hands off and is never acted on`);
      pick(m, how);
    }
  };

  for (const s of parsed) {
    if (s.kind === 'id') {
      const f = byId.get(s.value);
      if (!f) throw new Error(`unknown finding id: ${s.value}`);
      if (f.tier === 'handsoff') throw new Error(`finding ${f.id} is hands off and is never acted on`);
      if (!Array.isArray(f.actions) || f.actions.length === 0) throw new Error(`finding ${f.id} has no action to take`);
      if (f.kind === 'rollup') members(f, { viaNamedRollup: true });
      else pick(f, { named: true, picked: true });
      continue;
    }
    for (const f of findings) {
      if (!f || (s.kind === 'tier' ? f.tier !== s.value : f.severity !== s.value)) continue;
      if (f.kind === 'suspicious-hint' || !Array.isArray(f.actions) || f.actions.length === 0) continue;
      const how = { safeTier: s.kind === 'tier' && s.value === 'safe' };
      if (f.kind === 'rollup') members(f, how);
      else pick(f, how);
    }
  }

  const items = [];
  const leftOut = [];
  for (const f of findings) {
    const how = f && picks.get(f.id);
    if (!how) continue;
    if (!Array.isArray(f.actions) || f.actions.length === 0 || f.kind === 'suspicious-hint') continue; // a roll-up member without an action
    const action = f.actions[0];
    if (action.type === 'empty-bin' && !how.named) {
      leftOut.push({ findingId: f.id, title: f.title, reason: 'emptying a bin needs its id named' });
      continue;
    }
    if (isIrreversible(action) && !(how.named || how.viaNamedRollup || (how.safeTier && f.tier === 'safe'))) {
      leftOut.push({ findingId: f.id, title: f.title, reason: 'irreversible, name its id to include it' });
      continue;
    }
    items.push({
      findingId: f.id,
      title: f.title,
      action: JSON.parse(JSON.stringify(action)),
      paths: [...f.paths],
      sizeBytes: f.sizeBytes,
      individuallyPicked: how.picked,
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

function summarizePlan(plan) {
  const items = (plan && plan.items) || [];
  if (items.length === 0) return 'Plan is empty';
  const lines = [];
  for (const [heading, irreversible] of [['Reversible', false], ['Irreversible', true]]) {
    const group = items.filter((i) => isIrreversible(i.action) === irreversible);
    if (group.length === 0) continue;
    lines.push(heading);
    for (const i of group) lines.push(`  ${i.action.type} ${formatBytes(i.sizeBytes)} ${i.title}`);
  }
  const total = items.reduce((s, i) => s + (Number(i.sizeBytes) || 0), 0);
  lines.push(`Total: ${formatBytes(total)} in ${items.length} item${items.length === 1 ? '' : 's'}`);
  return lines.join('\n');
}

module.exports = { approvePlan, approvePlanDetailed, loadPlan, summarizePlan, isIrreversible, readFindings, readPlan, writePlan, openRun, NO_RUN };
