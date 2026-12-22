'use strict';
// Findings model: stable ids, validation, ordering and roll-ups. Pure functions, no I/O.
const crypto = require('crypto');

const TIERS = ['safe', 'check', 'yours', 'handsoff'];
const SEVERITIES = ['likely', 'suspicious', 'look'];
const SKILLS = ['disk-cleanup', 'security-scan'];
const ROLLUP_MIN_BYTES = 50 * 2 ** 20;

function findingId(kind, key) {
  return crypto.createHash('sha1').update(`${kind}\0${key}`).digest('hex').slice(0, 10);
}

function validate(f) {
  if (!f || typeof f !== 'object') return ['finding must be an object'];
  const errs = [];
  if (typeof f.id !== 'string' || !f.id) errs.push('id must be a non-empty string');
  if (!SKILLS.includes(f.skill)) errs.push(`skill must be one of ${SKILLS.join(', ')}`);
  if (typeof f.kind !== 'string' || !f.kind) errs.push('kind must be a non-empty string');
  if (typeof f.title !== 'string' || !f.title) errs.push('title must be a non-empty string');
  if (!Array.isArray(f.paths)) errs.push('paths must be an array');
  if (!Number.isFinite(f.sizeBytes) || f.sizeBytes < 0) errs.push('sizeBytes must be a non-negative number');
  if (!Array.isArray(f.actions)) errs.push('actions must be an array');
  const hint = f.kind === 'suspicious-hint';
  if (f.skill === 'disk-cleanup' && !hint && !TIERS.includes(f.tier)) {
    errs.push(`disk finding needs tier, one of ${TIERS.join(', ')}`);
  }
  if (f.skill === 'security-scan' && !SEVERITIES.includes(f.severity)) {
    errs.push(`security finding needs severity, one of ${SEVERITIES.join(', ')}`);
  }
  if (Array.isArray(f.actions) && f.actions.length > 0) {
    if (f.tier === 'handsoff') errs.push('handsoff finding must have actions: []');
    if (hint) errs.push('suspicious-hint finding must have actions: []');
  }
  return errs;
}

function tierRank(f) {
  const i = TIERS.indexOf(f.tier);
  return i === -1 ? TIERS.length : i;
}

function sortDisk(fs) {
  return fs
    .map((f, i) => [f, i])
    .sort((a, b) => tierRank(a[0]) - tierRank(b[0]) || b[0].sizeBytes - a[0].sizeBytes || a[1] - b[1])
    .map(([f]) => f);
}

function isIrreversible(action) {
  // Fail safe: an action counts as reversible only when it says so.
  return !!action && (action.type === 'delete-permanent' || action.type === 'empty-bin' || action.reversible !== true);
}

// A finding the user has to pick by its own id, so it is never rolled up and lib/plan.js refuses a roll-up id that
// holds it: one a tier pick does not reach (needsOwnId), a security action, an uninstall or a bin in any tier, and outside `safe`
// anything else that cannot be undone. A roll-up would hide what is being approved, or offer what act refuses.
const ALWAYS_NAMED = new Set(['stop-process', 'disable-autostart', 'quarantine-file', 'uninstall', 'empty-bin']);
function mustBeNamed(f) {
  if (f.needsOwnId) return true;
  return (Array.isArray(f.actions) ? f.actions : []).some((a) => !!a && (ALWAYS_NAMED.has(a.type) || (f.tier !== 'safe' && isIrreversible(a))));
}

// What a roll-up may group by: the finding's single action type, 'none' for an information-only
// finding, or null for one with several actions (it stays on its own: a roll-up cannot offer a choice).
function actionKey(f) {
  const a = f.actions;
  if (!Array.isArray(a) || a.length === 0) return 'none';
  return a.length === 1 && a[0] && typeof a[0].type === 'string' ? a[0].type : null;
}

const ACTION_LABELS = {
  quarantine: 'moved to quarantine',
  'delete-permanent': 'deleted for good',
  'native-clean': 'cleaned by their own tool',
  'empty-bin': 'bin',
  none: 'clear by hand',
};

// Members share one action type, so the roll-up's actions are theirs (none for an information-only group).
function makeRollup(tier, category, key, members, label) {
  // An information-only group keeps its members' how-to lines (their first reason), since nothing else says how.
  const howTo = key === 'none' ? [...new Set(members.map((m) => m.reasons && m.reasons[0]).filter(Boolean))].join(' | ') : '';
  const r = {
    id: findingId('rollup', `${tier}\0${category}\0${key}`),
    skill: 'disk-cleanup',
    kind: 'rollup',
    category,
    title: `${members.length} smaller ${category} items${label ? ` (${ACTION_LABELS[key] || key})` : ''}`,
    paths: members.flatMap((m) => m.paths),
    sizeBytes: members.reduce((s, m) => s + m.sizeBytes, 0),
    tier,
    reasons: howTo ? [howTo] : [],
    actions: key === 'none' ? [] : members.flatMap((m) => m.actions),
    members: members.map((m) => m.id),
  };
  if (members.some((m) => m.needsAdmin)) r.needsAdmin = true;
  return r;
}

function rollUp(fs, minBytes = ROLLUP_MIN_BYTES) {
  const rollable = (f) => f.tier !== 'handsoff' && f.kind !== 'suspicious-hint' && f.kind !== 'rollup' && f.sizeBytes < minBytes && actionKey(f) !== null && !mustBeNamed(f);
  const keyOf = (f) => `${f.tier}\0${f.category}\0${actionKey(f)}`;
  const groups = new Map();
  for (const f of fs) {
    if (!rollable(f)) continue;
    const k = keyOf(f);
    if (!groups.has(k)) groups.set(k, []);
    groups.get(k).push(f);
  }
  // Two roll-ups of one (tier, category) are told apart by an action label in the title.
  const siblings = new Map();
  for (const [k, g] of groups) {
    if (g.length < 2) continue;
    const base = k.slice(0, k.lastIndexOf('\0'));
    siblings.set(base, (siblings.get(base) || 0) + 1);
  }
  const out = [];
  const emitted = new Set();
  for (const f of fs) {
    const group = rollable(f) ? groups.get(keyOf(f)) : null;
    if (!group || group.length < 2) {
      out.push(f);
    } else if (!emitted.has(keyOf(f))) {
      emitted.add(keyOf(f));
      const base = `${f.tier}\0${f.category}`;
      out.push(makeRollup(f.tier, f.category, actionKey(f), group, siblings.get(base) > 1));
    }
  }
  return out;
}

module.exports = { isIrreversible, mustBeNamed, findingId, validate, sortDisk, rollUp, TIERS, SEVERITIES, ROLLUP_MIN_BYTES };
