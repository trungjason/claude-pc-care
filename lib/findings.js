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

// Actions survive a roll-up only if every member has exactly one action and the types agree.
function mergeActions(members) {
  const type = members[0].actions && members[0].actions.length === 1 ? members[0].actions[0].type : null;
  if (!type) return [];
  const same = members.every((m) => Array.isArray(m.actions) && m.actions.length === 1 && m.actions[0].type === type);
  return same ? members.flatMap((m) => m.actions) : [];
}

function makeRollup(tier, category, members) {
  const r = {
    id: findingId('rollup', `${tier}\0${category}`),
    skill: 'disk-cleanup',
    kind: 'rollup',
    category,
    title: `${members.length} smaller ${category} items`,
    paths: members.flatMap((m) => m.paths),
    sizeBytes: members.reduce((s, m) => s + m.sizeBytes, 0),
    tier,
    reasons: [],
    actions: mergeActions(members),
    members: members.map((m) => m.id),
  };
  if (members.some((m) => m.needsAdmin)) r.needsAdmin = true;
  return r;
}

function rollUp(fs, minBytes = ROLLUP_MIN_BYTES) {
  const rollable = (f) => f.tier !== 'handsoff' && f.kind !== 'suspicious-hint' && f.kind !== 'rollup' && f.sizeBytes < minBytes;
  const groups = new Map();
  for (const f of fs) {
    if (!rollable(f)) continue;
    const key = `${f.tier}\0${f.category}`;
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(f);
  }
  const out = [];
  const emitted = new Set();
  for (const f of fs) {
    const key = `${f.tier}\0${f.category}`;
    const group = rollable(f) ? groups.get(key) : null;
    if (!group || group.length < 2) {
      out.push(f);
    } else if (!emitted.has(key)) {
      emitted.add(key);
      out.push(makeRollup(f.tier, f.category, group));
    }
  }
  return out;
}

module.exports = { findingId, validate, sortDisk, rollUp, TIERS, SEVERITIES, ROLLUP_MIN_BYTES };
