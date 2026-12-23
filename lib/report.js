'use strict';
// Report rendering for disk-cleanup and security-scan. Pure string builders, no I/O.
const { sortDisk } = require('./findings');
const { stripUnsafe, showText, showPath } = require('./text');

const UNITS = ['B', 'KB', 'MB', 'GB', 'TB'];
const TIER_HEADINGS = {
  safe: '🟢 SAFE: rebuilds itself',
  check: '🟡 CHECK FIRST',
  yours: '🟠 YOUR CALL',
  handsoff: '🔴 HANDS OFF',
};
const SEVERITY_HEADINGS = { likely: 'Likely malicious', suspicious: 'Suspicious', look: 'Worth a look' };
const SECURITY_FOOTER = 'This is not an antivirus verdict. Nothing here means the machine is clean.';

function formatBytes(n) {
  if (!Number.isFinite(n) || n <= 0) return '0 B';
  let v = n;
  let i = 0;
  while (v >= 1024 && i < UNITS.length - 1) {
    v /= 1024;
    i++;
  }
  if (i === 0) return `${Math.round(v)} B`;
  if (v.toFixed(1) === '1024.0' && i < UNITS.length - 1) {
    v = 1;
    i++;
  }
  return `${v.toFixed(1)} ${UNITS[i]}`;
}

const sum = (fs) => fs.reduce((s, f) => s + f.sizeBytes, 0);
// Something pc-care can act on. A finding with no action (information only) is shown, but is not
// counted as reclaimable: the user has to clear it by hand.
const actionable = (f) => Array.isArray(f.actions) && f.actions.length > 0;
const label = (x) => (typeof x === 'string' ? x : (x && x.title) || String(x));

function diskLine(f) {
  if (f.tier === 'handsoff') {
    const size = f.sizeBytes > 0 ? ` ${formatBytes(f.sizeBytes)}` : '';
    const why = f.reasons && f.reasons[0] ? ` → ${f.reasons[0]}` : '';
    return `   ${f.title}${size}${why}`;
  }
  if (!actionable(f)) {
    const how = f.reasons && f.reasons[0] ? ` → ${f.reasons[0]}` : '';
    return `   ${formatBytes(f.sizeBytes).padStart(7)}  ${f.title} [by hand]${how}`;
  }
  return `   ${formatBytes(f.sizeBytes).padStart(7)}  ${f.title} [${f.id}]`;
}

function tierHeading(tier, inTier) {
  if (tier === 'handsoff') return TIER_HEADINGS[tier];
  const byHand = formatBytes(sum(inTier.filter((f) => !actionable(f))));
  const hasByHand = inTier.some((f) => !actionable(f));
  if (!inTier.some(actionable)) return `${TIER_HEADINGS[tier]} (${byHand} to clear by hand)`;
  const act = formatBytes(sum(inTier.filter(actionable)));
  return `${TIER_HEADINGS[tier]} (${act}${hasByHand ? `, plus ${byHand} to clear by hand` : ''})`;
}

// What was not looked at or was left out, said before the totals are read.
function noteLines(notes, partial) {
  const list = notes || [];
  if (list.length === 0 && !partial) return [];
  const shown = list.length > 0 ? list : ['the scan did not finish.'];
  return [partial ? 'Not everything was checked:' : 'Notes:', ...shown.map((n) => `   - ${n}`)];
}

// Roll-up members stay in the findings (approval looks them up); the report shows the roll-up only.
function renderDisk({ scope, findings, needsAdmin, partial, notes }) {
  const members = new Set(findings.flatMap((f) => (f.kind === 'rollup' && f.members) || []));
  const hints = findings.filter((f) => f.kind === 'suspicious-hint');
  const items = sortDisk(findings.filter((f) => f.kind !== 'suspicious-hint' && !members.has(f.id)));
  const reclaimable = sum(items.filter((f) => f.tier !== 'handsoff' && actionable(f)));
  const scopeText = Array.isArray(scope) ? scope.join(', ') : String(scope);
  const lines = [`${scopeText} scan: ${formatBytes(reclaimable)} reclaimable`, ...noteLines(notes, partial)];

  let first = true;
  for (const tier of Object.keys(TIER_HEADINGS)) {
    // what pc-care can act on first, then what has to be cleared by hand (each already largest first)
    const inTier = items.filter((f) => f.tier === tier);
    if (inTier.length === 0) continue;
    const ordered = tier === 'handsoff' ? inTier : [...inTier.filter(actionable), ...inTier.filter((f) => !actionable(f))];
    if (first) lines.push('');
    first = false;
    lines.push(tierHeading(tier, inTier));
    for (const f of ordered) lines.push(diskLine(f));
  }
  if (hints.length > 0 && first) lines.push('');
  for (const h of hints) lines.push(`⚠  ${h.title} → run security-scan`);

  if (needsAdmin && needsAdmin.length > 0) {
    lines.push('', 'Needs admin:');
    for (const x of needsAdmin) lines.push(`   - ${label(x)}`);
  }
  // names and registry text end up in these lines: nothing invisible or terminal-controlling is printed
  return lines.map(stripUnsafe).join('\n');
}

function avText(avStatus) {
  if (!avStatus) return '';
  if (typeof avStatus === 'string') return avStatus;
  return avStatus.summary || avStatus.status || '';
}

const MAX_COMMAND = 160; // and the mark of a cut
const MAX_COMMANDS = 2;

// The commands behind a finding, cut. findings.json holds them masked, and masking twice would change them.
function commandLines(f) {
  const e = f.evidence || {};
  const seen = [
    ...(e.autostart || []).map((x) => x.command),
    ...(e.processes || []).map((p) => p.commandLine),
  ].map((c) => showText(c, MAX_COMMAND)).filter(Boolean);
  return [...new Set(seen)].slice(0, MAX_COMMANDS).map((c) => `    Command: ${c}`);
}

const MAX_ENTRIES = 5;

// The startup entries behind a finding, by name and place: these are what an action would switch off.
function entryLines(f) {
  const entries = f.kind === 'shell-rc' ? [] : (f.evidence && f.evidence.autostart) || [];
  const lines = entries.slice(0, MAX_ENTRIES).map((e) => `    Starts through: ${showText(e.name, 150)} (${showText(e.kind, 40)} in ${showPath(e.location)})`);
  if (entries.length > MAX_ENTRIES) lines.push(`    and ${entries.length - MAX_ENTRIES} more startup entries`);
  return lines;
}

// A signed program whose only sign is where it was installed: browsers, chat apps and editors all do that.
const onlyPlaced = (f) => f.severity === 'look' && !!f.evidence && !!f.evidence.signals && f.evidence.signals.join() === 'user-writable-location'
  && !!f.evidence.signature && f.evidence.signature.status === 'valid';

// All of those on one line; findings.json has each with its details.
function placedLine(group) {
  if (group.length === 0) return [];
  const names = group.map((f) => showText(String(f.evidence.path).split(/[\\/]/).pop(), 80));
  const who = group.length === 1 ? '1 signed program runs' : `${group.length} signed programs run`;
  return [`  ${who} from a folder any program can write to: ${names.join(', ')}. Could be innocent if: ${group[0].innocent}`];
}

// Findings explained in the same words are listed together and explained once.
function explained(group) {
  const blocks = new Map();
  for (const f of group) {
    const why = [
      ...(f.reasons && f.reasons.length > 0 ? [`    Why: ${f.reasons.join('; ')}`] : []),
      ...(f.innocent ? [`    Could be innocent if: ${f.innocent}`] : []),
      ...(f.instructions ? [`    What to do: ${f.instructions}`] : []),
    ].join('\n');
    if (!blocks.has(why)) blocks.set(why, []);
    blocks.get(why).push(f);
  }
  const lines = [];
  for (const [why, items] of blocks) {
    // a command helps to judge what stands out; under everything else it would only be in the way
    for (const f of items) lines.push(`  ${f.title} [${f.id}]`, ...entryLines(f), ...(f.severity === 'look' ? [] : commandLines(f)));
    if (why) lines.push(why);
  }
  return lines;
}

function renderSecurity({ findings, avStatus, needsAdmin, partial, notes, notChecked }) {
  const lines = [];
  const av = avText(avStatus);
  if (av) lines.push(`Antivirus: ${av}`, '');
  const unchecked = noteLines(notes, partial);
  if (notChecked && notChecked.length > 0) unchecked.push('   Everything that could not be judged is listed under notChecked: report --json.');
  if (unchecked.length > 0) lines.push(...unchecked, '');
  if (findings.length === 0) lines.push(partial ? 'No findings in what was checked.' : 'No findings.', '');
  for (const sev of Object.keys(SEVERITY_HEADINGS)) {
    const group = findings.filter((f) => f.severity === sev);
    if (group.length === 0) continue;
    lines.push(`${SEVERITY_HEADINGS[sev]} (${group.length})`, ...explained(group.filter((f) => !onlyPlaced(f))), ...placedLine(group.filter(onlyPlaced)), '');
  }
  if (needsAdmin && needsAdmin.length > 0) lines.push('Needs admin:', ...needsAdmin.map((x) => `   - ${label(x)}`), '');
  lines.push(SECURITY_FOOTER);
  // names, paths and commands end up in these lines: nothing invisible or terminal-controlling is printed
  return lines.map((l) => l.split('\n').map(stripUnsafe).join('\n')).join('\n');
}

// Text with line breaks of our own (a command on its own line), cleaned line by line.
const block = (text, indent) => String(text).split('\n').map(stripUnsafe).join(`\n${indent}`);

function renderActSummary({ freedBytes, heldBytes, skipped, notes, unmeasured }) {
  const lines = [`Freed now: ${formatBytes(freedBytes)} · Held in quarantine: ${formatBytes(heldBytes)}`];
  if (unmeasured && unmeasured.length > 0) lines.push(`No change in free space was measured for: ${unmeasured.join(', ')}`);
  // what was started, stopped or switched off, and how to undo it
  if (notes && notes.length > 0) lines.push('Done:', ...notes.map((n) => `   ${n.id}: ${block(n.note, '      ')}`));
  if (skipped && skipped.length > 0) {
    lines.push(`Skipped (${skipped.length}):`);
    for (const s of skipped) {
      // a suspicious file is moved aside or left where it is, never deleted
      const how = s.reason !== 'no-quarantine' ? ''
        : s.security ? ' (there is no place on its drive to move it to; it is still in its place)'
          : ` (to delete it for good, which cannot be undone: plan approve ${s.id}@delete-permanent)`;
      lines.push(`   ${s.id}: ${block(s.reason, '      ')}${how}`);
    }
  }
  return lines.join('\n');
}

module.exports = { formatBytes, renderDisk, renderSecurity, renderActSummary, block };
