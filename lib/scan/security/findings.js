'use strict';
// How what was judged is written down as findings: one per program file, and one per command that is a sign by
// itself, antivirus detection still active, odd extension, hosts line, shell start-up line and new program without
// a publisher.
const H = require('./heuristics');
const { exposed, lookAt, keyOf } = require('./files');
const { MAX_PROCESSES, sameProgram, shownEntry, disableAction, actionsOf } = require('./actions');
const { buildAction } = require('../disk/programs');
const { findingId } = require('../../findings');
const { maskSecrets } = require('../../mask');
const { showText, showPath } = require('../../text');

const MAX_HOSTS = 20;
const MAX_DETECTIONS = 10;

const needsAdmin = (ctx, entries) => !ctx.isAdmin && entries.some((e) => e.kind === 'service' || e.kind === 'launch-daemon' || /^HKLM/i.test(e.location));

// A process as it is kept: its command line only as it may be shown.
const shownProcess = ({ signature, odd, ...p }) => ({ ...p, ...(p.commandLine ? { commandLine: maskSecrets(p.commandLine) } : {}) });

// What the user can do about a finding pc-care has no action for, and why it has none.
const byHand = (why, severity) => `pc-care does not act on this: ${why}. ${severity === 'look'
  ? "If you don't know it, run a full scan with your antivirus."
  : "Run a full scan with your antivirus first. If that finds nothing and you don't know what this is, ask a professional, or the company's IT on a work computer."}`;

// `n` of them are listed, out of `all`
const running = (n, all = n) => (n ? `${all > n ? `${n} of ${all}` : n} ${all === 1 ? 'process' : 'processes'} running` : null);

function finding({ kind, key, title, paths = [], judged, actions = [], evidence, instructions }) {
  return {
    id: findingId('security', key),
    skill: 'security-scan',
    kind,
    category: kind,
    title,
    paths,
    sizeBytes: 0,
    severity: judged.severity,
    reasons: judged.reasons,
    innocent: judged.innocent,
    ...(instructions ? { instructions } : {}),
    actions,
    // every security action is picked by the finding's own id
    needsOwnId: true,
    evidence,
  };
}

// `owners` are the installed programs that hold the file, `recent` whether they are new; `signature` is what may
// still clear it, `fileState` what the file was like, for the evidence bundle.
function fileFinding(ctx, s, signals, judged, { owners, signature, fileState }) {
  const ids = [...new Set(signals.map((x) => x.id))];
  const onlyStarted = ids.every((id) => id === 'parent-mismatch');
  const all = onlyStarted ? s.procs.filter((p) => p.odd) : [...s.procs, ...s.hosted];
  const shown = all.slice(0, MAX_PROCESSES);
  const kind = s.entries.length ? 'autostart' : ids.includes('public-listener-unknown') ? 'listening-port' : shown.length ? 'suspicious-process' : 'recent-install';
  const owner = owners.length === 1 ? owners[0] : null;
  const evidence = {
    ...(s.path ? { path: s.path } : {}),
    ...(s.path && fileState ? { fileState } : {}),
    signature: s.signature || { status: 'unknown', reason: 'not-checked' },
    signals: ids,
    processes: shown.map(shownProcess),
    ports: s.ports.slice(0, MAX_PROCESSES),
    autostart: s.entries.map(shownEntry),
    ...(s.detections.length ? { detections: s.detections } : {}),
    ...(owner ? { program: { name: owner.name, publisher: owner.publisher, installDate: owner.installDate }, installLocation: owner.installDir } : {}),
  };
  // something only worth a look is no reason to remove a program, unless it is the new program itself
  const actions = actionsOf(ctx, s, { shown, owners, signature, onlyStarted, uninstall: judged.severity !== 'look' || kind === 'recent-install' });
  // where processes can be stopped, the number said is the number that is
  const stop = actions.find((a) => a.type === 'stop-process');
  const where = [
    s.entries.length ? 'starts automatically' : null, s.ports.some((p) => exposed(p, ctx.platform)) ? 'listens on the network' : null,
    running(stop ? stop.processes.length : shown.length, all.length),
  ].filter(Boolean).join(', ');
  const why = !s.path || s.procs.some((p) => p.pathMismatch) ? 'it is not certain which file this is'
    : H.isSystemPath(s.path, ctx) || H.isOsVendor(signature) ? 'the file is part of the system, or lies in one of its folders'
      : s.gone ? 'the file is not there any more' : 'there is nothing here it can change safely';
  const out = finding({
    kind, key: s.key, judged, evidence, actions, ...(actions.length ? {} : { instructions: byHand(why, judged.severity) }),
    title: `${showText(s.name, 100)}${s.path ? ` (${showPath(s.path)})` : ' (file not readable)'}${where ? `: ${where}` : ''}`,
    paths: s.path && !s.gone ? [s.path] : [],
  });
  if (needsAdmin(ctx, s.entries)) out.needsAdmin = true;
  return out;
}

// A command that is a sign by itself. The program it names is usually one of the system, so the one thing offered
// is to switch the startup entry off.
//   { entries, what } for one startup entry (a row for each of its actions that is a sign), { program, procs,
//   what } for running processes of one program; `what` lists what was seen
function commandFinding(ctx, { entries = [], program, procs = [], what }) {
  const [entry] = entries;
  const judged = H.judge(
    { platform: ctx.platform, env: ctx.env, home: ctx.home, path: program || null, autostart: !!entry },
    what.map((detail) => ({ id: 'encoded-or-download-command', detail })),
  );
  const shown = procs.slice(0, MAX_PROCESSES);
  const actions = disableAction(entries);
  const why = entry ? 'it cannot switch off this startup entry safely' : 'the command runs in a program of the system, and that is not stopped';
  const out = finding({
    kind: entry ? 'autostart' : 'suspicious-process',
    key: entry ? `command|${entry.kind}|${entry.location}|${entry.name}` : `command|${keyOf(program, ctx.platform)}`,
    judged,
    actions, ...(actions.length ? {} : { instructions: byHand(why, judged.severity) }),
    title: entry
      ? `Startup entry ${showText(entry.name, 150)} runs an encoded or downloading command (${showPath(entry.location)})`
      : `${showText(shown[0].name, 100)} (${showPath(program)}): an encoded or downloading command, ${running(shown.length, procs.length)}`,
    evidence: { signals: ['encoded-or-download-command'], processes: shown.map(shownProcess), autostart: entries.map(shownEntry) },
  });
  if (needsAdmin(ctx, entries)) out.needsAdmin = true;
  return out;
}

const TEST_HELP = 'Nothing has to be done: it is a harmless test file for checking antivirus software. Delete it if you do not need it.';
const AV_HELP = 'Open your antivirus and let it finish with this threat, then scan again (pc-care does not change the antivirus).';

// A threat the antivirus calls active, with no file here to hang it on: one finding per threat name.
function detectionFinding(ctx, name, detections) {
  const id = H.detectionSign(name);
  const judged = H.judge({ platform: ctx.platform, env: ctx.env, home: ctx.home }, [{ id, detail: showText(name, 100) }]);
  return finding({
    kind: 'antivirus-detection', key: `av|${name}`, judged, instructions: id === 'av-test-file' ? TEST_HELP : AV_HELP,
    title: `Antivirus detection still active: ${showText(name, 150)}`,
    evidence: { signals: [id], detections: detections.slice(0, MAX_DETECTIONS) },
  });
}

const EXTENSION_HELP = "If you don't know it or don't use it, remove it on the browser's extensions page (pc-care does not change browsers).";
const PROGRAM_HELP = "If you don't know it or don't use it, remove it in the system's own settings for apps (pc-care cannot start its uninstaller safely).";
const HOSTS_HELP = 'If you did not add this line, remove it from the hosts file with an editor run as administrator (pc-care does not change it).';
const SHELL_HELP = 'If you did not add this line, remove it from the file with a text editor (pc-care does not change it).';

function otherFindings(ctx, { extensions, hosts, entries }) {
  const out = [];
  const judged = (signal) => H.judge({ platform: ctx.platform, env: ctx.env, home: ctx.home }, [signal]);
  const seen = new Set();
  for (const e of extensions) {
    const broad = H.broadPermissions(e);
    const key = `extension|${e.browser}|${e.id}`;
    if (!broad.length || e.enabled === false || seen.has(key)) continue;
    seen.add(key);
    out.push(finding({
      kind: 'extension', key, judged: judged({ id: 'extension-broad-permissions' }), instructions: EXTENSION_HELP,
      title: `Browser extension in ${e.browser}: ${e.name || e.id} (${e.id}), allowed: ${broad.join(' ')}`, evidence: { signals: ['extension-broad-permissions'], extension: e },
    }));
  }
  const redirects = hosts.map((h) => [h, H.hostsSignal(h)]).filter(([, s]) => s);
  for (const [h, signal] of redirects.slice(0, MAX_HOSTS)) {
    out.push(finding({
      kind: 'hosts-entry', key: `hosts|${h.line}`, judged: judged(signal), instructions: HOSTS_HELP,
      title: `Hosts file line ${h.lineNumber}: ${h.line}`, evidence: { signals: ['hosts-redirect'], hosts: h },
    }));
  }
  for (const e of entries.filter((x) => x.kind === 'shell-rc')) {
    out.push(finding({
      kind: 'shell-rc', key: `shell-rc|${e.location}|${e.name}|${e.command}`, judged: judged({ id: 'shell-rc-download' }), instructions: SHELL_HELP,
      title: `${e.name} (${showPath(e.location)})`, evidence: { signals: ['shell-rc-download'], autostart: [shownEntry(e)] },
    }));
  }
  return { findings: out, hidden: Math.max(0, redirects.length - MAX_HOSTS) };
}

// A recently installed program nobody is named for, when none of its files is a finding itself.
async function programFindings(ctx, recent, programs, covered) {
  const out = [];
  for (const item of recent) {
    if (item.type !== 'program' || String(item.publisher || '').trim()) continue;
    const program = programs.find((p) => sameProgram(p, item));
    if (covered.some((c) => sameProgram(c, item))) continue;
    const judged = H.judge({ platform: ctx.platform, env: ctx.env, home: ctx.home }, [{ id: 'recent-unrecognized', detail: `installed ${item.installDate}` }]);
    const action = program && buildAction(program);
    const there = item.installDir && !(await lookAt(ctx, item.installDir)).gone;
    out.push(finding({
      kind: 'recent-install', key: `program|${item.name}|${item.version || ''}`, judged,
      actions: action ? [action] : [], ...(action ? {} : { instructions: PROGRAM_HELP }), paths: there ? [item.installDir] : [],
      title: `Recently installed program without a publisher: ${showText(item.name, 150)}`,
      evidence: { signals: ['recent-unrecognized'], program: { name: item.name, version: item.version, installDate: item.installDate }, ...(item.installDir ? { installLocation: item.installDir } : {}) },
    }));
  }
  return out;
}

module.exports = { fileFinding, commandFinding, detectionFinding, otherFindings, programFindings };
