'use strict';
// How what was judged is written down as findings: one per program file, and one per odd extension, hosts line,
// shell start-up line and new program without a publisher.
const H = require('./heuristics');
const { exposed, lookAt } = require('./files');
const { MAX_PROCESSES, sameProgram, shownEntry, actionsOf } = require('./actions');
const { buildAction } = require('../disk/programs');
const { findingId } = require('../../findings');
const { cleanText } = require('../../text');

const MAX_HOSTS = 20;

const needsAdmin = (ctx, s) => !ctx.isAdmin && s.entries.some((e) => e.kind === 'service' || e.kind === 'launch-daemon' || /^HKLM/i.test(e.location));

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
    // a broad pick (severity:...) reaches only what is likely; anything less is named one by one
    ...(judged.severity === 'likely' ? {} : { needsOwnId: true }),
    evidence,
  };
}

function fileFinding(ctx, s, signals, judged, programs) {
  const ids = [...new Set(signals.map((x) => x.id))];
  const onlyParent = ids.every((id) => id === 'parent-mismatch');
  const procs = (onlyParent ? s.procs.filter((p) => p.odd) : s.procs).slice(0, MAX_PROCESSES);
  const kind = s.entries.length ? 'autostart' : ids.includes('public-listener-unknown') ? 'listening-port' : s.procs.length ? 'suspicious-process' : 'recent-install';
  const where = [
    s.entries.length ? 'starts automatically' : null, s.ports.some((p) => exposed(p, ctx.platform)) ? 'listens on the network' : null,
    s.procs.length ? 'running' : null,
  ].filter(Boolean).join(', ');
  const actions = actionsOf(ctx, s, programs);
  const evidence = {
    ...(s.path ? { path: s.path } : {}),
    signature: s.signature || { status: 'unknown', reason: 'not-checked' },
    signals: ids,
    processes: procs.map(({ signature, odd, ...p }) => p),
    ports: s.ports.slice(0, MAX_PROCESSES),
    autostart: s.entries.map(shownEntry),
    ...(s.detections.length ? { detections: s.detections } : {}),
    ...(programs.length ? { program: { name: programs[0].name, publisher: programs[0].publisher, installDate: programs[0].installDate }, installLocation: programs[0].installDir } : {}),
  };
  const out = finding({
    kind, key: s.key, judged, actions, evidence,
    title: `${cleanText(s.name, 100)}${s.path ? ` (${cleanText(s.path, 250)})` : ' (file not readable)'}${where ? `: ${where}` : ''}`,
    paths: s.path && !s.gone ? [s.path] : [],
  });
  if (needsAdmin(ctx, s)) out.needsAdmin = true;
  return out;
}

const EXTENSION_HELP = "If you don't know it or don't use it, remove it on the browser's extensions page (pc-care does not change browsers).";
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
      title: `${e.name} (${cleanText(e.location, 250)})`, evidence: { signals: ['shell-rc-download'], autostart: [shownEntry(e)] },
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
      actions: action ? [action] : [], paths: there ? [item.installDir] : [],
      title: `Recently installed program without a publisher: ${cleanText(item.name, 150)}`,
      evidence: { signals: ['recent-unrecognized'], program: { name: item.name, version: item.version, installDate: item.installDate }, ...(item.installDir ? { installLocation: item.installDir } : {}) },
    }));
  }
  return out;
}

module.exports = { fileFinding, otherFindings, programFindings };
