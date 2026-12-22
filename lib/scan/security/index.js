'use strict';
// The whole security scan (spec 8): every collector, at most four asking at once; then the signatures of the
// programs found; then one finding per program file (with its processes, ports, startup entries and install), per
// odd extension, hosts line and shell start-up line. Read-only: nothing is stopped, moved or switched off here.
// A query that fails costs only its own part, and is said in `notes`.
//   scanSecurity(ctx, { progress, avScan, collectors }) -> { findings, avStatus, needsAdmin, partial, notes }
const nodeFs = require('fs');
const path = require('path');
const { listProcessesDetailed, signProcesses } = require('./processes');
const { listPortsDetailed, isPublicBind } = require('./ports');
const { listPersistenceDetailed } = require('./persistence');
const { recentInstallsDetailed } = require('./recent');
const { listExtensionsDetailed } = require('./extensions');
const { hostsEntriesDetailed } = require('./hosts');
const { avStatus, avQuickScan } = require('./av');
const H = require('./heuristics');
const { listProgramsDetailed, buildAction } = require('../disk/programs');
const { runTool, parseJson } = require('../disk/lastused');
const { signatureOfDetailed, pathRefusal } = require('../../signature');
const { winPsEnv } = require('../../exec');
const { findingId, SEVERITIES } = require('../../findings');
const { isProtected } = require('../../protect');
const { cleanText } = require('../../text');

const AT_ONCE = 4;
// files a signature check takes at once: a large program takes many seconds, and a check has a time limit
const SIGNATURE_GROUP = 12;
const SKEW_MS = 2000;
const MAX_PROCESSES = 50;
const MAX_OWNERS = 100;
const MAX_HOSTS = 20;

const OWNER_SCRIPT = [
  "$ErrorActionPreference = 'Stop'",
  '[Console]::OutputEncoding = [System.Text.Encoding]::UTF8',
  '$ids = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String([Console]::In.ReadToEnd().Trim())) | ConvertFrom-Json',
  "$out = @(foreach ($id in @($ids)) { try { $p = Get-CimInstance -ClassName Win32_Process -Filter ('ProcessId=' + [uint32]$id); $o = Invoke-CimMethod -InputObject $p -MethodName GetOwner; if ($o.ReturnValue -eq 0) { [pscustomobject]@{ pid = [uint32]$id; user = [string]$o.Domain + '\\' + [string]$o.User } } } catch { } })",
  'ConvertTo-Json -InputObject @($out) -Compress',
].join('\n');

// The user of each process, win32 only; a process that cannot be asked has none.
async function ownersOf(pids, ctx) {
  const r = await runTool(ctx, 'powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', OWNER_SCRIPT], {
    input: Buffer.from(JSON.stringify(pids), 'utf8').toString('base64'), timeoutMs: 30000, env: winPsEnv(),
  });
  const j = r.ok ? parseJson(r.out) : { ok: false };
  return new Map(j.ok && Array.isArray(j.value) ? j.value.filter((o) => o && o.user).map((o) => [o.pid, cleanText(o.user, 200)]) : []);
}

const COLLECTORS = {
  processes: listProcessesDetailed,
  ports: listPortsDetailed,
  persistence: listPersistenceDetailed,
  recent: recentInstallsDetailed,
  extensions: listExtensionsDetailed,
  hosts: hostsEntriesDetailed,
  av: avStatus,
  avScan: avQuickScan,
  programs: listProgramsDetailed,
  signProcesses,
  signatures: signatureOfDetailed,
  owners: ownersOf,
};

// In the order the notes are printed. `what` starts the note, `doing` the progress line.
const QUERIES = [
  { key: 'processes', doing: 'running programs', what: 'Running programs were', part: 'listed' },
  { key: 'ports', doing: 'network connections', what: 'Network connections were', part: 'listed' },
  { key: 'persistence', doing: 'startup entries', what: 'Programs that start automatically were', part: 'listed' },
  { key: 'recent', doing: 'new programs', what: 'Newly installed or created programs were', part: 'checked' },
  { key: 'extensions', doing: 'browser extensions', what: 'Browser extensions were', part: 'checked' },
  { key: 'hosts', doing: 'the hosts file', what: 'The hosts file was', part: 'checked' },
  { key: 'av', doing: 'the antivirus', what: 'Antivirus was', part: 'checked' },
];

const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const message = (e) => cleanText(e && e.message, 300);

// Runs the jobs, at most AT_ONCE at a time. -> their results, in order.
async function limited(jobs) {
  const out = [];
  let next = 0;
  const worker = async () => {
    while (next < jobs.length) {
      const i = next++;
      out[i] = await jobs[i]();
    }
  };
  await Promise.all(Array.from({ length: AT_ONCE }, worker));
  return out;
}

// Every query, at most AT_ONCE running. -> Map key -> { value } | { error }. The installed programs are read after
// the new ones, which already asks for them: one query, not two at once.
async function gather(ctx, run, progress) {
  const results = new Map();
  const open = new Set(QUERIES.map((q) => q.doing));
  const read = async (q) => {
    try {
      const value = await run[q.key](ctx);
      results.set(q.key, { value });
      if (q.key === 'recent') results.set('programs', { value: await run.programs(ctx) });
    } catch (error) {
      results.set(q.key, { ...results.get(q.key), error });
    }
    open.delete(q.doing);
    if (open.size) progress(`read ${q.doing}; still waiting for ${[...open].join(', ')}`);
  };
  progress(`reading ${QUERIES.map((q) => q.doing).join(', ')}`);
  await limited(QUERIES.map((q) => () => read(q)));
  return results;
}

// ---------------------------------------------------------------- files

const libOf = (platform) => (platform === 'win32' ? path.win32 : path.posix);
const keyOf = (p, platform) => {
  const n = libOf(platform).normalize(p.replace(/^[\\/]{2}\?[\\/](?=[A-Za-z]:)/, ''));
  return platform === 'linux' ? n : n.toLowerCase();
};
const extensionOf = (p) => (/\.([^.\\/]+)$/.exec(p) || [])[1]?.toLowerCase() || '';

// Is this a kind of file that carries a signature, so that having none says something?
function signable(p, platform) {
  if (platform === 'win32') return H.DATA.signedKinds.win32.includes(extensionOf(p));
  return !H.DATA.signedKinds.neverDarwin.includes(extensionOf(p));
}

// -> { times } | { gone } : only the entry itself is looked at, never followed or opened.
async function lookAt(ctx, file) {
  try {
    const st = await (ctx.fs || nodeFs).promises.lstat(file);
    return { newest: Math.max(st.mtimeMs || 0, st.birthtimeMs || 0) };
  } catch (e) {
    return e && (e.code === 'ENOENT' || e.code === 'ENOTDIR') ? { gone: true } : {};
  }
}

// The files an entry runs or names. A mention that is no program or script (a data or settings file) is not one.
const filesOf = (entry, platform) => [
  entry.path, entry.target, ...(entry.mentions || []).filter((p) => signable(p, platform) || H.DATA.scriptKinds.includes(extensionOf(p))),
].filter((p) => typeof p === 'string' && p);

// Dealt out one by one, so that the large files of one folder do not land in one group.
function deal(list) {
  const n = Math.ceil(list.length / SIGNATURE_GROUP);
  return Array.from({ length: n }, (_, i) => list.filter((_item, at) => at % n === i));
}

// The signatures of the running programs and of the other files, a few groups at a time.
async function signAll(ctx, run, procs, files) {
  const programs = [...new Set(procs.map((p) => p.path))];
  const jobs = deal(programs).map((group) => {
    const paths = new Set(group);
    return () => run.signProcesses(procs.filter((p) => paths.has(p.path)), ctx);
  });
  const results = await limited([...jobs, ...deal(files).map((group) => () => run.signatures(group, ctx))]);
  return {
    procs: results.slice(0, jobs.length).flatMap((r) => r.items),
    map: new Map(results.slice(jobs.length).flatMap((r) => [...r.map])),
    failed: results.flatMap((r) => r.failed),
  };
}

// ---------------------------------------------------------------- subjects

const stemOf = (name) => String(name || '').toLowerCase().replace(/\.(exe|com)$/, '');

// A document program or a browser that started a shell, unless the command shows the usual reason for it.
function oddParent(child, parent) {
  const { names, children, expected } = H.DATA.parents;
  if (!parent || !names.includes(stemOf(parent.name)) || !children.includes(stemOf(child.name))) return false;
  const line = String(child.commandLine || '').toLowerCase();
  return !expected.some((e) => line.includes(e.toLowerCase()));
}

// Does this socket offer something to the network? A UDP row says only that a port is open: one the system handed
// out is a program's own end of a conversation it started, and the discovery ports are used by ordinary programs.
function exposed(port, platform) {
  if (!isPublicBind(port.localAddress)) return false;
  if (port.proto !== 'udp') return port.state === 'Listen';
  const { ephemeralFrom, discoveryPorts } = H.DATA.udpNotServices;
  return port.state === 'Unconn' && port.localPort < (ephemeralFrom[platform] || 49152) && !discoveryPorts.includes(port.localPort);
}

function makeSubjects(ctx) {
  const map = new Map();
  return {
    map,
    of(file, name) {
      const key = file ? keyOf(file, ctx.platform) : `name:${String(name).toLowerCase()}`;
      if (!map.has(key)) map.set(key, { key, path: file || null, name: file ? libOf(ctx.platform).basename(file) : name, procs: [], entries: [], ports: [], detections: [] });
      return map.get(key);
    },
  };
}

// The folder of an installed program that holds a file. A program that claims a whole user or shared folder as
// its own accounts for nothing.
function programsHolding(ctx, programs) {
  const where = { platform: ctx.platform, env: ctx.env || {}, home: ctx.home };
  const broad = new Set([...H.DATA.dropDirs[ctx.platform] || [], ...H.DATA.installDirs[ctx.platform] || [], '~']
    .map((d) => H.expandDir(d, where)).filter(Boolean).map((d) => keyOf(d, ctx.platform).replace(/[\\/]$/, '')));
  const list = programs.filter((p) => p.installDir)
    .map((p) => ({ program: p, dir: keyOf(p.installDir, ctx.platform).replace(/[\\/]$/, '') }))
    .filter((x) => !broad.has(x.dir) && x.dir.split(/[\\/]/).filter(Boolean).length > 1);
  const sep = libOf(ctx.platform).sep;
  return (file) => list.filter((x) => keyOf(file, ctx.platform).startsWith(`${x.dir}${sep}`)).map((x) => x.program);
}

const sameProgram = (a, b) => a.name === b.name && (a.installDir || '') === (b.installDir || '');

// ---------------------------------------------------------------- signs

function signalsOf(ctx, s, info) {
  const status = (s.signature || {}).status;
  const out = [];
  const add = (id, detail) => out.push({ id, ...(detail ? { detail } : {}) });
  const kind = s.path && signable(s.path, ctx.platform);
  // only what is positively known: `unknown` adds nothing, and linux has no signatures to be missing
  const where = { platform: ctx.platform, env: ctx.env || {}, home: ctx.home };
  const unsigned = kind && status === 'unsigned' && ctx.platform !== 'linux' && !H.isPackageSigned(s.path, where);
  const invalid = kind && status === 'invalid';
  const untrusted = kind && status === 'untrusted';
  if (unsigned) add('unsigned');
  if (invalid) add('invalid-signature');
  if (untrusted) add('untrusted-signature');
  if (s.procs.some((p) => p.pathMismatch)) add('path-mismatch');
  if (status === 'valid' && s.procs.some((p) => p.startedAt && info.newest > Date.parse(p.startedAt) + SKEW_MS)) add('changed-after-start');
  if (s.path && H.inDropDir(s.path, where)) add('user-writable-location');
  const like = H.lookalike({ platform: ctx.platform, env: ctx.env, home: ctx.home, path: s.path, name: s.name, signature: s.signature });
  if (like) out.push(like);
  if (s.entries.length && (unsigned || invalid)) add('autostart-unsigned');
  if (unsigned || invalid || untrusted) {
    for (const p of s.ports.filter((x) => exposed(x, ctx.platform)).slice(0, 3)) add('public-listener-unknown', `port ${p.localPort}/${p.proto}`);
  }
  for (const p of s.procs.filter((x) => x.odd)) add('parent-mismatch', `started by ${cleanText(p.parent.name, 100)}`);
  if ((unsigned || untrusted) && info.isNew) add('recent-unrecognized');
  for (const d of s.detections.slice(0, 3)) add('av-detection', cleanText(d.name, 100));
  return out;
}

// ---------------------------------------------------------------- actions

// What Task 18 can switch off, and knows how to put back.
function canDisable(entry) {
  if (entry.enabled !== true) return false;
  if (entry.kind === 'run-key') return !!entry.reenable.approvedKey && !entry.reenable.unnamed;
  return ['startup-folder', 'scheduled-task', 'service', 'launch-agent', 'launch-daemon', 'systemd'].includes(entry.kind);
}

// An entry as it is kept: what reenable.internal matches a line with is for act's own use and goes nowhere.
function shownEntry(e) {
  const { internal, ...reenable } = e.reenable || {};
  return { ...e, reenable };
}

function actionsOf(ctx, s, programs) {
  // nothing of the system is ever acted on
  if (!s.path || H.isSystemPath(s.path, ctx) || H.isOsVendor(s.signature)) return [];
  const out = [];
  const entries = s.entries.filter(canDisable).map(shownEntry);
  if (entries.length) out.push({ type: 'disable-autostart', reversible: true, entries });
  const mismatch = s.procs.some((p) => p.pathMismatch);
  if (!mismatch && !s.gone) {
    const refused = isProtected(s.path, {
      platform: ctx.platform, home: ctx.home, env: ctx.env || {}, scope: ctx.scope, finding: { kind: 'autostart', actions: [] }, individuallyPicked: true, action: 'quarantine-file',
    });
    if (!refused.protected) out.push({ type: 'quarantine-file', reversible: true, path: s.path });
  }
  const running = s.procs.filter((p) => !mismatch && p.pid > 4 && p.startedAt).slice(0, MAX_PROCESSES);
  if (running.length) {
    const processes = running.map((p) => ({ pid: p.pid, startedAt: p.startedAt }));
    out.push({ type: 'stop-process', reversible: false, path: s.path, ...processes[0], processes });
  }
  const uninstall = programs.map(buildAction).find(Boolean);
  if (uninstall) out.push(uninstall);
  return out;
}

// ---------------------------------------------------------------- findings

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

// ---------------------------------------------------------------- the scan

async function scanSecurity(ctx, { progress = () => {}, avScan = false, collectors = {} } = {}) {
  const run = { ...COLLECTORS, ...collectors };
  const notes = [];
  const results = await gather(ctx, run, progress);
  const empty = { items: [], failed: [], detections: [], programs: [] };
  const value = (key) => (results.get(key) || {}).value || empty;
  for (const q of QUERIES) {
    const r = results.get(q.key);
    if (r.error) notes.push(`${q.what} not ${q.part}: the check failed (${message(r.error)}).`);
    else if (r.value.failed.length) notes.push(`${q.what} not fully ${q.part} (${r.value.failed.map((f) => cleanText(f, 200)).join('; ')}).`);
  }
  const procs = value('processes').items;
  const ports = value('ports').items;
  const entries = value('persistence').items;
  const recent = value('recent').items;
  const programs = value('programs').programs || [];
  let av = (results.get('av') || {}).value || null;
  let detections = value('av').detections;

  if (avScan) {
    progress('running the antivirus quick scan, which can take several minutes');
    try {
      const scan = await run.avScan(ctx);
      detections = [...detections, ...scan.detections.filter((d) => !detections.some((x) => x.id === d.id && x.path === d.path))];
      av = { ...av, detections, scan, summary: [av && av.summary, scan.summary].filter(Boolean).join('. ') };
      if (!scan.complete) notes.push(`The antivirus quick scan was not complete (${scan.failed.join('; ')}).`);
    } catch (e) {
      notes.push(`The antivirus quick scan was not done: it failed (${message(e)}).`);
    }
  }

  // ---- which files are looked at
  const subjects = makeSubjects(ctx);
  const byPid = new Map(procs.map((p) => [p.pid, p]));
  const network = new Set();
  const listed = entries.filter((e) => e.enabled !== false && e.kind !== 'shell-rc');
  const entryFiles = new Map(); // key -> path
  let nameless = 0;
  for (const e of listed) {
    const files = filesOf(e, ctx.platform);
    if (e.networkPath) network.add(files[0] || e.name);
    else if (!files.length) nameless++;
    else {
      for (const f of files) {
        const why = pathRefusal(f, ctx.platform);
        if (why === 'network') network.add(f);
        else if (!why) entryFiles.set(keyOf(f, ctx.platform), f);
      }
    }
  }

  progress(`checking the signatures of ${new Set([...procs.map((p) => p.path).filter(Boolean), ...entryFiles.values()]).size} program files`);
  const running = new Set(procs.filter((p) => p.path).map((p) => keyOf(p.path, ctx.platform)));
  const signed = await signAll(ctx, run, procs, [...entryFiles].filter(([key, f]) => !running.has(key) && signable(f, ctx.platform)).map(([, f]) => f));

  for (const p of signed.procs) {
    if (p.signature.reason === 'network') network.add(p.path);
    const parent = byPid.get(p.ppid);
    const s = subjects.of(p.path, p.name);
    s.procs.push({ ...p, ...(parent ? { parent: { pid: parent.pid, name: parent.name } } : {}), odd: oddParent(p, parent) });
    if (p.signature.status !== 'unknown' || !s.signature) s.signature = p.signature;
  }
  for (const [key, file] of entryFiles) {
    const seen = await lookAt(ctx, file);
    if (seen.gone && !running.has(key)) continue;
    subjects.of(file);
  }
  for (const e of listed) {
    if (e.networkPath) continue;
    for (const f of new Set(filesOf(e, ctx.platform).map((x) => keyOf(x, ctx.platform)))) {
      const s = subjects.map.get(f);
      if (s) s.entries.push(e);
    }
  }
  let goneDetections = 0;
  for (const d of detections) {
    if (!d.path || pathRefusal(d.path, ctx.platform) || (await lookAt(ctx, d.path)).gone) goneDetections++;
    else subjects.of(d.path).detections.push(d);
  }
  const newFiles = new Set();
  for (const item of recent) {
    if (item.type !== 'executable') continue;
    newFiles.add(keyOf(item.path, ctx.platform));
    // a new file nothing runs is looked at only when its name imitates the system's
    if (H.lookalike({ platform: ctx.platform, env: ctx.env, home: ctx.home, path: item.path, name: item.name })) subjects.of(item.path);
  }

  // signatures for the files that no running process answered for
  const rest = [...subjects.map.values()].filter((s) => s.path && !s.signature && signable(s.path, ctx.platform));
  const missing = rest.filter((s) => !signed.map.has(s.path)).map((s) => s.path);
  if (missing.length) {
    for (const r of await limited(deal(missing).map((group) => () => run.signatures(group, ctx)))) {
      for (const [p, sig] of r.map) signed.map.set(p, sig);
      signed.failed.push(...r.failed);
    }
  }
  for (const s of rest) s.signature = signed.map.get(s.path);

  // ---- ports
  let unowned = 0;
  for (const port of ports) {
    const owner = byPid.get(port.pid);
    const s = owner && subjects.map.get(owner.path ? keyOf(owner.path, ctx.platform) : `name:${String(owner.name).toLowerCase()}`);
    if (s) s.ports.push(port);
    if (exposed(port, ctx.platform) && (port.ownerUnknown || (port.pid && !(owner && owner.path)))) unowned++;
  }

  // ---- judging
  const holding = programsHolding(ctx, programs);
  const isNewProgram = (p) => recent.some((r) => r.type === 'program' && !String(r.publisher || '').trim() && sameProgram(r, p));
  const findings = [];
  const covered = [];
  for (const s of subjects.map.values()) {
    const seen = s.path ? await lookAt(ctx, s.path) : {};
    s.gone = !!seen.gone;
    const owners = s.path ? holding(s.path) : [];
    const info = { newest: seen.newest || 0, isNew: (!!s.path && newFiles.has(s.key)) || owners.some(isNewProgram) };
    const signals = signalsOf(ctx, s, info);
    const judged = H.judge({ platform: ctx.platform, env: ctx.env, home: ctx.home, path: s.path, signature: s.signature, installed: owners.length > 0 }, signals);
    if (!judged) continue;
    const fresh = owners.filter((p) => recent.some((r) => r.type === 'program' && sameProgram(r, p)));
    covered.push(...fresh);
    findings.push(fileFinding(ctx, s, signals, judged, fresh));
  }
  const others = otherFindings(ctx, { extensions: value('extensions').items, hosts: value('hosts').items, entries });
  findings.push(...others.findings, ...await programFindings(ctx, recent, programs, covered));
  findings.sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity));

  // ---- who runs what was found
  const pids = [...new Set(findings.flatMap((f) => (f.evidence.processes || []).map((p) => p.pid)))].slice(0, MAX_OWNERS);
  if (ctx.platform === 'win32' && pids.length) {
    let users = new Map();
    try {
      users = await run.owners(pids, ctx);
    } catch {
      // the user stays null
    }
    for (const p of findings.flatMap((f) => f.evidence.processes || [])) p.user = users.get(p.pid) || null;
  }

  // ---- what was not judged
  if (signed.failed.length) notes.push(`Signature checks were incomplete (${signed.failed.map((f) => cleanText(f, 200)).join('; ')}).`);
  const unexamined = procs.filter((p) => !p.path).length;
  if (unexamined) notes.push(`${plural(unexamined, 'running program')} could not be examined: the file cannot be read${ctx.isAdmin ? '' : ' without administrator rights'}.`);
  if (unowned) notes.push(`${plural(unowned, 'open port')} belong${unowned === 1 ? 's' : ''} to programs that could not be examined.`);
  if (nameless) notes.push(`${plural(nameless, 'startup entry names', 'startup entries name')} no program file that could be checked.`);
  const flagged = new Set(findings.flatMap((f) => (f.evidence.autostart || []).map((e) => `${e.location}|${e.name}`)));
  const unsure = listed.filter((e) => (e.chained || e.uncertain || e.userClass) && !e.networkPath && filesOf(e, ctx.platform).length && !flagged.has(`${e.location}|${e.name}`)).length;
  if (unsure) notes.push(`${plural(unsure, 'startup entry is', 'startup entries are')} not fully understood, so ${unsure === 1 ? 'it was' : 'they were'} neither cleared nor flagged.`);
  if (network.size) notes.push(`${plural(network.size, 'file')} on the network ${network.size === 1 ? 'was' : 'were'} not checked.`);
  if (goneDetections) notes.push(`${plural(goneDetections, 'antivirus detection names', 'antivirus detections name')} no file that is there now; see your antivirus for what it did.`);
  if (others.hidden) notes.push(`${plural(others.hidden, 'more hosts file line')} not listed.`);

  return { findings, avStatus: av, needsAdmin: value('persistence').needsAdmin || [], partial: notes.length > 0, notes };
}

module.exports = { scanSecurity, OWNER_SCRIPT };
