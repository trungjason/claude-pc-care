'use strict';
// The whole security scan (spec 8): every collector, at most four asking at once; then the signatures of the
// programs found; then one finding per program file (with its processes, ports, startup entries and install), per
// odd extension, hosts line and shell start-up line. Read-only: nothing is stopped, moved or switched off here.
// A query that fails costs only its own part, and is said in `notes`.
//   scanSecurity(ctx, { progress, avScan, collectors }) -> { findings, avStatus, needsAdmin, partial, notes }
const { listProcessesDetailed, signProcesses } = require('./processes');
const { listPortsDetailed } = require('./ports');
const { listPersistenceDetailed } = require('./persistence');
const { recentInstallsDetailed } = require('./recent');
const { listExtensionsDetailed } = require('./extensions');
const { hostsEntriesDetailed } = require('./hosts');
const { avStatus, avQuickScan } = require('./av');
const H = require('./heuristics');
const { libOf, keyOf, extensionOf, signable, lookAt, exposed } = require('./files');
const { programsHolding, sameProgram } = require('./actions');
const { fileFinding, otherFindings, programFindings } = require('./findings');
const { listProgramsDetailed } = require('../disk/programs');
const { runTool, parseJson } = require('../disk/lastused');
const { signatureOfDetailed, pathRefusal } = require('../../signature');
const { winPsEnv } = require('../../exec');
const { SEVERITIES } = require('../../findings');
const { cleanText } = require('../../text');

const AT_ONCE = 4;
// files a signature check takes at once: a large program takes many seconds, and a check has a time limit
const SIGNATURE_GROUP = 12;
const SKEW_MS = 2000;
const MAX_OWNERS = 100;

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
