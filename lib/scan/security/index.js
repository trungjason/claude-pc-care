'use strict';
// The whole security scan (spec 8): every collector, at most four asking at once; then the signatures of the
// programs found; then one finding per program file (with its processes, ports, startup entries and install), and
// the findings of findings.js. Read-only: nothing is stopped, moved or switched off here.
// What was not judged is said: `notes` counts it by kind, `notChecked` ({ name, why }) names what could not be
// judged, and `partial` is set where something could have been hidden by it.
//   scanSecurity(ctx, { progress, avScan, collectors }) -> { findings, avStatus, needsAdmin, partial, notes, notChecked }
const path = require('path');
const { listProcessesDetailed, signProcesses } = require('./processes');
const { listPortsDetailed } = require('./ports');
const { listPersistenceDetailed } = require('./persistence');
const { recentInstallsDetailed } = require('./recent');
const { listExtensionsDetailed } = require('./extensions');
const { hostsEntriesDetailed } = require('./hosts');
const { avStatus, avQuickScan } = require('./av');
const H = require('./heuristics');
const { SCRIPTS, libOf, keyOf, extensionOf, signable, namedKind, lookAt, exposed } = require('./files');
const { suspect, overlong } = require('./suspect');
const { winCommand, baseName } = require('./command');
const { programsHolding, sameProgram } = require('./actions');
const { fileFinding, commandFinding, detectionFinding, otherFindings, programFindings } = require('./findings');
const { listProgramsDetailed } = require('../disk/programs');
const { runTool, parseJson } = require('../disk/lastused');
const { signatureOfDetailed, pathRefusal } = require('../../signature');
const { runsOthers, takesValue } = require('../../interpreters');
const { winPsEnv } = require('../../exec');
const { SEVERITIES } = require('../../findings');
const { showText } = require('../../text');
const { maskSecrets } = require('../../mask');

const AT_ONCE = 4;
// files a signature check takes at once: a large program takes many seconds, and a check has a time limit
const SIGNATURE_GROUP = 12;
const SKEW_MS = 2000;
const MAX_OWNERS = 100;
const MAX_NAMED = 10;
// programs that are told what to run by their command line: the file they run is judged too
const HOSTS = new Set([...H.DATA.scriptHosts, 'rundll32', 'regsvr32']);
// programs whose own command line can be the sign
const COMMAND_READERS = new Set([...HOSTS, 'cmd', 'bash', 'sh', 'zsh', 'dash']);
// libraries these load are images, whatever their names
const LOADERS = new Set(['rundll32', 'regsvr32', 'svchost']);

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
  return new Map(j.ok && Array.isArray(j.value) ? j.value.filter((o) => o && o.user).map((o) => [o.pid, showText(o.user, 200)]) : []);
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
const message = (e) => showText(e && e.message, 300);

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
const filesOf = (entry, platform) => [entry.path, entry.target, ...(entry.mentions || []).filter((p) => namedKind(p, platform))]
  .filter((p) => typeof p === 'string' && p);

// How a file is run, which decides whether its having no signature says something: { image, runners }.
function howRun() {
  const map = new Map();
  return {
    get: (key) => map.get(key) || {},
    add(key, { image = false, runner } = {}) {
      const how = map.get(key) || { image: false, runners: new Set() };
      how.image ||= image;
      if (runner) how.runners.add(runner);
      map.set(key, how);
    },
  };
}

function entryRuns(entry, file, key, platform) {
  const same = (p) => !!p && keyOf(p, platform) === key;
  const runner = entry.path ? baseName(entry.path) : '';
  // a service's library is loaded; a script it hands to another program is not
  if (same(entry.target)) return { runner, image: LOADERS.has(runner) || (entry.kind === 'service' && !SCRIPTS.has(extensionOf(file))) };
  if (!same(entry.path)) return {};
  const ext = extensionOf(file);
  // a script named as the program itself: Windows hands it to its script host (a .ps1 it does not run)
  if (platform === 'win32' && ext !== 'ps1' && H.DATA.hostSignedKinds.includes(ext)) return { runner: ext === 'hta' ? 'mshta' : 'wscript' };
  return { image: !SCRIPTS.has(ext) };
}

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

// ---------------------------------------------------------------- running command lines

// A script by its name; what an interpreter is given first is one too, whatever its name.
const SCRIPT_NAMED = new RegExp(`\\.(${[...SCRIPTS, 'mjs', 'cjs', 'pyc', 'pyz', 'bash', 'zsh', 'ksh', 'fish', 'command', 'scpt', 'applescript'].join('|')})$`, 'i');
const SCRIPT_FIRST = /^(-?(sh|bash|zsh|dash|ksh|fish)|(python|pythonw|py|pyw|perl|wperl|ruby|rubyw|php|lua|tclsh|wish|node|osascript)[\d.]*)$/;
// what follows these is code or the name of a module, not a file
const CODE_NEXT = (shell) => (shell ? /^-[a-z]*c[a-z]*$/i : /^(-[a-z]*[cem]|-p|--eval|--print)$/i);
const SYSTEM_SHARE = /^\/usr\/share\//;

// Does this interpreter or shell run a script that nothing here has judged? Only told for the count of such: a script
// in a folder of the system, and pc-care itself, are not among them.
function namesScript(ctx, name, p) {
  const line = String(p.commandLine).trim();
  const after = p.path && line.startsWith(`${p.path} `) ? line.slice(p.path.length) : line.replace(/^("[^"]*"|\S+)/, '');
  const words = after.split(process.argv[1]).join('').split(String(process.argv[1]).replace(/\\/g, '/')).join('').match(/"[^"]*"|\S+/g) || [];
  const named = words.flatMap((w) => [w, ...w.split(/\s+/)]).map((w) => w.replace(/^["'`(]+|["'`);,&|]+$/g, '')).filter((w) => SCRIPT_NAMED.test(w));
  if (SCRIPT_FIRST.test(name)) {
    const code = CODE_NEXT(/^-?\w*sh$/.test(name));
    for (let i = 0; i < words.length && !code.test(words[i]); i++) {
      if (takesValue(name, words[i])) i++;
      else if (!words[i].startsWith('-')) {
        named.push(words[i].replace(/^["']|["']$/g, ''));
        break;
      }
    }
  }
  return named.some((f) => f && !H.isSystemPath(f, ctx) && !(ctx.platform !== 'win32' && SYSTEM_SHARE.test(path.posix.normalize(f))));
}

// The interpreter or shell a process is: by its name or, as a script can name its process, by its program file.
const hostOf = (p, platform) => [p.name, p.path && libOf(platform).basename(p.path)].map(stemOf).find((n) => COMMAND_READERS.has(n) || SCRIPT_FIRST.test(n) || runsOthers(n));

// What the running interpreters, script hosts and shells are told to do. -> { targets: [[pid, file, host]], suspects,
// unjudged, long, network }. The command lines are read here and not kept; pc-care's own queries are left out.
function readHosts(ctx, procs) {
  const out = { targets: [], suspects: [], unjudged: [], long: [], network: [] };
  for (const p of procs) {
    const name = hostOf(p, ctx.platform);
    if (!p.commandLine || p.pid === process.pid || p.ppid === process.pid || !name) continue;
    const reads = COMMAND_READERS.has(name);
    const what = reads ? suspect(p.commandLine) : null;
    if (what && p.path) out.suspects.push({ pid: p.pid, what });
    if (!what && reads && overlong(p.commandLine)) out.long.push(p);
    if (ctx.platform !== 'win32' || !HOSTS.has(name)) {
      if (!what && namesScript(ctx, name, p)) out.unjudged.push(p);
      continue;
    }
    const run = winCommand(p.commandLine, ctx.env || {});
    const why = run.target && pathRefusal(run.target, ctx.platform);
    if (why === 'network') out.network.push(run.target);
    else if (run.target && !why) out.targets.push([p.pid, run.target, name]);
    else if (!what && toldSomething(name, p.commandLine)) out.unjudged.push(p);
  }
  return out;
}

// Has the command line more than the program and its switches? A library named without a folder is Windows' own.
function toldSomething(name, line) {
  const rest = String(line).replace(/^\s*("[^"]*"|\S+)/, '').trim();
  if (name === 'rundll32' || name === 'regsvr32') return /[\\/]/.test(rest.replace(/(^|\s)\/[\w:]+/g, ''));
  return rest.split(/\s+/).some((word) => word && !/^[-/]/.test(word));
}

// ---------------------------------------------------------------- subjects

const stemOf = (name) => String(name || '').toLowerCase().replace(/\.(exe|com)$/, '');

// the browser's own pipes, which carry the messages
const PIPES = /(\s*[<>]\s*\\\\\.\\pipe\\(LOCAL\\)?[\w.-]+)+$/i;
const ORIGIN = String.raw`"?(chrome-extension|moz-extension)://[\w-]+/?"?(\s+--parent-window=\d+)?`;
// the helper itself: one path that chains nothing. Quotes do not keep a shell from reading what is inside them;
// the one folder of Windows with parentheses in its name is let through.
const FILE = (end) => String.raw`(?:"(?:[^"&|;<>$()\x60]|\\Program Files \(x86\)\\)*${end}"|[^\s"&|;<>$()\x60]+${end})`;
// a browser starting the helper of one of its extensions: the helper, then who asks, and nothing chained
const NATIVE = new RegExp(`^${FILE('')}\\s+${ORIGIN}$`, 'i');
// macOS and Linux show a command line without its quotes: a helper path with spaces
const NATIVE_PATH = new RegExp(`^/(?:(?!\\s-|://)[^;&|\`$<>()"'])+\\s+${ORIGIN}$`, 'i');
const FIREFOX = new RegExp(`^${FILE('')}\\s+${FILE(String.raw`\.json`)}\\s+(?:[\\w.+-]+@[\\w.-]+|\\{[0-9a-f-]+\\})$`, 'i');
const POSIX_SHELL = /^(sh|bash|zsh|dash|ksh|fish)$/;
const XDG = /^(\/(usr\/)?(local\/)?bin\/)?xdg-(open|settings|mime)(\s+[^;&|`$<>()]*)?$/;

// Is this shell's command line one of the two ordinary reasons a browser has to start one? Read where the program
// stands, not anywhere in the text.
function browserHelper(commandLine) {
  const line = String(commandLine || '').trim();
  if (/[\r\n]/.test(line)) return false; // a second line is a second command
  const [first, program] = /^("[^"]*"|\S+)\s*/.exec(line) || ['', ''];
  const [switches] = /^(([-/][a-z](?=\s))\s+)*/i.exec(line.slice(first.length));
  let rest = line.slice(first.length + switches.length);
  // the pipes stand after or inside the quotes that wrap the whole command
  rest = rest.replace(PIPES, '');
  if (rest.startsWith('""') && rest.endsWith('"')) rest = rest.slice(1, -1).replace(PIPES, '');
  // what a POSIX shell gets after -c is a command to read, not a helper to start
  const command = POSIX_SHELL.test(baseName(program.replace(/"/g, ''))) && /-c\s/.test(switches);
  if (!command && (NATIVE.test(rest) || NATIVE_PATH.test(rest) || FIREFOX.test(rest))) return true;
  return XDG.test(rest.replace(/^(["'])(.*)\1$/, '$2'));
}

// A document program or a browser that started a shell, unless it is the browser's own ordinary way.
function oddParent(child, parent) {
  const { names, browsers, children } = H.DATA.parents;
  if (!parent || !children.includes(stemOf(child.name))) return false;
  const by = stemOf(parent.name);
  if (browsers.includes(by)) return !browserHelper(child.commandLine);
  return names.includes(by);
}

function makeSubjects(ctx) {
  const map = new Map();
  return {
    map,
    of(file, name) {
      const key = file ? keyOf(file, ctx.platform) : `name:${String(name).toLowerCase()}`;
      if (!map.has(key)) map.set(key, { key, path: file || null, name: file ? libOf(ctx.platform).basename(file) : name, procs: [], hosted: [], scriptHosts: [], entries: [], ports: [], detections: [] });
      return map.get(key);
    },
  };
}

// ---------------------------------------------------------------- signs

const UNKNOWN = { status: 'unknown', reason: 'not-cleared' };
const APPIMAGE = /^\/tmp\/\.mount_[^/]+\//;

// A file that changed after it was started, or a process that is not the file at its path: what is signed there
// is not what runs, so a good signature clears nothing.
function clearing(s, info) {
  const changed = s.procs.some((p) => p.startedAt && info.newest > Date.parse(p.startedAt) + SKEW_MS);
  const trusted = !changed && !s.procs.some((p) => p.pathMismatch);
  const signature = s.signature || UNKNOWN;
  return { changed, signature: !trusted && signature.status === 'valid' ? UNKNOWN : signature };
}

function signalsOf(ctx, s, info, cleared) {
  const status = (s.signature || {}).status;
  const out = [];
  const add = (id, detail) => out.push({ id, ...(detail ? { detail } : {}) });
  const kind = s.path && signable(s.path, ctx.platform, s.how);
  const ext = s.path ? extensionOf(s.path) : '';
  // only what is positively known: `unknown` adds nothing, and linux has no signatures to be missing
  const where = { platform: ctx.platform, env: ctx.env || {}, home: ctx.home };
  const unsigned = kind && status === 'unsigned' && ctx.platform !== 'linux' && !H.isPackageSigned(s.path, where);
  const invalid = kind && status === 'invalid';
  const untrusted = kind && status === 'untrusted';
  const started = s.entries.length > 0;
  const scriptInTemp = started && SCRIPTS.has(ext) && H.inTempDir(s.path, where);
  const loose = ctx.platform === 'linux' && (s.signature || {}).reason === 'not-packaged' && (started || s.procs.length > 0) && H.inTempDir(s.path, where);
  if (unsigned) add('unsigned');
  if (invalid) add('invalid-signature');
  if (untrusted) add('untrusted-signature');
  if (s.procs.some((p) => p.pathMismatch)) add('path-mismatch');
  if (status === 'valid' && cleared.changed) add('changed-after-start');
  if (scriptInTemp) add('script-autostart-from-temp');
  // in no package and in a temporary folder is one thing, the folder being anyone's to write to another
  if (loose) add('unpackaged-in-temp');
  // that one already says where it is
  // and of an AppImage, which mounts itself below /tmp, the place says nothing more
  if (!scriptInTemp && !(loose && APPIMAGE.test(s.path)) && s.path && H.inDropDir(s.path, where)) add('user-writable-location');
  const like = H.lookalike({ platform: ctx.platform, env: ctx.env, home: ctx.home, path: s.path, name: s.name, signature: cleared.signature });
  if (like) out.push(like);
  // an invalid signature says this itself; a PowerShell script is ordinarily unsigned
  if (started && (unsigned || untrusted) && (ext !== 'ps1' || s.how.image)) add('autostart-unsigned');
  if (unsigned || invalid || untrusted) {
    for (const p of s.ports.filter((x) => exposed(x, ctx.platform)).slice(0, 3)) add('public-listener-unknown', `port ${p.localPort}/${p.proto}`);
  }
  for (const p of s.procs.filter((x) => x.odd)) add('parent-mismatch', `started by ${showText(p.parent.name, 100)}`);
  if ((unsigned || untrusted) && info.isNew) add('recent-unrecognized');
  for (const d of s.detections.slice(0, 3)) add(H.detectionSign(d.name), showText(d.name, 100));
  return out;
}

// ---------------------------------------------------------------- what was not judged

const named = (names) => {
  const all = [...new Set(names)];
  return `${all.slice(0, MAX_NAMED).join(', ')}${all.length > MAX_NAMED ? ` and ${all.length - MAX_NAMED} more` : ''}`;
};

// A program that runs, listens or starts by itself and should have a signature that could not be read. A path that
// is no file, a deleted one and linux's "in no package" are said or judged elsewhere.
const seen = (s) => !!s.path && (s.procs.length || s.hosted.length || s.entries.length || s.ports.length) > 0;
// Linux: nothing says who made a file that belongs to no package.
const unpackaged = (ctx, s) => ctx.platform === 'linux' && seen(s) && (s.signature || {}).reason === 'not-packaged';
function unread(ctx, s) {
  if (!seen(s)) return false;
  if (!signable(s.path, ctx.platform, s.how)) return false;
  const { status = 'unknown', reason } = s.signature || {};
  return status === 'unknown' && !['network', 'path-mismatch', 'deleted', 'not-packaged', 'no-path'].includes(reason);
}

// ---------------------------------------------------------------- the scan

async function scanSecurity(ctx, { progress = () => {}, avScan = false, collectors = {} } = {}) {
  const run = { ...COLLECTORS, ...collectors };
  const notes = [];
  const notChecked = [];
  let hidden = false;
  // `hides`: something harmful could be behind what this note says was not looked at
  const say = (text, hides = true) => {
    notes.push(text);
    hidden ||= hides;
  };
  const skip = (name, why, more) => notChecked.push({ name: showText(name, 150), why, ...more });
  const results = await gather(ctx, run, progress);
  const empty = { items: [], failed: [], detections: [], programs: [] };
  const value = (key) => (results.get(key) || {}).value || empty;
  for (const q of QUERIES) {
    const r = results.get(q.key);
    if (r.error) say(`${q.what} not ${q.part}: the check failed (${message(r.error)}).`);
    else if (r.value.failed.length) say(`${q.what} not fully ${q.part} (${r.value.failed.map((f) => showText(f, 200)).join('; ')}).`);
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
      if (!scan.complete) say(`The antivirus quick scan was not complete (${scan.failed.join('; ')}).`);
    } catch (e) {
      say(`The antivirus quick scan was not done: it failed (${message(e)}).`);
    }
  }

  // ---- which files are looked at, and how each is run
  const subjects = makeSubjects(ctx);
  const byPid = new Map(procs.map((p) => [p.pid, p]));
  const network = new Set();
  const how = howRun();
  const listed = entries.filter((e) => e.enabled !== false && e.kind !== 'shell-rc');
  const files = new Map(); // key -> path: what entries and script hosts name
  let nameless = 0;
  for (const e of listed) {
    const own = filesOf(e, ctx.platform);
    if (e.networkPath) network.add(own[0] || e.name);
    else if (!own.length) nameless++;
    else {
      for (const f of own) {
        const why = pathRefusal(f, ctx.platform);
        if (why === 'network') network.add(f);
        else if (!why) {
          const key = keyOf(f, ctx.platform);
          files.set(key, f);
          how.add(key, entryRuns(e, f, key, ctx.platform));
        }
      }
    }
  }
  const hosts = readHosts(ctx, procs);
  for (const f of hosts.network) network.add(f);
  for (const [, file, runner] of hosts.targets) {
    const key = keyOf(file, ctx.platform);
    files.set(key, file);
    how.add(key, { runner, image: LOADERS.has(runner) });
  }

  progress(`checking the signatures of ${new Set([...procs.map((p) => p.path).filter(Boolean), ...files.values()]).size} program files`);
  const running = new Set(procs.filter((p) => p.path).map((p) => keyOf(p.path, ctx.platform)));
  const signed = await signAll(ctx, run, procs, [...files].filter(([key, f]) => !running.has(key) && signable(f, ctx.platform, how.get(key))).map(([, f]) => f));

  const rows = new Map(); // pid -> the row as it is used
  for (const p of signed.procs) {
    if (p.signature.reason === 'network') network.add(p.path);
    const parent = byPid.get(p.ppid);
    const s = subjects.of(p.path, p.name);
    const row = { ...p, ...(parent ? { parent: { pid: parent.pid, name: parent.name } } : {}), odd: oddParent(p, parent) };
    rows.set(p.pid, row);
    s.procs.push(row);
    if (p.signature.status !== 'unknown' || !s.signature) s.signature = p.signature;
  }
  const absent = new Set();
  for (const [key, file] of files) {
    if ((await lookAt(ctx, file)).gone && !running.has(key)) absent.add(key);
    else subjects.of(file);
  }
  let missingEntries = 0;
  for (const e of listed) {
    if (e.networkPath) continue;
    const keys = new Set(filesOf(e, ctx.platform).map((x) => keyOf(x, ctx.platform)));
    for (const key of keys) {
      const s = subjects.map.get(key);
      if (s) s.entries.push(e);
    }
    if ([...keys].some((key) => absent.has(key))) missingEntries++;
  }
  const lost = new Map(); // key -> name: scripts that running hosts name and that are not there
  for (const [pid, file, runner] of hosts.targets) {
    const key = keyOf(file, ctx.platform);
    const s = subjects.map.get(key);
    if (!s) lost.set(key, libOf(ctx.platform).basename(file));
    else if (rows.has(pid)) {
      s.hosted.push(rows.get(pid));
      if (H.DATA.scriptHosts.includes(runner) && SCRIPTS.has(extensionOf(file))) s.scriptHosts.push(rows.get(pid));
    }
  }

  const unmatched = [];
  for (const d of detections) {
    if (!d.path || pathRefusal(d.path, ctx.platform) || (await lookAt(ctx, d.path)).gone) unmatched.push(d);
    else subjects.of(d.path).detections.push(d);
  }
  const newFiles = new Map(); // key -> name
  for (const item of recent) {
    if (item.type !== 'executable') continue;
    newFiles.set(keyOf(item.path, ctx.platform), item.name);
    // a new file nothing runs is looked at only when its name imitates the system's (or could, if unsigned)
    const like = H.lookalike({ platform: ctx.platform, env: ctx.env, home: ctx.home, path: item.path, name: item.name, signature: { status: 'unsigned' } });
    if (like) subjects.of(item.path);
  }

  // signatures for the files that no running process answered for
  for (const s of subjects.map.values()) s.how = { ...how.get(s.key), ...(s.procs.length ? { image: true } : {}) };
  const rest = [...subjects.map.values()].filter((s) => s.path && !s.signature && signable(s.path, ctx.platform, s.how));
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
  const isRecent = (p) => recent.some((r) => r.type === 'program' && sameProgram(r, p));
  const isNewProgram = (p) => recent.some((r) => r.type === 'program' && !String(r.publisher || '').trim() && sameProgram(r, p));
  const findings = [];
  const covered = [];
  const unreadable = [];
  const nobodys = []; // of no package, and no finding
  for (const s of subjects.map.values()) {
    const now = s.path ? await lookAt(ctx, s.path) : {};
    s.gone = !!now.gone;
    const owners = s.path ? holding(s.path) : [];
    const info = { newest: now.newest || 0, isNew: (!!s.path && newFiles.has(s.key)) || owners.some(isNewProgram) };
    if (unread(ctx, s)) unreadable.push(s.name);
    const cleared = clearing(s, info);
    const signals = signalsOf(ctx, s, info, cleared);
    // anyone can register their own folder as an installed program: that accounts for a file only when the
    // machine-wide list says so (which takes an administrator) or its signature holds
    const installed = owners.length > 0 && (ctx.platform !== 'win32' || cleared.signature.status === 'valid' || owners.some((p) => p.machine));
    const judged = H.judge({
      platform: ctx.platform, env: ctx.env, home: ctx.home, path: s.path, signature: cleared.signature, installed, registered: owners.length > 0, autostart: s.entries.length > 0,
    }, signals);
    if (!judged) {
      if (unpackaged(ctx, s)) nobodys.push(s.name);
      continue;
    }
    covered.push(...owners.filter(isRecent));
    findings.push(fileFinding(ctx, s, signals, judged, { owners, signature: cleared.signature, fileState: now.state }));
  }

  // ---- commands that are a sign by themselves
  const flaggedEntries = new Map(); // one finding for an entry, however many of its actions are a sign
  for (const e of listed.filter((x) => x.suspect)) {
    const key = `${e.kind}|${e.location}|${e.name}`;
    flaggedEntries.set(key, [...(flaggedEntries.get(key) || []), e]);
  }
  for (const group of flaggedEntries.values()) {
    findings.push(commandFinding(ctx, { entries: group, program: group[0].path, what: [...new Set(group.map((e) => e.suspect))] }));
  }
  const byProgram = new Map();
  for (const { pid, what } of hosts.suspects) {
    const row = rows.get(pid);
    if (!row) continue;
    const key = keyOf(row.path, ctx.platform);
    const group = byProgram.get(key) || { program: row.path, procs: [], what: [] };
    group.procs.push(row);
    if (!group.what.includes(what)) group.what.push(what);
    byProgram.set(key, group);
  }
  for (const group of byProgram.values()) findings.push(commandFinding(ctx, group));

  // ---- threats still active with no file here
  const judgedThreats = new Set([...subjects.map.values()].flatMap((s) => s.detections.map((d) => d.name)));
  const active = new Map();
  for (const d of unmatched) {
    if (d.active && !judgedThreats.has(d.name)) active.set(d.name, [...(active.get(d.name) || []), d]);
  }
  for (const [name, list] of active) findings.push(detectionFinding(ctx, name, list));

  const others = otherFindings(ctx, { extensions: value('extensions').items, hosts: value('hosts').items, entries });
  findings.push(...others.findings, ...await programFindings(ctx, recent, programs, covered));
  // an id names one finding: two with the same words get a number, the same one every scan
  const seenIds = new Map();
  for (const f of findings) {
    const n = (seenIds.get(f.id) || 0) + 1;
    seenIds.set(f.id, n);
    if (n > 1) f.id = `${f.id}-${n}`;
  }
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
  if (signed.failed.length) say(`Signature checks were incomplete (${signed.failed.map((f) => showText(f, 200)).join('; ')}).`);
  if (unreadable.length) {
    const names = unreadable.map((n) => showText(n, 100)).sort();
    for (const n of names) skip(n, 'signature could not be read');
    const who = names.length === 1 ? '1 program that runs, listens or starts by itself' : `${names.length} programs that run, listen or start by themselves`;
    say(`${who}: signature could not be read: ${named(names)}.`);
  }
  if (nobodys.length) {
    const names = nobodys.map((n) => showText(n, 100)).sort();
    for (const n of names) skip(n, 'belongs to no package of the system, so nothing says who made it');
    const who = names.length === 1 ? '1 program that runs, listens or starts by itself belongs' : `${names.length} programs that run, listen or start by themselves belong`;
    say(`${who} to no package of the system, so nothing says who made ${names.length === 1 ? 'it' : 'them'}: ${named(names)}.`);
  }
  const unexamined = procs.filter((p) => !p.path);
  for (const name of new Set(unexamined.map((p) => p.name).filter(Boolean))) skip(name, 'running, and its file cannot be read');
  if (unexamined.length) say(`${plural(unexamined.length, 'running program')} could not be examined: the file cannot be read${ctx.isAdmin ? '' : ' without administrator rights'}.`);
  const deleted = procs.filter((p) => p.path && p.deleted);
  for (const p of deleted) skip(p.name, 'running, and its file was deleted or replaced');
  if (deleted.length) say(`${plural(deleted.length, 'running program')} not checked: the file was deleted or replaced after starting.`);
  if (unowned) say(`${plural(unowned, 'open port')} belong${unowned === 1 ? 's' : ''} to programs that could not be examined.`);
  if (lost.size) {
    const names = [...lost.values()].map((n) => showText(n, 100));
    for (const n of names) skip(n, 'a running script host names it, and it is not there');
    say(`${plural(names.length, 'script a running script host names is', 'scripts running script hosts name are')} not there, so ${names.length === 1 ? 'it was' : 'they were'} not checked: ${named(names)}.`);
  }
  const unjudged = hosts.unjudged.map((p) => showText(p.name, 100));
  for (const p of hosts.unjudged) skip(p.name, 'running a command that was not judged', { pid: p.pid, command: maskSecrets(p.commandLine) });
  if (unjudged.length) say(`${plural(unjudged.length, 'running script host')} given a command that was not judged: ${named(unjudged)}.`);
  const long = [...listed.filter((e) => e.overlong && !e.suspect), ...hosts.long];
  for (const x of long) skip(x.name, 'its command is too long to be judged whole', x.pid ? { pid: x.pid, command: maskSecrets(x.commandLine) } : {});
  if (long.length) say(`${plural(long.length, 'command is', 'commands are')} too long to be judged whole: ${named(long.map((x) => showText(x.name, 100)))}.`);
  const fresh = [...newFiles].filter(([key]) => !subjects.map.has(key));
  if (fresh.length) say(`${plural(fresh.length, 'new program file')} that nothing runs or starts ${fresh.length === 1 ? 'was' : 'were'} not checked.`);
  if (missingEntries) say(`${plural(missingEntries, 'startup entry points', 'startup entries point')} at a file that is not there.`, false);
  if (nameless) say(`${plural(nameless, 'startup entry names', 'startup entries name')} no program file that could be checked.`);
  const flagged = new Set(findings.flatMap((f) => (f.evidence.autostart || []).map((e) => `${e.location}|${e.name}`)));
  const unsure = listed.filter((e) => (e.chained || e.uncertain || e.userClass) && !e.networkPath && filesOf(e, ctx.platform).length && !flagged.has(`${e.location}|${e.name}`));
  if (unsure.length) {
    const names = unsure.map((e) => showText(e.name, 100));
    for (const n of names) skip(n, 'startup entry not fully understood');
    say(`${plural(unsure.length, 'startup entry is', 'startup entries are')} not fully understood, so ${unsure.length === 1 ? 'it was' : 'they were'} neither cleared nor flagged: ${named(names)}.`);
  }
  if (network.size) say(`${plural(network.size, 'file')} on the network ${network.size === 1 ? 'was' : 'were'} not checked.`);
  if (unmatched.length) {
    const threats = unmatched.map((d) => showText(d.name, 100));
    say(`${plural(unmatched.length, 'antivirus detection names', 'antivirus detections name')} no file that is there now (${named(threats)}); see your antivirus for what it did.`);
  }
  if (others.hidden) say(`${plural(others.hidden, 'more hosts file line')} not listed.`);

  return { findings, avStatus: av, needsAdmin: value('persistence').needsAdmin || [], partial: hidden, notes, notChecked };
}

module.exports = { scanSecurity, OWNER_SCRIPT };
