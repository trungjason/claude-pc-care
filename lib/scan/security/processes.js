'use strict';
// Running processes (spec 8.1). Read-only: it lists what the OS reports; it never touches a process.
//   listProcessesDetailed(ctx) -> { items, complete, failed: string[], unreadable }
//   listProcesses(ctx)         -> its items
// Proc = { pid, ppid, name, path, commandLine, user, startedAt, deleted? }
//   path, commandLine: null when they can't be read (counted in `unreadable`; that says nothing about signing).
//   ppid: null when the process under that id started after the child (ids are reused). user: null on win32.
//   deleted (linux): the program file was removed or replaced after it started.
// `complete` is false, and `failed` says why, when a query failed, was cut or printed junk: an empty list is
// always a failed query, never "nothing running". Command lines and user names can hold secrets, so they stay
// in the rows: nothing here logs them.
const nodeFs = require('fs');
const path = require('path');
const { runPs, runTool, parseJson, PS_HEADER } = require('../disk/lastused');

const MAX_LIST = 16 << 20; // long command lines overrun the default 1 MB cap
const C_DATES = { LC_ALL: '', LC_TIME: 'C' }; // lstart is locale-dependent; the character set stays as it is
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

const PROCESS_SCRIPT = [
  ...PS_HEADER,
  // a failed query prints an object with an error count instead of the list, never an empty list
  "try { $rows = @(Get-CimInstance -ClassName Win32_Process -ErrorAction Stop | ForEach-Object { [pscustomobject]@{ ProcessId = $_.ProcessId; ParentProcessId = $_.ParentProcessId; Name = $_.Name; ExecutablePath = $_.ExecutablePath; CommandLine = $_.CommandLine; CreationDate = $(if ($_.CreationDate) { $_.CreationDate.ToUniversalTime().ToString('o') } else { $null }) } }); ConvertTo-Json -InputObject @($rows) -Compress } catch { ConvertTo-Json -InputObject ([pscustomobject]@{ errors = 1 }) -Compress }",
].join('\n');

const text = (v) => (typeof v === 'string' && v ? v : null);

function isoOf(value) {
  const d = new Date(value || NaN);
  return Number.isNaN(d.getTime()) ? null : d.toISOString();
}

const failure = (why) => ({ items: [], complete: false, failed: [why], unreadable: 0 });

async function readWin(ctx) {
  const r = await runPs(ctx, PROCESS_SCRIPT, 60000, { maxOutput: MAX_LIST });
  const j = r.ok ? parseJson(r.out) : { ok: false };
  if (!j.ok || !Array.isArray(j.value)) return failure(`Win32_Process: ${r.why || 'query failed'}`);
  const items = [];
  let bad = 0;
  let unreadable = 0;
  for (const p of j.value) {
    if (!p || !Number.isInteger(p.ProcessId)) {
      bad++;
      continue;
    }
    const row = {
      pid: p.ProcessId,
      ppid: Number.isInteger(p.ParentProcessId) ? p.ParentProcessId : null,
      name: text(p.Name) || '',
      path: text(p.ExecutablePath),
      commandLine: text(p.CommandLine),
      user: null,
      startedAt: isoOf(p.CreationDate),
    };
    if (row.path === null || row.commandLine === null) unreadable++;
    items.push(row);
  }
  return { items, complete: bad === 0, failed: bad ? ['Win32_Process: unreadable rows'] : [], unreadable };
}

// "Mon Dec  7 09:05:03 2026", local time, as ps prints lstart in a C locale.
const LSTART = /^\s*(\d+)\s+(\d+)\s+(\S+)\s+[A-Z][a-z]{2}\s+([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d\d):(\d\d):(\d\d)\s+(\d{4})(?:\s+(.*?))?\s*$/;

// Two calls: in one, a path with spaces in `comm` can't be told from the arguments that follow it.
async function readPs(ctx, userColumn) {
  const ps = (columns) => runTool(ctx, 'ps', ['-ax', '-ww', '-o', columns], { env: C_DATES, maxOutput: MAX_LIST });
  const [main, names] = await Promise.all([ps(`pid=,ppid=,${userColumn},lstart=,args=`), ps('pid=,comm=')]);
  if (!main.ok) return failure(`ps: ${main.why}`);
  const comm = new Map();
  for (const line of names.out.split(/\r?\n/)) {
    const m = /^\s*(\d+)\s+(.*?)\s*$/.exec(line);
    if (m) comm.set(Number(m[1]), m[2]);
  }
  const items = [];
  let bad = 0;
  for (const line of main.out.split(/\r?\n/)) {
    if (!line.trim()) continue;
    const m = LSTART.exec(line);
    const month = m ? MONTHS.indexOf(m[4]) : -1;
    if (month < 0) {
      bad++;
      continue;
    }
    const pid = Number(m[1]);
    const started = new Date(Number(m[9]), month, Number(m[5]), Number(m[6]), Number(m[7]), Number(m[8]));
    items.push({
      pid, ppid: Number(m[2]), name: comm.get(pid) || '', path: null, commandLine: text(m[10]), user: m[3], startedAt: isoOf(started),
    });
  }
  if (items.length === 0) return failure('ps: no readable rows');
  const failed = [];
  if (bad) failed.push('ps: unreadable lines');
  if (!names.ok) failed.push(`ps names: ${names.why}`);
  return { items, complete: failed.length === 0, failed, unreadable: 0 };
}

async function readDarwin(ctx) {
  const r = await readPs(ctx, 'user=');
  for (const p of r.items) {
    // macOS prints the executable's path as `comm`
    if (p.name.startsWith('/')) {
      p.path = p.name;
      p.name = path.posix.basename(p.name);
    }
  }
  return r;
}

async function readLinux(ctx) {
  const r = await readPs(ctx, 'user:32=');
  const fs = ctx.fs || nodeFs;
  for (const p of r.items) {
    try {
      const link = await fs.promises.readlink(`/proc/${p.pid}/exe`);
      p.path = link.replace(/ \(deleted\)$/, '');
      if (p.path !== link) p.deleted = true;
    } catch (e) {
      // ENOENT: a kernel thread, or it has exited
      if (e.code === 'EACCES' || e.code === 'EPERM') r.unreadable++;
    }
  }
  return r;
}

// A parent counts only when it started before the child: otherwise its id was reused.
function dropReusedParents(items) {
  const started = new Map(items.map((p) => [p.pid, p.startedAt]));
  for (const p of items) {
    if (p.ppid === null || !started.has(p.ppid)) continue;
    const parent = started.get(p.ppid);
    if (p.ppid === p.pid || !parent || !p.startedAt || parent > p.startedAt) p.ppid = null;
  }
}

async function listProcessesDetailed(ctx) {
  const read = { win32: readWin, darwin: readDarwin, linux: readLinux }[ctx.platform];
  if (!read) return failure(`unsupported platform: ${ctx.platform}`);
  const r = await read(ctx);
  if (r.items.length === 0 && r.complete) return failure('process query returned nothing');
  dropReusedParents(r.items);
  return r;
}

const listProcesses = async (ctx) => (await listProcessesDetailed(ctx)).items;

module.exports = { listProcesses, listProcessesDetailed, PROCESS_SCRIPT };
