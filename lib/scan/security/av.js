'use strict';
// The antivirus the system has (spec 8.1). avStatus only reads; avQuickScan starts a scan and is for when the
// user asked for one. Nothing here turns protection on or off, updates or removes anything.
//   avStatus(ctx) -> { engine, enabled, upToDate?, lastScan?, detections, complete, failed: string[], summary }
//   avQuickScan(ctx) -> { ran, finished, exitCode, clean, detections, complete, failed, summary }
// detections: { id?, name, at, active?, path? | command? } (active: Defender says the threat is still there): path only when the record names one file, else the masked text.
// engine null or enabled null with complete false means "could not be checked", never "no antivirus".
// clean: true only when a scan finished and every recorded detection, before and after, could be told apart
// and none is new; false when it found something; null when there is no usable answer. `summary` is the one line lib/report.js prints.
const path = require('path');
const { runPs, runTool, parseJson, envGet, PS_HEADER } = require('../disk/lastused');
const { maskSecrets } = require('../../mask');
const { cleanWin } = require('./command');
const { MAX_PATH } = require('../../clean-path');
const { pathRefusal } = require('../../signature');
const { cleanText, showText } = require('../../text');
const { fsOf } = require('./common');

const STATUS_MS = 60000;
const SCAN_MS = 15 * 60000;
const MAX_LIST = 16 << 20;
const MAX_DETECTIONS = 100;
const SKEW_MS = 60000;
const DEFENDER = 'Microsoft Defender';
// exact names: others have "defender" in theirs
const DEFENDER_NAMES = new Set(['windows defender', 'microsoft defender', 'microsoft defender antivirus', 'windows defender antivirus']);

const AV_SCRIPT = [
  ...PS_HEADER,
  '$status = $null; $detections = $null; $products = $null',
  // the `else` matters: a function that gives nothing is written as {} by ConvertTo-Json
  "function Format-Time($d) { if ($d) { $d.ToUniversalTime().ToString('o') } else { $null } }",
  "try { $s = Get-MpComputerStatus -ErrorAction Stop; $status = [pscustomobject]@{ enabled = $s.AntivirusEnabled; realTime = $s.RealTimeProtectionEnabled; mode = [string]$s.AMRunningMode; signatureAge = $s.AntivirusSignatureAge; quickScan = (Format-Time $s.QuickScanEndTime); fullScan = (Format-Time $s.FullScanEndTime) } } catch { }",
  'try { $names = @{}; $active = @{}; foreach ($t in @(Get-MpThreat -ErrorAction Stop)) { $names[[string]$t.ThreatID] = $t.ThreatName; $active[[string]$t.ThreatID] = $t.IsActive }; $detections = @(Get-MpThreatDetection -ErrorAction Stop | ForEach-Object { [pscustomobject]@{ id = [string]$_.DetectionID; name = $names[[string]$_.ThreatID]; active = [bool]$active[[string]$_.ThreatID]; resources = @($_.Resources); at = (Format-Time $_.InitialDetectionTime) } }) } catch { }',
  "try { $products = @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction Stop | ForEach-Object { [pscustomobject]@{ name = $_.displayName; state = $_.productState } }) } catch { }",
  'ConvertTo-Json -InputObject ([pscustomobject]@{ status = $status; detections = $detections; products = $products }) -Compress -Depth 4',
].join('\n');

const count = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;

function statusResult({ engine, enabled, word, upToDate, lastScan, detections = [], detectionsKnown = true, failed = [], note }) {
  const out = {
    engine, enabled, ...(upToDate === undefined ? {} : { upToDate }), ...(lastScan ? { lastScan } : {}),
    detections, complete: failed.length === 0, failed,
  };
  const parts = [];
  if (engine) {
    parts.push(`${engine}: ${word || (enabled === true ? 'on' : enabled === false ? 'off' : 'state unknown')}`);
    if (upToDate !== undefined) parts.push(`definitions ${upToDate ? 'up to date' : 'out of date'}`);
    if (lastScan) parts.push(`last scan ${lastScan.slice(0, 10)}`);
    parts.push(detectionsKnown ? count(detections.length, 'recorded detection') : 'detections not checked');
  } else {
    parts.push(out.complete ? 'No antivirus found' : 'Antivirus not checked');
  }
  if (note) parts.push(note);
  out.summary = `${parts.join(', ')}${out.complete ? '' : ` (not fully checked: ${failed.join(', ')})`}`;
  return out;
}

// ---------------------------------------------------------------- win32

// SecurityCenter2's productState: these two nibbles are long-observed, not documented. null without a state.
const nibble = (state, shift) => (Number.isInteger(state) ? (state >> shift) & 0xf : null);
const productOn = (state) => (nibble(state, 12) === null ? null : nibble(state, 12) === 1);
const productCurrent = (state) => (nibble(state, 4) === null ? undefined : nibble(state, 4) === 0);

const timeOf = (t) => (typeof t === 'string' && Number.isFinite(Date.parse(t)) ? new Date(t).toISOString() : null);

// A row for every detection: one per thing it names, or one without any.
function defenderDetections(records) {
  const out = [];
  for (const d of records) {
    const base = {
      ...(d && typeof d.id === 'string' && d.id ? { id: cleanText(d.id) } : {}),
      name: showText(d && d.name) || 'unnamed threat',
      at: timeOf(d && d.at),
      ...(d && d.active === true ? { active: true } : {}),
    };
    const resources = [].concat((d && d.resources) || []).filter((r) => typeof r === 'string' && r);
    if (resources.length === 0) out.push(base);
    for (const r of resources) {
      const m = /^([A-Za-z]+):_(.*)$/s.exec(r);
      const kind = m ? m[1].toLowerCase() : '';
      const value = m ? m[2] : r;
      // only a file resource that is one path is a path; a command line or a registry key is masked text
      const file = /file$/.test(kind) || !m ? cleanWin(value, false) : undefined;
      out.push({ ...base, ...(file ? { path: cleanText(file, MAX_PATH) } : { command: maskSecrets(value) }) });
    }
  }
  // newest first, and those without a time before all: they must not be cut off
  return out.sort((a, b) => (b.at || '~').localeCompare(a.at || '~'));
}

// -> { status, rows (every detection row), known, failed, products }
async function winRead(ctx) {
  const r = await runPs(ctx, AV_SCRIPT, STATUS_MS, { maxOutput: MAX_LIST });
  const j = r.ok ? parseJson(r.out) : { ok: false };
  const v = j.ok && j.value && typeof j.value === 'object' ? j.value : {};
  const failed = [];
  const status = v.status && typeof v.status === 'object' ? v.status : null;
  if (!status) failed.push('Defender status');
  const known = Array.isArray(v.detections);
  if (!known) failed.push('Defender detections');
  if (!Array.isArray(v.products)) failed.push('installed antivirus list');
  return { status, rows: known ? defenderDetections(v.detections) : [], known, failed, products: Array.isArray(v.products) ? v.products : [] };
}

function statusOf({ status, rows, known, failed: unread, products }) {
  const failed = [...unread];
  if (rows.length > MAX_DETECTIONS) failed.push(`${rows.length} detections, only the newest ${MAX_DETECTIONS} are listed`);
  const detections = rows.slice(0, MAX_DETECTIONS);
  const others = products.filter((p) => p && p.name && !DEFENDER_NAMES.has(String(p.name).trim().toLowerCase()));
  const other = others.find((p) => productOn(p.state) === true) || others.find((p) => productOn(p.state) === null) || (status ? null : others[0]);
  const active = !!status && status.enabled === true && !/passive/i.test(status.mode || '');
  const base = { detections, detectionsKnown: known, failed };
  // another product that is on, or may be, is what protects the PC
  if (other) {
    const name = cleanText(other.name);
    failed.push(`${name}: its detections and scans are not read`);
    const defender = !status ? null : active ? 'Microsoft Defender also on' : 'Microsoft Defender off, which is normal with another antivirus';
    const recorded = detections.length ? `${count(detections.length, 'detection')} recorded by Microsoft Defender` : null;
    return statusResult({
      ...base, engine: name, enabled: productOn(other.state), upToDate: productCurrent(other.state), detectionsKnown: false,
      note: [defender, recorded].filter(Boolean).join(', '),
    });
  }
  if (!status) return statusResult({ ...base, engine: null, enabled: null });
  const scans = [status.quickScan, status.fullScan].map(timeOf).filter(Boolean).sort();
  return statusResult({
    ...base,
    engine: DEFENDER,
    enabled: status.enabled === true && status.realTime === true,
    upToDate: Number.isFinite(status.signatureAge) ? status.signatureAge <= 7 : undefined,
    lastScan: scans[scans.length - 1],
  });
}

// The newest MpCmdRun.exe: updates put it under ProgramData, and the Program Files copy stays old.
async function mpCmdRun(ctx) {
  const env = ctx.env || {};
  const platform = path.win32.join(envGet(env, 'ProgramData') || 'C:\\ProgramData', 'Microsoft', 'Windows Defender', 'Platform');
  const fs = fsOf(ctx);
  let versions = [];
  try {
    versions = (await fs.promises.readdir(platform)).map(String).sort((a, b) => b.localeCompare(a, 'en', { numeric: true }));
  } catch {
    // no updated platform: the copy in Program Files
  }
  for (const v of versions) {
    const tool = path.win32.join(platform, v, 'MpCmdRun.exe');
    try {
      if ((await fs.promises.stat(tool)).isFile()) return tool;
    } catch {
      // not in this one
    }
  }
  return path.win32.join(envGet(env, 'ProgramFiles') || 'C:\\Program Files', 'Windows Defender', 'MpCmdRun.exe');
}

// ---------------------------------------------------------------- scan results

function scanResult({ ran, finished = ran, exitCode = null, clean = null, detections = [], failed = [], engine }) {
  const summary = clean === true ? `${engine} quick scan: no threats found`
    : clean === false ? `${engine} quick scan: found threats (${count(detections.length, 'item')} listed)`
      : `No usable scan result, so nothing was ruled out (${failed.join(', ')})`;
  return { ran, finished, exitCode, clean, detections, complete: failed.length === 0, failed, summary };
}

async function scanCommand(ctx, cmd, args) {
  try {
    return await ctx.exec.run(cmd, args, { timeoutMs: SCAN_MS, maxOutput: MAX_LIST });
  } catch {
    return { code: -1, stdout: '', error: 'threw' };
  }
}

// -> { ran, finished, why }: a scan that ran out of time did run.
function outcome(r) {
  if (r.error) return { ran: false, finished: false, why: r.error === 'ENOENT' ? 'quick scan: the scanner was not found' : 'quick scan: could not be run' };
  return r.timedOut ? { ran: true, finished: false, why: 'quick scan: did not finish in time' } : { ran: true, finished: true };
}

const readable = (row) => !!row.id && !!row.at;
const keyOfRow = (row) => `${row.id}|${row.at}`;

async function winScan(ctx) {
  const started = ctx.now instanceof Date ? ctx.now.getTime() : Date.now();
  const before = await winRead(ctx);
  const r = await scanCommand(ctx, await mpCmdRun(ctx), ['-Scan', '-ScanType', '1']);
  const after = await winRead(ctx);
  const old = new Set(before.rows.map(keyOfRow));
  const found = after.rows.filter((row) => (before.known && row.id && !old.has(keyOfRow(row))) || Date.parse(row.at) >= started - SKEW_MS);
  const { ran, finished, why } = outcome(r);
  const base = { ran, finished, exitCode: r.code, detections: found.slice(0, MAX_DETECTIONS), engine: DEFENDER };
  if (found.length > 0) return scanResult({ ...base, clean: false });
  if (why) return scanResult({ ...base, failed: [why] });
  // exit 2 is "threats found" and also "the scan failed": without a new detection it cannot be told which
  if (r.code === 2) return scanResult({ ...base, failed: ['quick scan: it reported threats or an error, and no new detection says which; see Windows Security'] });
  if (r.code !== 0) return scanResult({ ...base, failed: [`quick scan: exit ${r.code}`] });
  if (!before.known || !after.known) return scanResult({ ...base, failed: ['Defender detections could not be read before and after the scan'] });
  if (!before.rows.every(readable) || !after.rows.every(readable)) {
    return scanResult({ ...base, failed: ['a recorded detection has no readable time or id, so a new one cannot be ruled out'] });
  }
  return scanResult({ ...base, clean: true });
}

// ---------------------------------------------------------------- darwin

async function darwinStatus(ctx) {
  const failed = [];
  const history = await runTool(ctx, 'system_profiler', ['SPInstallHistoryDataType'], { maxOutput: MAX_LIST, timeoutMs: STATUS_MS });
  let version = null;
  // sections are indented four spaces, their values six
  for (const block of history.out.split(/^ {4}(?=\S)/m)) {
    const m = /^XProtect[^\n]*:\s*$[\s\S]*?^\s+Version:\s*(\S+)/m.exec(block);
    if (m && (version === null || m[1].localeCompare(version, 'en', { numeric: true }) > 0)) version = m[1];
  }
  if (version === null) failed.push('XProtect version');
  const gate = await runTool(ctx, 'spctl', ['--status'], { anyExit: true });
  const said = `${gate.out}\n${gate.stderr || ''}`;
  const enabled = /assessments enabled/.test(said) ? true : /assessments disabled/.test(said) ? false : null;
  if (enabled === null) failed.push('Gatekeeper status');
  failed.push('XProtect keeps no list of detections');
  const out = statusResult({ engine: 'XProtect', enabled, detectionsKnown: false, failed });
  const gatekeeper = enabled === null ? 'not checked' : enabled ? 'on' : 'off';
  out.summary = `XProtect (definitions version ${version || 'not checked'}), Gatekeeper ${gatekeeper}, detections not recorded`;
  return out;
}

// ---------------------------------------------------------------- linux

async function linuxStatus(ctx) {
  const r = await runTool(ctx, 'clamscan', ['--version']);
  if (r.absent) return statusResult({ engine: null, enabled: false, note: 'ClamAV is not installed' });
  if (!r.ok) return statusResult({ engine: null, enabled: null, failed: [`ClamAV: ${r.why}`] });
  // an on-demand scanner: installed says nothing about protection being on
  return statusResult({ engine: 'ClamAV', enabled: null, word: 'installed', detectionsKnown: false, failed: ['ClamAV keeps no list of detections'] });
}

async function linuxScan(ctx) {
  const version = await runTool(ctx, 'clamscan', ['--version']);
  if (!version.ok) return scanResult({ ran: false, failed: [version.absent ? 'ClamAV is not installed' : `ClamAV: ${version.why}`] });
  if (!ctx.home || pathRefusal(ctx.home, 'linux')) return scanResult({ ran: false, failed: ['home folder unknown'] });
  const r = await scanCommand(ctx, 'clamscan', ['-r', '--infected', ctx.home]);
  const { ran, finished, why } = outcome(r);
  const detections = [];
  for (const line of String(r.stdout).split(/\r?\n/)) {
    const m = /^(.*): (\S+) FOUND$/.exec(line);
    if (m && detections.length < MAX_DETECTIONS) detections.push({ path: cleanText(m[1], 300), name: showText(m[2]), at: null });
  }
  const base = { ran, finished, exitCode: r.code, detections, engine: 'ClamAV' };
  if (r.code === 1 || detections.length > 0) return scanResult({ ...base, clean: false });
  if (why) return scanResult({ ...base, failed: [why] });
  if (r.code !== 0) return scanResult({ ...base, failed: [`quick scan: exit ${r.code}, some files were not scanned`] });
  return scanResult({ ...base, clean: true });
}

async function avStatus(ctx) {
  const read = { win32: async (c) => statusOf(await winRead(c)), darwin: darwinStatus, linux: linuxStatus }[ctx.platform];
  return read ? read(ctx) : statusResult({ engine: null, enabled: null, failed: [`unsupported platform: ${ctx.platform}`] });
}

async function avQuickScan(ctx) {
  const scan = { win32: winScan, linux: linuxScan }[ctx.platform];
  return scan ? scan(ctx) : scanResult({ ran: false, failed: ['this system has no scan that can be started'] });
}

module.exports = { avStatus, avQuickScan, AV_SCRIPT };
