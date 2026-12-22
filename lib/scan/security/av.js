'use strict';
// The antivirus the system has (spec 8.1). avStatus only reads; avQuickScan starts a scan and is for when the
// user asked for one. Nothing here turns protection on or off, updates or removes anything.
//   avStatus(ctx) -> { engine, enabled, upToDate?, lastScan?, detections: [{ path, name, at }], complete,
//                      failed: string[], summary }
//   avQuickScan(ctx) -> { ran, exitCode, clean, detections, complete, failed, summary }
// engine null or enabled null with complete false means "could not be checked", never "no antivirus".
// clean: true only when a scan worked and left no new detection; false when it found something; null when
// there is no usable answer. `summary` is the one line lib/report.js prints.
const path = require('path');
const { runPs, runTool, parseJson, envGet, PS_HEADER } = require('../disk/lastused');
const { pathRefusal } = require('../../signature');
const { cleanText } = require('../../text');
const { fsOf } = require('./common');

const STATUS_MS = 60000;
const SCAN_MS = 15 * 60000;
const MAX_LIST = 16 << 20;
const MAX_DETECTIONS = 100;
const SKEW_MS = 60000;
const DEFENDER = 'Microsoft Defender';

const AV_SCRIPT = [
  ...PS_HEADER,
  '$status = $null; $detections = $null; $products = $null',
  // the `else` matters: a function that gives nothing is written as {} by ConvertTo-Json
  "function Format-Time($d) { if ($d) { $d.ToUniversalTime().ToString('o') } else { $null } }",
  "try { $s = Get-MpComputerStatus -ErrorAction Stop; $status = [pscustomobject]@{ enabled = $s.AntivirusEnabled; realTime = $s.RealTimeProtectionEnabled; mode = [string]$s.AMRunningMode; signatureAge = $s.AntivirusSignatureAge; quickScan = (Format-Time $s.QuickScanEndTime); fullScan = (Format-Time $s.FullScanEndTime) } } catch { }",
  'try { $names = @{}; foreach ($t in @(Get-MpThreat -ErrorAction Stop)) { $names[[string]$t.ThreatID] = $t.ThreatName }; $detections = @(Get-MpThreatDetection -ErrorAction Stop | ForEach-Object { [pscustomobject]@{ name = $names[[string]$_.ThreatID]; resources = @($_.Resources); at = (Format-Time $_.InitialDetectionTime) } }) } catch { }',
  "try { $products = @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction Stop | ForEach-Object { [pscustomobject]@{ name = $_.displayName; state = $_.productState } }) } catch { }",
  'ConvertTo-Json -InputObject ([pscustomobject]@{ status = $status; detections = $detections; products = $products }) -Compress -Depth 4',
].join('\n');

const count = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;

function statusResult({ engine, enabled, upToDate, lastScan, detections = [], detectionsKnown = true, failed = [], note }) {
  const out = {
    engine, enabled, ...(upToDate === undefined ? {} : { upToDate }), ...(lastScan ? { lastScan } : {}),
    detections, complete: failed.length === 0, failed,
  };
  const parts = [];
  if (engine) {
    parts.push(`${engine}: ${enabled === true ? 'on' : enabled === false ? 'off' : 'state unknown'}`);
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

// SecurityCenter2's productState: these two nibbles are long-observed, not documented.
const productOn = (state) => ((Number(state) >> 12) & 0xf) === 1;
const productCurrent = (state) => ((Number(state) >> 4) & 0xf) === 0;

function defenderDetections(rows) {
  const out = [];
  for (const d of rows) {
    for (const r of [].concat((d && d.resources) || [])) {
      out.push({ path: cleanText(String(r).replace(/^[A-Za-z]+:_/, ''), 300), name: cleanText(d.name) || 'unnamed threat', at: typeof d.at === 'string' && d.at ? d.at : null });
    }
  }
  return out.sort((a, b) => String(b.at).localeCompare(String(a.at)));
}

async function winStatus(ctx) {
  const r = await runPs(ctx, AV_SCRIPT, STATUS_MS, { maxOutput: MAX_LIST });
  const j = r.ok ? parseJson(r.out) : { ok: false };
  const v = j.ok && j.value && typeof j.value === 'object' ? j.value : {};
  const failed = [];
  const status = v.status && typeof v.status === 'object' ? v.status : null;
  if (!status) failed.push('Defender status');
  const detectionsKnown = Array.isArray(v.detections);
  if (!detectionsKnown) failed.push('Defender detections');
  if (!Array.isArray(v.products)) failed.push('installed antivirus list');
  const detections = detectionsKnown ? defenderDetections(v.detections).slice(0, MAX_DETECTIONS) : [];
  const others = (Array.isArray(v.products) ? v.products : []).filter((p) => p && p.name && !/defender/i.test(p.name));
  const active = !!status && status.enabled === true && !/passive/i.test(status.mode || '');
  const other = others.find((p) => productOn(p.state)) || (status ? null : others[0]);
  const base = { detections, detectionsKnown, failed };
  if (!active && other) {
    const name = cleanText(other.name);
    failed.push(`${name}: its detections and scans are not read`);
    return statusResult({ ...base, engine: name, enabled: productOn(other.state), upToDate: productCurrent(other.state) });
  }
  if (!status) return statusResult({ ...base, engine: null, enabled: null });
  const scans = [status.quickScan, status.fullScan].filter((t) => typeof t === 'string' && t).sort();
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

function scanResult({ ran, exitCode = null, clean = null, detections = [], failed = [], engine }) {
  const summary = clean === true ? `${engine} quick scan: no threats found`
    : clean === false ? `${engine} quick scan: found threats (${count(detections.length, 'item')} listed)`
      : `No usable scan result, so nothing was ruled out (${failed.join(', ')})`;
  return { ran, exitCode, clean, detections, complete: failed.length === 0, failed, summary };
}

async function scanCommand(ctx, cmd, args) {
  try {
    return await ctx.exec.run(cmd, args, { timeoutMs: SCAN_MS, maxOutput: MAX_LIST });
  } catch {
    return { code: -1, stdout: '', error: 'threw' };
  }
}

const unfinished = (r) => (r.error === 'ENOENT' ? 'quick scan: the scanner was not found' : r.error || r.timedOut ? 'quick scan: did not finish' : null);

async function winScan(ctx) {
  const started = ctx.now instanceof Date ? ctx.now.getTime() : Date.now();
  const r = await scanCommand(ctx, await mpCmdRun(ctx), ['-Scan', '-ScanType', '1']);
  const after = await winStatus(ctx);
  const found = after.detections.filter((d) => Date.parse(d.at) >= started - SKEW_MS);
  const base = { ran: !unfinished(r), exitCode: r.code, detections: found, engine: DEFENDER };
  if (found.length > 0) return scanResult({ ...base, clean: false });
  if (unfinished(r)) return scanResult({ ...base, failed: [unfinished(r)] });
  // exit 2 is "threats found" and also "the scan failed": without a new detection it cannot be told which
  if (r.code === 2) return scanResult({ ...base, failed: ['quick scan: it reported threats or an error, and no new detection says which; see Windows Security'] });
  if (r.code !== 0) return scanResult({ ...base, failed: [`quick scan: exit ${r.code}`] });
  if (after.failed.includes('Defender detections')) return scanResult({ ...base, failed: ['Defender detections could not be read after the scan'] });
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
  return statusResult({ engine: 'ClamAV', enabled: true, detectionsKnown: false, failed: ['ClamAV keeps no list of detections'] });
}

async function linuxScan(ctx) {
  const version = await runTool(ctx, 'clamscan', ['--version']);
  if (!version.ok) return scanResult({ ran: false, failed: [version.absent ? 'ClamAV is not installed' : `ClamAV: ${version.why}`] });
  if (!ctx.home || pathRefusal(ctx.home, 'linux')) return scanResult({ ran: false, failed: ['home folder unknown'] });
  const r = await scanCommand(ctx, 'clamscan', ['-r', '--infected', ctx.home]);
  if (unfinished(r)) return scanResult({ ran: false, failed: [unfinished(r)] });
  const detections = [];
  for (const line of String(r.stdout).split(/\r?\n/)) {
    const m = /^(.*): (\S+) FOUND$/.exec(line);
    if (m && detections.length < MAX_DETECTIONS) detections.push({ path: cleanText(m[1], 300), name: cleanText(m[2]), at: null });
  }
  const base = { ran: true, exitCode: r.code, detections, engine: 'ClamAV' };
  if (r.code === 1 || detections.length > 0) return scanResult({ ...base, clean: false });
  if (r.code !== 0) return scanResult({ ...base, failed: [`quick scan: exit ${r.code}, some files were not scanned`] });
  return scanResult({ ...base, clean: true });
}

async function avStatus(ctx) {
  const read = { win32: winStatus, darwin: darwinStatus, linux: linuxStatus }[ctx.platform];
  return read ? read(ctx) : statusResult({ engine: null, enabled: null, failed: [`unsupported platform: ${ctx.platform}`] });
}

async function avQuickScan(ctx) {
  const scan = { win32: winScan, linux: linuxScan }[ctx.platform];
  return scan ? scan(ctx) : scanResult({ ran: false, failed: ['this system has no scan that can be started'] });
}

module.exports = { avStatus, avQuickScan, AV_SCRIPT };
