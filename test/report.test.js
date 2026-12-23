'use strict';
// Report rendering: bytes, disk report (fixture), security report, act summary.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const { formatBytes, renderDisk, renderSecurity, renderActSummary } = require('../lib/report');

const GB = 2 ** 30;
const gb = (x) => Math.round(x * GB);
const ACT = [{ type: 'quarantine', reversible: true }];

function f(id, tier, size, title, over) {
  return { id, skill: 'disk-cleanup', kind: 'k', category: 'c', title, paths: [], sizeBytes: size, tier, reasons: [], actions: tier === 'handsoff' ? [] : ACT, ...over };
}

test('formatBytes', () => {
  assert.equal(formatBytes(0), '0 B');
  assert.equal(formatBytes(1023), '1023 B');
  assert.equal(formatBytes(1024), '1.0 KB');
  assert.equal(formatBytes(1536), '1.5 KB');
  assert.equal(formatBytes(50 * 2 ** 20), '50.0 MB');
  assert.equal(formatBytes(gb(12.1)), '12.1 GB');
  assert.equal(formatBytes(2 ** 40), '1.0 TB');
  assert.equal(formatBytes(5000 * 2 ** 40), '5000.0 TB');
  assert.equal(formatBytes(-5), '0 B');
});

const diskFixture = () => [
  f('a000000001', 'safe', gb(12.1), 'npm / pip / NuGet caches'),
  f('a000000002', 'safe', gb(6.0), 'Windows Temp + browser caches'),
  f('a000000003', 'safe', gb(3.3), 'Thumbnail cache + crash dumps'),
  f('b000000001', 'check', gb(9.2), 'Leftovers: C:\\ProgramData\\OldApp  (no installed program matches)'),
  f('b000000002', 'check', gb(7.1), 'Old installers in Downloads (>90 days)'),
  f('b000000003', 'check', gb(2.6), 'Old Docker images'),
  f('c000000001', 'yours', gb(5.4), 'Unused program: Foo Studio (last run ~14 months ago, confidence: medium)'),
  f('c000000002', 'yours', gb(2.5), 'Large old file: archive.iso'),
  f('d000000001', 'handsoff', gb(12), 'hiberfil.sys', { reasons: ['how to turn hibernation off, if you want'] }),
  f('e000000001', 'safe', 0, '~\\AppData\\Roaming\\x9svc.exe: unsigned, auto-starts', { kind: 'suspicious-hint', tier: undefined, actions: [] }),
];

test('renderDisk matches the fixture (handsoff excluded from sums, hints after tiers)', () => {
  const want = fs.readFileSync(path.join(__dirname, 'fixtures', 'report-disk.txt'), 'utf8').replace(/\r\n/g, '\n').replace(/\n$/, '');
  const got = renderDisk({ scope: 'D:\\', findings: diskFixture(), needsAdmin: [], partial: false });
  assert.equal(got, want);
});

test('renderDisk: empty tiers are skipped, needs-admin and partial lines appear', () => {
  const out = renderDisk({
    scope: ['C:\\', 'D:\\'],
    findings: [f('a000000001', 'safe', gb(1), 'Temp')],
    needsAdmin: ['Windows Update cleanup', { title: 'Prefetch' }],
    partial: true,
  });
  assert.match(out, /^C:\\, D:\\ scan: 1\.0 GB reclaimable/);
  assert.ok(!/CHECK FIRST|YOUR CALL|HANDS OFF/.test(out));
  assert.match(out, /Needs admin:\n {3}- Windows Update cleanup\n {3}- Prefetch/);
  assert.equal(out.split('\n')[1], 'Not everything was checked:');
});

test('renderDisk: nothing found', () => {
  assert.equal(renderDisk({ scope: 'D:\\', findings: [], needsAdmin: [], partial: false }), 'D:\\ scan: 0 B reclaimable');
});

test('renderDisk renders roll-ups like any item and omits no-size handsoff size', () => {
  const out = renderDisk({
    scope: 'C:\\',
    findings: [f('r000000001', 'safe', 20 * 2 ** 20, '2 smaller caches items', { kind: 'rollup' }), f('h1', 'handsoff', 0, 'WinSxS', { reasons: ['use DISM'] })],
    needsAdmin: [],
    partial: false,
  });
  assert.match(out, /^ {3}20\.0 MB {2}2 smaller caches items \[r000000001\]$/m);
  assert.match(out, /^ {3}WinSxS → use DISM$/m);
});

test('renderSecurity groups by severity in order and ends with the footer', () => {
  const FOOT = 'This is not an antivirus verdict. Nothing here means the machine is clean.';
  const sec = (id, severity, title, reasons, innocent) => ({
    id, skill: 'security-scan', kind: 'k', category: 'c', title, paths: [], sizeBytes: 0, severity, reasons, innocent, actions: [],
  });
  const out = renderSecurity({
    findings: [
      sec('l1', 'look', 'Odd thing', ['unusual port'], 'a dev server'),
      sec('m1', 'likely', 'svch0st.exe', ['name imitates a system binary', 'runs from Temp'], 'a renamed test binary'),
      sec('s1', 'suspicious', 'x9svc.exe', ['unsigned'], 'an in-house tool'),
    ],
    avStatus: 'Defender: on, no detections',
  });
  assert.ok(out.endsWith(FOOT));
  assert.ok(out.indexOf('Likely malicious') < out.indexOf('Suspicious'));
  assert.ok(out.indexOf('Suspicious') < out.indexOf('Worth a look'));
  assert.match(out, /Why: name imitates a system binary; runs from Temp/);
  assert.match(out, /Could be innocent if: a renamed test binary/);
  assert.match(out, /\[m1\]/);
  assert.match(out, /Defender: on, no detections/);
});

test('renderSecurity with no findings still ends with the footer', () => {
  const out = renderSecurity({ findings: [], avStatus: null });
  assert.match(out, /No findings/);
  assert.ok(out.endsWith('This is not an antivirus verdict. Nothing here means the machine is clean.'));
});

test('renderActSummary', () => {
  assert.equal(
    renderActSummary({ freedBytes: 1536, heldBytes: 2 ** 20, skipped: [] }),
    'Freed now: 1.5 KB · Held in quarantine: 1.0 MB',
  );
  assert.equal(
    renderActSummary({ freedBytes: 0, heldBytes: 0, skipped: [{ id: 'a1', reason: 'in-use' }, { id: 'b2', reason: 'changed' }] }),
    'Freed now: 0 B · Held in quarantine: 0 B\nSkipped (2):\n   a1: in-use\n   b2: changed',
  );
});

test('renderActSummary: deleting for good is never offered for a security finding', () => {
  const text = renderActSummary({ freedBytes: 0, heldBytes: 0, skipped: [{ id: 'a1', reason: 'no-quarantine', security: true }] });
  assert.match(text, /a1: no-quarantine \(.*it is still in its place\)/);
  assert.doesNotMatch(text, /delete/);
});

test('renderDisk: findings with no action are shown with their size but not counted as reclaimable', () => {
  const how = 'Clear it by hand: in Xcode open Settings > Locations';
  const out = renderDisk({
    scope: 'C:\\',
    findings: [
      f('a000000001', 'safe', gb(2), 'npm cache'),
      f('a000000002', 'safe', gb(5), 'Xcode DerivedData', { actions: [], reasons: [how, 'rebuilds'] }),
      f('b000000001', 'check', gb(1), 'Old thing', { actions: [], reasons: ['by hand too'] }),
    ],
    needsAdmin: [],
    partial: false,
  });
  assert.match(out, /^C:\\ scan: 2\.0 GB reclaimable$/m);
  assert.match(out, /^🟢 SAFE: rebuilds itself \(2\.0 GB, plus 5\.0 GB to clear by hand\)$/m);
  assert.match(out, /^🟡 CHECK FIRST \(1\.0 GB to clear by hand\)$/m);
  const line = out.split('\n').find((l) => l.includes('Xcode DerivedData'));
  assert.match(line, /5\.0 GB/);
  assert.match(line, /\[by hand\]/);
  assert.ok(line.includes(how), line);
  assert.ok(!line.includes('[a000000002]'), 'no id: it cannot be picked');
  // by-hand items come after the ones pc-care can act on, within the tier
  assert.ok(out.indexOf('npm cache') < out.indexOf('Xcode DerivedData'));
});

test('renderDisk: a roll-up of by-hand items is marked too, and a tier of only by-hand items says so', () => {
  const out = renderDisk({
    scope: 'C:\\',
    findings: [f('r000000001', 'safe', gb(1), '2 smaller developer cache items', { kind: 'rollup', actions: [], reasons: ['Clear it by hand: a | Clear it by hand: b'] })],
    needsAdmin: [],
    partial: false,
  });
  assert.match(out, /scan: 0 B reclaimable/);
  assert.match(out, /\[by hand\].*Clear it by hand: a/);
});
