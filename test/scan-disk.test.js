'use strict';
// The assembled disk scan (Task 13), the `scan disk` and `report` commands. Everything runs on an in-memory
// win32 home with a fake exec, or on hand-made findings: no real folder is scanned and nothing is run.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const { scanDisk } = require('../lib/scan/disk');
const { isAdmin } = require('../lib/admin');
const { rollUp, validate, TIERS } = require('../lib/findings');
const { renderDisk } = require('../lib/report');
const { main } = require('../bin/pc-care');
const { fakeExec } = require('./helpers/fake-exec');
const { memFs } = require('./helpers/mem-fs');
const { tmpHome } = require('./helpers/tmp');

const NOW = new Date('2026-06-15T12:00:00Z');
const OLD = NOW.getTime() - 400 * 864e5;
const MB = 2 ** 20;
const HOME = ['C:', '\\Users\\alice'].join('');
const H = (rest) => `${HOME}\\${rest}`;

function ctxFor({ files = {}, scope = ['C:\\'], exec, ...over } = {}) {
  return {
    platform: 'win32',
    home: HOME,
    env: {},
    now: NOW,
    exec: exec || fakeExec((cmd, args, opts) => {
      if (cmd === 'powershell.exe' && String(opts.input).includes('Uninstall')) return { stdout: JSON.stringify({ rows: [], errors: 0, missing: 0 }) };
      throw new Error('not answered in this test');
    }),
    fs: memFs(files, { platform: 'win32' }),
    isAdmin: false,
    scope,
    budgetMs: undefined,
    scanStartedAt: Date.now(),
    log: () => {},
    ...over,
  };
}

const FILES = {
  [H('AppData\\Local\\Temp\\old\\a.bin')]: { size: 200 * MB, mtimeMs: OLD },
  [H('Downloads\\one-setup.exe')]: { size: 3 * MB, mtimeMs: OLD },
  [H('Downloads\\two-setup.exe')]: { size: 2 * MB, mtimeMs: OLD },
  'C:\\hiberfil.sys': { size: 100 * MB, mtimeMs: OLD },
};

const QUIET = ['programs', 'caches', 'leftovers', 'downloads', 'buildOutput', 'duplicates', 'largeFiles', 'docker', 'system', 'hints'];
// Every scanner replaced by hand-made results, so the assembly rules are tested on their own.
const only = (results) => Object.fromEntries(QUIET.map((k) => [k, async () => ({ findings: [], ...(results[k] || {}) })]));

let n = 0;
function f(kind, paths, over = {}) {
  n += 1;
  return {
    id: over.id || `id${n}`, skill: 'disk-cleanup', kind, category: kind, title: `${kind} ${n}`, paths, sizeBytes: 100 * MB,
    tier: kind === 'cache' ? 'safe' : 'yours', reasons: ['why'], actions: [{ type: 'quarantine', reversible: true }], ...over,
  };
}

const ids = (r) => r.findings.map((x) => x.id).sort();

test('scanDisk on a fake win32 home: tiers in order, a roll-up, system space shown, nothing fails', async () => {
  const seen = [];
  const r = await scanDisk(ctxFor({ files: FILES }), { progress: (m) => seen.push(m) });
  for (const x of r.findings) assert.deepEqual(validate(x), [], x.title);
  const ranks = r.findings.map((x) => TIERS.indexOf(x.tier));
  assert.deepEqual(ranks, [...ranks].sort((a, b) => a - b));
  const roll = r.findings.find((x) => x.kind === 'rollup');
  assert.equal(roll.members.length, 2);
  // the members stay in the list (approval looks them up)
  for (const id of roll.members) assert.ok(r.findings.some((x) => x.id === id));
  assert.ok(r.findings.some((x) => x.kind === 'cache'));
  assert.ok(r.findings.some((x) => x.kind === 'system' && x.tier === 'handsoff'));
  assert.ok(r.needsAdmin.length > 0);
  assert.ok(Array.isArray(r.notes));
  assert.ok(seen.length >= 8, 'a progress line per step');

  const out = renderDisk({ scope: ['C:\\'], ...r });
  assert.match(out, /smaller old installers items/);
  assert.ok(!out.includes('one-setup.exe'), 'members are not listed next to their roll-up');
  // 200 MB of temp plus 5 MB of installers, each counted once; the hands-off file not at all
  assert.match(out, /scan: 205\.0 MB reclaimable/);
});

test('one scanner failing keeps the others and becomes a note', async () => {
  const scanners = only({ caches: { findings: [f('cache', [H('a')], { id: 'ok' })] } });
  scanners.leftovers = async () => { throw new Error('boom'); };
  const r = await scanDisk(ctxFor(), { scanners });
  assert.deepEqual(ids(r), ['ok']);
  assert.equal(r.partial, true);
  assert.ok(r.notes.some((x) => /leftover/i.test(x) && /boom/.test(x)), r.notes.join('|'));
});

test('scope filter: every path in scope, or the location when there are no paths; programs are not exempt', async () => {
  const scanners = only({
    caches: {
      findings: [
        f('cache', ['D:\\in\\a'], { id: 'in' }),
        f('cache', ['D:\\in\\b', 'C:\\out\\b'], { id: 'half' }),
        f('cache', [], { id: 'loc-in', evidence: { location: 'D:\\in\\bin' } }),
        f('cache', [], { id: 'loc-out', evidence: { location: 'C:\\out' } }),
        f('cache', [], { id: 'nowhere' }),
      ],
    },
    programs: { findings: [f('program', ['C:\\Apps\\x'], { id: 'prog' })] },
  });
  const r = await scanDisk(ctxFor({ scope: ['D:\\in'] }), { scanners });
  assert.deepEqual(ids(r), ['in', 'loc-in']);
  assert.ok(r.notes.some((x) => /^4 items .*outside/.test(x)), r.notes.join('|'));
});

test('no path in two findings: caches beat build output, leftovers, downloads, duplicates, large files and programs', async () => {
  const scanners = only({
    programs: { findings: [f('program', ['C:\\x\\app'], { id: 'prog' })] },
    largeFiles: { findings: [f('large-file', ['C:\\x\\left\\big'], { id: 'large' })] },
    leftovers: { findings: [f('leftover', ['C:\\x\\left'], { id: 'left' }), f('leftover', ['C:\\x\\cache\\sub'], { id: 'inner' })] },
    caches: { findings: [f('cache', ['C:\\x\\cache'], { id: 'cache' }), f('cache', ['C:\\x\\APP\\Cache'], { id: 'appcache' })] },
    buildOutput: { findings: [f('build-output', ['C:\\x\\cache'], { id: 'build' })] },
  });
  const r = await scanDisk(ctxFor(), { scanners });
  assert.deepEqual(ids(r), ['appcache', 'cache', 'left']);
  assert.ok(r.notes.some((x) => /listed once/.test(x)));
});

const dup = (paths, kept, over) => f('duplicate', paths, { id: 'dup', sizeBytes: 60 * MB * paths.length, evidence: { kept }, title: `Duplicate: a (${paths.length} extra copies of 60.0 MB)`, ...over });

test('a duplicate copy offered elsewhere is dropped from the duplicate, and the size follows', async () => {
  const scanners = only({
    leftovers: { findings: [f('leftover', ['C:\\x\\left'], { id: 'left' })] },
    duplicates: { findings: [dup(['C:\\x\\left\\a', 'C:\\x\\other\\a'], 'C:\\x\\keep\\a')] },
  });
  const r = await scanDisk(ctxFor(), { scanners });
  const d = r.findings.find((x) => x.id === 'dup');
  assert.deepEqual(d.paths, ['C:\\x\\other\\a']);
  assert.equal(d.sizeBytes, 60 * MB);
  assert.match(d.title, /1 extra copy /);
});

test('a duplicate is dropped when its kept copy is missing or offered by anything, its own paths included', async () => {
  for (const [name, kept, extra] of [
    ['missing', undefined, []],
    ['inside a leftover folder', 'C:\\x\\left\\a', [f('leftover', ['C:\\x\\left'], { id: 'left' })]],
    ['the kept copy itself offered as a cache', 'C:\\x\\Cache\\a', [f('cache', ['C:\\x\\cache\\a'], { id: 'c' })]],
    ['inside its own paths', 'C:\\x\\other\\a\\b', []],
  ]) {
    const scanners = only({ leftovers: { findings: extra }, duplicates: { findings: [dup(['C:\\x\\other\\a'], kept)] } });
    const r = await scanDisk(ctxFor(), { scanners });
    assert.ok(!r.findings.some((x) => x.id === 'dup'), name);
    assert.ok(r.notes.some((x) => /duplicate/i.test(x)), name);
  }
});

test('a large file whose exact size is inside an offered leftover folder is held back', async () => {
  const files = { [H('left\\data.bin')]: { size: 5000, mtimeMs: OLD } };
  const scanners = only({
    leftovers: { findings: [f('leftover', [H('left')], { id: 'left' })] },
    largeFiles: { findings: [f('large-file', [H('a.iso')], { id: 'same', sizeBytes: 5000 }), f('large-file', [H('b.iso')], { id: 'other', sizeBytes: 6000 })] },
  });
  const r = await scanDisk(ctxFor({ files }), { scanners });
  assert.deepEqual(ids(r), ['left', 'other']);
  assert.ok(r.notes.some((x) => /large file/i.test(x)));
});

test('an unreadable part of a leftover folder keeps the large file and says so; a spent budget holds it back', async () => {
  const files = { [H('left\\sub\\data.bin')]: { size: 5000, mtimeMs: OLD } };
  const results = () => only({
    leftovers: { findings: [f('leftover', [H('left')], { id: 'left' })] },
    largeFiles: { findings: [f('large-file', [H('b.iso')], { id: 'big', sizeBytes: 6000 })] },
  });
  const denied = await scanDisk(ctxFor({ fs: memFs(files, { platform: 'win32', denied: [H('left\\sub')] }) }), { scanners: results() });
  assert.ok(denied.findings.find((x) => x.id === 'big').reasons.some((x) => /could not be read/.test(x)));
  assert.ok(denied.notes.some((x) => /could not be read/.test(x)));

  const spent = await scanDisk(ctxFor({ files, budgetMs: 1000, scanStartedAt: 0, clock: () => 5000 }), { scanners: results() });
  assert.ok(!spent.findings.some((x) => x.id === 'big'));
});

test('a spent time budget names what was not checked, build output among them, near the top of the report', async () => {
  const r = await scanDisk(ctxFor({ files: FILES, budgetMs: 1000, scanStartedAt: 0, clock: () => 5000 }));
  assert.equal(r.partial, true);
  assert.match(r.notes[0], /time budget ran out/i);
  assert.match(r.notes[0], /build output/);
  const out = renderDisk({ scope: ['C:\\'], ...r });
  assert.ok(out.indexOf('build output') < out.indexOf('🟢') || !out.includes('🟢'), out);
  assert.equal(out.split('\n')[1], 'Not everything was checked:');
});

test('information-only findings never count as reclaimable, and empty-bin is never rolled up', async () => {
  const bins = [f('cache', [], { id: 'b1', sizeBytes: MB, category: 'bin', actions: [{ type: 'empty-bin', reversible: false, drive: 'C' }], evidence: { location: 'C:\\x' } }),
    f('cache', [], { id: 'b2', sizeBytes: MB, category: 'bin', actions: [{ type: 'empty-bin', reversible: false, drive: 'D' }], evidence: { location: 'C:\\y' } })];
  assert.equal(rollUp(bins).filter((x) => x.kind === 'rollup').length, 0);
  const scanners = only({ caches: { findings: [...bins, f('cache', ['C:\\x\\info'], { id: 'info', actions: [] })] } });
  const r = await scanDisk(ctxFor(), { scanners });
  assert.match(renderDisk({ scope: ['C:\\'], ...r }), /scan: 2\.0 MB reclaimable/);
});

test('linux uninstalls that need root are listed under "Needs admin" with the command, not as something to approve', async () => {
  const pkg = f('program', [], {
    id: 'pkg', title: 'Unused program: foo', needsAdmin: true, evidence: { location: '/' },
    actions: [{ type: 'uninstall', reversible: false, kind: 'pkg-manager', id: 'foo', command: ['apt-get', 'remove', '-y', 'foo'], name: 'foo' }],
  });
  const ctx = ctxFor({ platform: 'linux', home: '/home/alice', scope: ['/'], fs: memFs({}) });
  const r = await scanDisk(ctx, { scanners: only({ programs: { findings: [pkg] } }) });
  assert.deepEqual(r.findings, []);
  assert.equal(r.needsAdmin.length, 1);
  assert.match(r.needsAdmin[0], /Unused program: foo.*sudo apt-get remove foo$/);
});

test('renderDisk cleans control and bidi characters and keeps the stored values', () => {
  const bad = 'x\u202e\u001b[31my';
  const x = f('cache', ['C:\\a'], { title: bad, actions: [], reasons: [bad] });
  const out = renderDisk({ scope: [bad], findings: [x], needsAdmin: [bad], notes: [bad], partial: true });
  assert.doesNotMatch(out, /[\u202e\u001b]/);
  assert.equal(x.title, bad);
});

test('isAdmin: Windows asks PowerShell; a failed query means no', async () => {
  assert.equal(await isAdmin('win32', fakeExec(() => ({ stdout: 'True\r\n' }))), true);
  assert.equal(await isAdmin('win32', fakeExec(() => ({ stdout: 'False\r\n' }))), false);
  assert.equal(await isAdmin('win32', fakeExec(() => ({ code: 1, stdout: 'True' }))), false);
  assert.equal(await isAdmin('win32', fakeExec({})), false);
  assert.equal(await isAdmin('linux', fakeExec({})), typeof process.getuid === 'function' && process.getuid() === 0);
});

// ---------------------------------------------------------------- the commands

function io(env, over = {}) {
  const out = [];
  const err = [];
  return { env, out, err, stdout: { write: (s) => out.push(s) }, stderr: { write: (s) => err.push(s) }, ...over };
}

const fakeScanCtx = (files) => async (cmdIo, run, { budgetMs, log }) => ctxFor({ files, scope: run.scope, budgetMs, log });

async function startRun(t, skill = 'disk-cleanup') {
  const dir = tmpHome(t);
  const env = { PC_CARE_HOME: dir };
  await main(['run', 'start', '--session', 's1', '--skill', skill, '--scope', 'C:\\'], io(env));
  return { dir, env };
}

test('scan disk and report without a run exit 1 with a plain message', async (t) => {
  const env = { PC_CARE_HOME: tmpHome(t) };
  for (const argv of [['scan', 'disk', '--session', 's1'], ['report', '--session', 's1']]) {
    const c = io(env);
    assert.equal(await main(argv, c), 1);
    assert.match(c.err.join(''), /No open pc-care run for this session/);
  }
});

test('scan: unknown target, bad --budget-s and another skill\'s run are refused', async (t) => {
  const { env } = await startRun(t, 'security-scan');
  const run = async (argv) => {
    const c = io(env, { scanCtx: async () => { throw new Error('must not scan'); } });
    return [await main(argv, c), c.err.join('')];
  };
  for (const argv of [['scan'], ['scan', 'registry', '--session', 's1'], ['scan', 'disk']]) {
    const [code, err] = await run(argv);
    assert.equal(code, 1, argv.join(' '));
    assert.match(err, /usage|--session/i);
  }
  for (const bad of ['0', '-5', 'soon', '']) {
    const [code, err] = await run(['scan', 'disk', '--session', 's1', `--budget-s=${bad}`]);
    assert.equal(code, 1, bad);
    assert.match(err, /--budget-s/);
  }
  const [code, err] = await run(['scan', 'disk', '--session', 's1', '--budget-s']);
  assert.equal(code, 1);
  assert.match(err, /--budget-s/);
  const [code2, err2] = await run(['scan', 'disk', '--session', 's1']);
  assert.equal(code2, 1);
  assert.match(err2, /security-scan run.*disk-cleanup/);
});

test('scan disk writes findings.json, prints the report on stdout and progress on stderr; report re-prints it', async (t) => {
  const { dir, env } = await startRun(t);
  const c = io(env, { scanCtx: fakeScanCtx(FILES) });
  assert.equal(await main(['scan', 'disk', '--session', 's1', '--budget-s', '30'], c), 0);
  assert.match(c.out.join(''), /^C:\\ scan: 205\.0 MB reclaimable/);
  assert.match(c.err.join(''), /^Scanning: /m);
  assert.doesNotMatch(c.out.join(''), /Scanning: /);

  const runs = path.join(dir, 'runs');
  const [runId] = fs.readdirSync(runs);
  assert.deepEqual(fs.readdirSync(path.join(runs, runId)).sort(), ['findings.json', 'run.json']);
  const doc = JSON.parse(fs.readFileSync(path.join(runs, runId, 'findings.json'), 'utf8'));
  assert.deepEqual(Object.keys(doc), ['findings', 'needsAdmin', 'partial', 'notes', 'scannedAt']);

  const text = io(env);
  assert.equal(await main(['report', '--session', 's1'], text), 0);
  assert.equal(text.out.join(''), c.out.join(''));
  const json = io(env);
  assert.equal(await main(['report', '--session', 's1', '--json'], json), 0);
  assert.deepEqual(JSON.parse(json.out.join('')), doc);

  // what was scanned can be approved, through the roll-up id too
  const roll = doc.findings.find((x) => x.kind === 'rollup');
  const plan = io(env);
  assert.equal(await main(['plan', 'approve', '--session', 's1', roll.id], plan), 0, plan.err.join(''));
  assert.match(plan.out.join(''), /in 2 items/);
});

test('report --json escapes what a terminal would act on, and parses back to the same values', async (t) => {
  const { dir, env } = await startRun(t);
  const [runId] = fs.readdirSync(path.join(dir, 'runs'));
  const doc = { findings: [f('cache', ['C:\\a\u202e\u009bb\u{e0041}'])], needsAdmin: [], partial: false, notes: [], scannedAt: NOW.toISOString() };
  fs.writeFileSync(path.join(dir, 'runs', runId, 'findings.json'), JSON.stringify(doc, null, 2));
  const c = io(env);
  assert.equal(await main(['report', '--session', 's1', '--json'], c), 0);
  assert.doesNotMatch(c.out.join(''), /[\u202e\u009b\u{e0041}]/u);
  assert.deepEqual(JSON.parse(c.out.join('')), doc);
});

test('report before a scan says to scan first', async (t) => {
  const { env } = await startRun(t);
  const c = io(env);
  assert.equal(await main(['report', '--session', 's1'], c), 1);
  assert.match(c.err.join(''), /scan first/);
});

test('the usage text documents the <id>@<action> selector', async () => {
  const c = io({});
  await main([], c);
  assert.match(c.err.join(''), /scan disk/);
  assert.match(c.err.join(''), /report/);
  assert.match(c.err.join(''), /<id>@<action>/);
});

// ---------------------------------------------------------------- fix round 1

const { approvePlanDetailed } = require('../lib/plan');
const { startRun: openRunFor, runDir } = require('../lib/runs');
const { spawnSync } = require('child_process');


// Every scanner stubbed except the named ones, which run for real.
const real = (...names) => Object.fromEntries(Object.entries(only({})).filter(([k]) => !names.includes(k)));

const ROT = (s) => s.replace(/[a-z]/gi, (c) => String.fromCharCode(((c.charCodeAt(0) - (c <= 'Z' ? 65 : 97) + 13) % 26) + (c <= 'Z' ? 65 : 97)));
const FILETIME = (ms) => String((BigInt(ms) + 11644473600000n) * 10000n);
const program = (name, dir) => ({ key: name, name, publisher: 'Contoso', version: '1.0', installDate: '20240101', installLocation: dir, estimatedSize: 1000, uninstallString: `"${dir}\\unins000.exe"`, displayIcon: `${dir}\\${name}.exe,0` });
// Registry, UserAssist and running processes answer; everything else does not.
function winExec(rows, { userAssist = [], userAssistFails = false } = {}) {
  return fakeExec((cmd, args, opts) => {
    const s = String(opts.input || '');
    if (cmd === 'powershell.exe' && s.includes('UserAssist')) {
      if (userAssistFails) throw new Error('not answered');
      return { stdout: JSON.stringify(userAssist) };
    }
    if (cmd === 'powershell.exe' && s.includes('Win32_Process')) return { stdout: JSON.stringify(['C:\\Windows\\System32\\svchost.exe']) };
    if (cmd === 'powershell.exe' && s.includes('Uninstall')) return { stdout: JSON.stringify({ rows, errors: 0, missing: 0 }) };
    throw new Error('not answered in this test');
  });
}

test('I2: two small build outputs under Documents keep their own ids, and a tier pick names them', async (t) => {
  const files = {};
  for (const name of ['one', 'two']) {
    const root = H(`Documents\\${name}`);
    for (const rel of ['package.json', 'package-lock.json']) files[`${root}\\${rel}`] = { size: 10, mtimeMs: OLD };
    files[`${root}\\node_modules\\dep\\i.js`] = { size: 20 * MB, mtimeMs: OLD };
  }
  const dirMtimes = { [H('Documents\\one')]: OLD, [H('Documents\\two')]: OLD };
  const ctx = ctxFor({ exec: winExec([]), fs: memFs(files, { platform: 'win32', dirMtimes }) });
  const r = await scanDisk(ctx, { scanners: real('buildOutput') });
  assert.equal(r.findings.length, 2);
  assert.ok(r.findings.every((x) => x.kind === 'build-output' && x.needsOwnId));
  const out = renderDisk({ scope: ['C:\\'], ...r });
  for (const x of r.findings) assert.ok(out.includes(`[${x.id}]`));

  const env = { PC_CARE_HOME: tmpHome(t) };
  const run = openRunFor({ env, sessionId: 's1', skill: 'disk-cleanup', scope: ['C:\\'], now: NOW });
  fs.writeFileSync(path.join(runDir(env, run.id), 'findings.json'), JSON.stringify(r));
  assert.throws(() => approvePlanDetailed({ env, sessionId: 's1', selectors: ['tier:check'], now: NOW }), (e) => r.findings.every((x) => e.message.includes(x.id)));
});

test('I3: a large file whose only other copy sits in a program folder is not offered next to the uninstall', async () => {
  const dir = 'D:\\Work\\Foo';
  const size = 2 * 2 ** 30;
  const files = {
    'D:\\Stuff\\lib.pak': { size, mtimeMs: OLD },
    [`${dir}\\lib.pak`]: { size, mtimeMs: OLD },
    [`${dir}\\Foo.exe`]: { size: 10, mtimeMs: OLD },
  };
  const exec = winExec([program('Foo', dir)], { userAssist: [{ n: ROT(`${dir}\\Foo.exe`), t: FILETIME(OLD) }] });
  const ctx = ctxFor({ exec, scope: ['D:\\'], fs: memFs(files, { platform: 'win32' }) });
  const r = await scanDisk(ctx, { scanners: real('programs', 'largeFiles') });
  assert.deepEqual(r.findings.map((x) => x.kind), ['program']);
  assert.ok(r.notes.some((x) => /large file.*held back/i.test(x)), r.notes.join('|'));
});

test('I3: any other offered finding with actions counts, and a duplicate kept in a program folder is dropped', async () => {
  const files = { [H('cachedir\\x.bin')]: { size: 7000, mtimeMs: OLD } };
  const scanners = only({
    caches: { findings: [f('cache', [H('cachedir')], { id: 'c' })] },
    largeFiles: { findings: [f('large-file', [H('a.iso')], { id: 'same', sizeBytes: 7000 })] },
    programs: { findings: [f('program', ['C:\\Work\\Foo'], { id: 'prog' })] },
    duplicates: { findings: [dup(['C:\\x\\a'], 'C:\\Work\\Foo\\a')] },
  });
  const r = await scanDisk(ctxFor({ files }), { scanners });
  assert.deepEqual(ids(r), ['c', 'prog']);
});

test('I4: a failed UserAssist query is said, and the scan is partial', async () => {
  const ctx = ctxFor({ exec: winExec([program('Foo', 'D:\\Work\\Foo')], { userAssistFails: true }), scope: ['D:\\'] });
  const r = await scanDisk(ctx, { scanners: real('programs') });
  assert.equal(r.partial, true);
  assert.ok(r.notes.some((x) => /UserAssist/.test(x)), r.notes.join('|'));
});

const downloadsRun = async (over) => scanDisk(ctxFor(over), { scanners: real('downloads') });

test('I4: an unreadable Downloads folder is said; a missing one is not a failure', async () => {
  const bad = await downloadsRun({ fs: memFs(FILES, { platform: 'win32', denied: [H('Downloads')] }) });
  assert.equal(bad.partial, true);
  assert.ok(bad.notes.some((x) => /Downloads folder could not be read/.test(x)), bad.notes.join('|'));
  const none = await downloadsRun({});
  assert.deepEqual([none.partial, none.notes], [false, []]);
});

test('I4: a downloads scan that breaks is said', async () => {
  const base = memFs(FILES, { platform: 'win32' });
  const r = await downloadsRun({ fs: { promises: { ...base.promises, readdir: async () => null } } });
  assert.equal(r.partial, true);
  assert.ok(r.notes.some((x) => /^Old downloads scan failed:/.test(x)), r.notes.join('|'));
});

test('I4: docker: not installed is silent, not running is a note, a timeout or refusal is partial', async () => {
  const run = async (res) => {
    const exec = fakeExec((cmd, args) => (args[0] === 'context' ? { stdout: 'npipe:////./pipe/docker_engine\n' } : res));
    const r = await scanDisk(ctxFor({ exec }), { scanners: real('docker') });
    return [r.partial, r.notes.filter((x) => /Docker/.test(x)).length];
  };
  assert.deepEqual(await run({ code: -1, error: 'ENOENT' }), [false, 0]);
  assert.deepEqual(await run({ code: 1, stderr: 'error during connect: open //./pipe/docker_engine: The system cannot find the file specified.' }), [false, 1]);
  assert.deepEqual(await run({ code: -1, timedOut: true }), [true, 1]);
  assert.deepEqual(await run({ code: 1, stderr: 'permission denied while trying to connect to the Docker daemon socket' }), [true, 1]);
  assert.deepEqual(await run({ code: 0, stdout: 'junk' }), [true, 1]);
  const absent = await scanDisk(ctxFor({ exec: fakeExec(() => ({ code: -1, error: 'ENOENT' })) }), { scanners: real('docker') });
  assert.deepEqual([absent.partial, absent.notes], [false, []]);
  const silentContext = await scanDisk(ctxFor({ exec: fakeExec(() => ({ code: -1, timedOut: true })) }), { scanners: real('docker') });
  assert.equal(silentContext.partial, true);
});

test('I4: a system query that fails or a system scan that breaks is said', async () => {
  const late = await scanDisk(ctxFor({ isAdmin: true, exec: fakeExec(() => ({ code: -1, timedOut: true })), files: { 'C:\\Windows\\WinSxS\\a': 1 } }), { scanners: real('system') });
  assert.equal(late.partial, true);
  assert.ok(late.notes.some((x) => /System Restore/.test(x)), late.notes.join('|'));
  assert.ok(late.notes.some((x) => /WinSxS/.test(x)), late.notes.join('|'));
  const env = new Proxy({}, { get: () => { throw new Error('bad env'); }, ownKeys: () => { throw new Error('bad env'); } });
  const broken = await scanDisk(ctxFor({ env }), { scanners: real('system') });
  assert.equal(broken.partial, true);
  assert.ok(broken.notes.some((x) => /^System files scan failed: bad env/.test(x)), broken.notes.join('|'));
});

test('I4: a caches.json entry that fails is named', async () => {
  const base = memFs({ [H('AppData\\Local\\Temp\\a')]: 5, [H('AppData\\Local\\Google\\Chrome\\User Data\\Default\\Cache\\a')]: 5 }, { platform: 'win32' });
  const broken = /(\\|\/)(Temp|User Data)$/i;
  const fs_ = { promises: { ...base.promises, readdir: async (p, o) => (broken.test(p) ? null : base.promises.readdir(p, o)) } };
  const r = await scanDisk(ctxFor({ fs: fs_ }), { scanners: real('caches') });
  assert.equal(r.partial, true);
  const note = r.notes.find((x) => /cache locations? could not be checked/.test(x));
  assert.ok(note, r.notes.join('|'));
  assert.match(note, /temporary files/i); // failed while measuring
  assert.match(note, /Chrome/); // failed while matching
});

// ---------------------------------------------------------------- m1, m2

// memFs plus a realpath that follows the given aliases; `bad` maps a path to an error code.
function aliasFs(aliases, bad = {}) {
  const base = memFs({}, { platform: 'win32' });
  const realpath = async (p) => {
    if (bad[p]) throw Object.assign(new Error(bad[p]), { code: bad[p] });
    return aliases[p] || p;
  };
  return { promises: { ...base.promises, realpath } };
}

test('m1: the final checks compare real paths, so a short name or a link cannot hide an overlap', async () => {
  const left = () => only({ leftovers: { findings: [f('leftover', ['C:\\Data\\Long Folder Name'], { id: 'left' })] }, duplicates: { findings: [dup(['C:\\x\\a'], 'C:\\LONGFO~1\\a')] } });
  const kept = await scanDisk(ctxFor({ fs: aliasFs({ 'C:\\LONGFO~1\\a': 'C:\\Data\\Long Folder Name\\a' }) }), { scanners: left() });
  assert.deepEqual(ids(kept), ['left']);
  // a copy reached through a link into the folder another finding lists is trimmed
  const linked = only({
    leftovers: { findings: [f('leftover', ['C:\\Data\\f'], { id: 'left' })] },
    duplicates: { findings: [dup(['C:\\link\\a', 'C:\\x\\a'], 'C:\\k\\a')] },
  });
  const r = await scanDisk(ctxFor({ fs: aliasFs({ 'C:\\link\\a': 'C:\\Data\\f\\a' }) }), { scanners: linked });
  assert.deepEqual(r.findings.find((x) => x.id === 'dup').paths, ['C:\\x\\a']);
});

test('m1: a path that cannot be resolved counts as a possible overlap: the duplicate is dropped', async () => {
  for (const [name, bad] of [['kept copy', 'C:\\k\\a'], ['a copy', 'C:\\x\\a'], ['another finding', 'C:\\Data\\f']]) {
    const scanners = only({ leftovers: { findings: [f('leftover', ['C:\\Data\\f'], { id: 'left' })] }, duplicates: { findings: [dup(['C:\\x\\a'], 'C:\\k\\a')] } });
    const r = await scanDisk(ctxFor({ fs: aliasFs({}, { [bad]: 'EPERM' }) }), { scanners });
    assert.deepEqual(ids(r), ['left'], name);
    assert.ok(r.notes.some((x) => /duplicate/i.test(x)), name);
  }
  // something that is gone holds nothing; a kept copy that is gone is missing
  for (const [bad, want] of [['C:\\Data\\f', ['dup', 'left']], ['C:\\k\\a', ['left']]]) {
    const scanners = only({ leftovers: { findings: [f('leftover', ['C:\\Data\\f'], { id: 'left' })] }, duplicates: { findings: [dup(['C:\\x\\a'], 'C:\\k\\a')] } });
    assert.deepEqual(ids(await scanDisk(ctxFor({ fs: aliasFs({}, { [bad]: 'ENOENT' }) }), { scanners })), want);
  }
});

test('m1: a system file that cannot be resolved does not cost the duplicates: it is never acted on', async () => {
  const scanners = only({
    system: { findings: [f('system', ['C:\\pagefile.sys'], { id: 'page', tier: 'handsoff', actions: [] })] },
    duplicates: { findings: [dup(['C:\\x\\a'], 'C:\\k\\a')] },
  });
  const r = await scanDisk(ctxFor({ fs: aliasFs({}, { 'C:\\pagefile.sys': 'EPERM' }) }), { scanners });
  assert.deepEqual(ids(r), ['dup', 'page']);
});

test('m2: the overlap note says what was left out, and why', async () => {
  const scanners = only({
    caches: { findings: [f('cache', ['C:\\x\\app\\Cache'], { title: 'App cache' })] },
    programs: { findings: [f('program', ['C:\\x\\app'], { title: 'Unused program: Big\u202e App', sizeBytes: 900 * MB })] },
  });
  const r = await scanDisk(ctxFor(), { scanners });
  const note = r.notes.find((x) => /left out/.test(x));
  assert.match(note, /"Unused program: Big App" \(900\.0 MB\).*"App cache"/);
});

// ---------------------------------------------------------------- Task 16 Part 0

// memFs with files, links and a realpath that follows the given aliases.
function realFs(aliases, bad = {}, { files = {}, links = [] } = {}) {
  const base = memFs(files, { platform: 'win32', links });
  const realpath = async (p) => {
    if (bad[p]) throw Object.assign(new Error(bad[p]), { code: bad[p] });
    return aliases[p] || p;
  };
  return { promises: { ...base.promises, realpath } };
}

const twoDups = (kept1, kept2) => only({
  leftovers: { findings: [f('leftover', ['C:\\Data\\f'], { id: 'left' })] },
  duplicates: { findings: [dup(['C:\\x\\a'], kept1, { id: 'beside' }), dup(['C:\\x\\b'], kept2, { id: 'away' })] },
});

test('Q0a: an offered path that cannot be resolved costs only the duplicates whose kept copy lies in its folder', async () => {
  const files = { 'C:\\Data\\f\\x': 1 };
  const bad = { 'C:\\Data\\f': 'EPERM' };
  const r = await scanDisk(ctxFor({ fs: realFs({}, bad, { files }) }), { scanners: twoDups('C:\\Data\\other\\a', 'C:\\k\\a') });
  assert.deepEqual(ids(r), ['away', 'left']);
  assert.equal(r.partial, true);
  assert.ok(r.notes.some((x) => /leftover/.test(x) && /resolved/.test(x)), r.notes.join('|'));
  // the kept copy is compared where it really is, against where the parent really is
  const aliased = await scanDisk(ctxFor({ fs: realFs({ 'C:\\Data': 'D:\\Real', 'C:\\y\\a': 'D:\\Real\\z' }, bad, { files }) }), { scanners: twoDups('C:\\y\\a', 'C:\\k\\a') });
  assert.deepEqual(ids(aliased), ['away', 'left']);
});

test('Q0a: a link, or a parent that cannot be resolved either, still costs every duplicate', async () => {
  for (const [name, fs_] of [
    ['a link', realFs({}, { 'C:\\Data\\f': 'EPERM' }, { links: ['C:\\Data\\f'] })],
    ['no parent', realFs({}, { 'C:\\Data\\f': 'EPERM', 'C:\\Data': 'EPERM' }, { files: { 'C:\\Data\\f\\x': 1 } })],
  ]) {
    const r = await scanDisk(ctxFor({ fs: fs_ }), { scanners: twoDups('C:\\k\\a', 'C:\\k\\b') });
    assert.deepEqual(ids(r), ['left'], name);
    assert.equal(r.partial, true, name);
    assert.ok(r.notes.some((x) => /leftover/.test(x) && /resolved/.test(x)), name);
  }
});

const linkedProgram = () => f('program', [], {
  id: 'prog', actions: [{ type: 'uninstall', reversible: false, kind: 'exe', command: ['C:\\Apps\\app\\unins.exe'] }],
  evidence: { installLocation: 'C:\\Apps\\app', location: 'C:\\Apps\\app' },
});

test('Q0b: an install folder that is a link is resolved for the kept copy and the size check', async () => {
  const fs_ = realFs({ 'C:\\Apps\\app': 'C:\\Real\\app' }, {}, { files: { 'C:\\Real\\app\\data.bin': 5000 }, links: ['C:\\Apps\\app'] });
  const scanners = only({
    programs: { findings: [linkedProgram()] },
    duplicates: { findings: [dup(['C:\\x\\a'], 'C:\\Real\\app\\a', { id: 'inside' }), dup(['C:\\x\\b'], 'C:\\k\\a', { id: 'away' })] },
    largeFiles: { findings: [f('large-file', ['C:\\iso\\a.iso'], { id: 'same', sizeBytes: 5000 }), f('large-file', ['C:\\iso\\b.iso'], { id: 'other', sizeBytes: 6000 })] },
  });
  const r = await scanDisk(ctxFor({ fs: fs_ }), { scanners });
  assert.deepEqual(ids(r), ['away', 'other', 'prog']);
});

test('Q0b: an install folder that cannot be resolved is said, and costs the duplicates beside it', async () => {
  const fs_ = realFs({}, { 'C:\\Apps\\app': 'EPERM' }, { links: ['C:\\Apps\\app'] });
  const scanners = only({
    programs: { findings: [linkedProgram()] },
    duplicates: { findings: [dup(['C:\\x\\a'], 'C:\\k\\a')] },
    largeFiles: { findings: [f('large-file', ['C:\\iso\\b.iso'], { id: 'big', sizeBytes: 6000 })] },
  });
  const r = await scanDisk(ctxFor({ fs: fs_ }), { scanners });
  assert.deepEqual(ids(r), ['big', 'prog']);
  assert.equal(r.partial, true);
  assert.ok(r.findings.find((x) => x.id === 'big').reasons.some((x) => /could not be read/.test(x)));
});

// ---------------------------------------------------------------- m3, m4, m5 (the smoke script)

const smoke = require('./smoke');

test('m3: the smoke run fails on a note that says a check failed outright', () => {
  const doc = (notes) => ({ findings: [], needsAdmin: [], partial: true, notes });
  const opts = { platform: 'win32', home: HOME, env: {} };
  for (const note of ['The check for caches failed: boom', 'Build output scan failed: boom', 'Leftover scan of ProgramData failed: boom', 'System files scan failed: boom']) {
    assert.equal(smoke.problemsIn(doc([note]), opts).length, 1, note);
  }
  assert.deepEqual(smoke.problemsIn(doc(['3 folders in scope could not be read, so what is inside was not checked.', 'Docker was not checked: it did not answer in time.']), opts), []);
});

test('m4: the smoke run prints fixed text for errors it did not raise itself', () => {
  const parse = (() => { try { return JSON.parse(`${HOME} is not json`); } catch (e) { return e; } })();
  assert.equal(smoke.describe(parse), 'unexpected error');
  assert.equal(smoke.describe(Object.assign(new Error(`EPERM: ${HOME}`), { code: 'EPERM' })), 'unexpected error (EPERM)');
  assert.equal(smoke.describe(Object.assign(new Error('x'), { code: HOME })), 'unexpected error');
  assert.equal(smoke.describe(smoke.failure('2 invalid findings')), '2 invalid findings');
});

test('m5: without --run the smoke script scans nothing and exits 0 with one line', (t) => {
  assert.equal(smoke.OPT_IN, '--run'); // checked first: without the opt-in a spawn would scan this machine
  const env = { ...process.env, HOME: tmpHome(t), USERPROFILE: tmpHome(t) };
  delete env.NODE_TEST_CONTEXT;
  const r = spawnSync(process.execPath, [path.join(__dirname, 'smoke.js')], { env, encoding: 'utf8', timeout: 30000 });
  assert.equal(r.status, 0);
  assert.equal(r.stdout.trim().split('\n').length, 1);
  assert.match(r.stdout, /--run/);
});

test('Q0d: the smoke run fails on checks that could not be run, and names them with fixed words', () => {
  const doc = (notes) => ({ findings: [], needsAdmin: [], partial: true, notes });
  const opts = { platform: 'win32', home: HOME, env: {} };
  const notes = [
    'The check for caches failed: secretname', 'Leftover scan of secretname failed: boom', '1 project could not be checked because of an error.',
    '2 programs could not be checked because of an error.', '2 cache locations could not be checked: secretname, other.',
  ];
  const [problem, ...rest] = smoke.problemsIn(doc(notes), opts);
  assert.deepEqual(rest, []);
  assert.equal(problem, '5 checks failed outright: caches, Leftover scan, projects, programs, cache locations');
  assert.deepEqual(smoke.problemsIn(doc(['3 cache folders could not be read, so what is inside was not checked.']), opts), []);
});

// ---------------------------------------------------------------- external queries beside the file scanners

const deferred = () => {
  let resolve;
  let reject;
  const promise = new Promise((a, b) => { resolve = a; reject = b; });
  return { promise, resolve, reject };
};
const tick = () => new Promise((resolve) => setImmediate(resolve));

function gated(keys) {
  const gates = Object.fromEntries(keys.map((k) => [k, deferred()]));
  const started = [];
  const scanners = only({});
  for (const k of keys) scanners[k] = () => { started.push(k); return gates[k].promise; };
  return { gates, started, scanners };
}

test('docker and the startup look begin with the first file scanner; file scanners stay one after another', async () => {
  const { gates, started, scanners } = gated(['caches', 'programs', 'docker', 'hints']);
  const seen = [];
  const run = scanDisk(ctxFor(), { scanners, progress: (m) => seen.push(m) });
  await tick();
  assert.deepEqual([...started].sort(), ['caches', 'docker', 'hints']);
  // results arrive in the opposite order to the one they are reported in
  gates.hints.resolve({ findings: [f('suspicious-hint', [H('h')], { id: 'hint', actions: [], tier: undefined, sizeBytes: 0 })], notes: ['from hints'] });
  gates.docker.resolve({ findings: [f('docker', [], { id: 'dock', evidence: { location: 'C:\\d' } })], notes: ['from docker'] });
  await tick();
  assert.ok(!started.includes('programs'));
  gates.caches.resolve({ findings: [], notes: ['from caches'] });
  await tick();
  gates.programs.resolve({ findings: [], notes: ['from programs'] });
  const r = await run;
  assert.deepEqual(r.notes, ['from caches', 'from programs', 'from docker', 'from hints']);
  assert.ok(ids(r).includes('dock') && ids(r).includes('hint'));
  assert.ok(seen.some((m) => /Docker/.test(m) && /start/.test(m)), seen.join('|'));
  assert.ok(seen.includes('waiting for Docker to answer') === false, 'an answered query is not waited for');
});

test('a slow query is named while it is waited for, and a failed one loses nothing else', async () => {
  const { gates, scanners } = gated(['docker', 'hints']);
  scanners.caches = async () => ({ findings: [f('cache', [H('a')], { id: 'ok' })] });
  const seen = [];
  const run = scanDisk(ctxFor(), { scanners, progress: (m) => seen.push(m) });
  for (let i = 0; i < 30; i++) await tick();
  assert.equal(seen.at(-1), 'waiting for Docker to answer');
  gates.docker.reject(new Error('dock broke'));
  for (let i = 0; i < 30; i++) await tick();
  assert.equal(seen.at(-1), 'waiting for the look at what starts automatically');
  gates.hints.reject(new Error('hint broke'));
  const r = await run;
  assert.deepEqual(ids(r), ['ok']);
  assert.equal(r.partial, true);
  assert.ok(r.notes.includes('The check for Docker failed: dock broke'), r.notes.join('|'));
  assert.ok(r.notes.includes('The check for suspicious autostart items failed: hint broke'), r.notes.join('|'));
});

test('nothing is left running when scanDisk ends, also when it fails', async () => {
  const { gates, scanners } = gated(['docker', 'hints']);
  let ended = false;
  const run = scanDisk(ctxFor(), { scanners, progress: (m) => { if (/system/.test(m)) throw new Error('stop'); } });
  const watched = run.then(() => { ended = true; }, () => { ended = true; });
  for (let i = 0; i < 30; i++) await tick();
  assert.equal(ended, false);
  gates.docker.resolve({ findings: [] });
  gates.hints.reject(new Error('late'));
  await watched;
  await assert.rejects(run, /stop/);
});

// ---------------------------------------------------------------- D1: the scope and the time budget

// A clock that moves on with every folder that is read, and the folders that were read.
function slowDisk(files, { ms = 1, scope, budgetMs, fsOpts = {}, ...over }) {
  let now = 0;
  const opened = [];
  const listed = [];
  const base = memFs(files, { platform: 'win32', ...fsOpts });
  const promises = {
    ...base.promises,
    opendir: async (p, ...a) => {
      now += ms;
      opened.push(p);
      return base.promises.opendir(p, ...a);
    },
    readdir: async (p, ...a) => {
      listed.push(p);
      return base.promises.readdir(p, ...a);
    },
  };
  const ctx = ctxFor({ scope, budgetMs, scanStartedAt: 0, clock: () => now, fs: { ...base, promises }, ...over });
  return { ctx, opened, listed, clock: () => now, spend: (n) => { now += n; } };
}

test('D1: nothing outside the scope is measured, and the budget is there for what is inside it', async () => {
  const files = { 'C:\\hiberfil.sys': { size: 100 * MB, mtimeMs: OLD }, 'C:\\Windows\\WinSxS\\a': { size: 5, mtimeMs: OLD }, 'C:\\Windows\\Temp\\b\\c.tmp': { size: 5, mtimeMs: OLD } };
  for (let i = 0; i < 60; i++) {
    files[H(`AppData\\Local\\Temp\\old${i}\\a.bin`)] = { size: MB, mtimeMs: OLD };
    files[H(`AppData\\Local\\npm-cache\\_cacache\\${i}\\a.bin`)] = { size: MB, mtimeMs: OLD };
    files[H(`AppData\\Local\\Google\\Chrome\\User Data\\Default\\Cache\\${i}\\a.bin`)] = { size: MB, mtimeMs: OLD };
    files[H(`AppData\\Local\\Gone${i}\\a.bin`)] = { size: MB, mtimeMs: OLD };
    files[`C:\\Data\\x${i}\\a.bin`] = { size: MB, mtimeMs: OLD };
  }
  files['D:\\small\\movie.iso'] = { size: 2000 * MB, mtimeMs: OLD };
  const env = { SystemRoot: 'C:\\Windows', LOCALAPPDATA: H('AppData\\Local'), TEMP: H('AppData\\Local\\Temp') };
  const w = slowDisk(files, { scope: ['D:\\small'], budgetMs: 40, env });
  const r = await scanDisk(w.ctx);
  assert.deepEqual(w.opened.filter((p) => !p.startsWith('D:\\small')), []);
  assert.deepEqual(r.findings.map((x) => x.paths), [['D:\\small\\movie.iso']], JSON.stringify(r.notes));
  // each item of a full Temp folder would be judged: that was where the time went
  for (const p of [H('AppData\\Local\\Temp'), 'C:\\Windows\\Temp', H('AppData\\Local')]) assert.ok(!w.listed.includes(p), p);
  assert.deepEqual(r.needsAdmin, []);
  assert.ok(!r.notes.some((x) => /budget|^The check for/.test(x)), r.notes.join('|'));
  // the same places are looked at, and named, when they are in the scope
  const whole = await scanDisk(slowDisk(files, { scope: ['C:\\'], budgetMs: 1e6, env }).ctx);
  assert.ok(whole.needsAdmin.includes('WinSxS component store size'));
  assert.ok(whole.findings.some((x) => x.kind === 'cache'));
});

test('D1: old installers are found in a scope that is only the Downloads folder', async () => {
  const files = { ...FILES };
  for (let i = 0; i < 60; i++) files[H(`AppData\\Local\\Temp\\old${i}\\a.bin`)] = { size: MB, mtimeMs: OLD };
  const w = slowDisk(files, { scope: [H('Downloads')], budgetMs: 30, env: { TEMP: H('AppData\\Local\\Temp') } });
  const r = await scanDisk(w.ctx);
  const members = r.findings.filter((x) => x.kind === 'installer').flatMap((x) => x.paths);
  assert.ok(members.includes(H('Downloads\\one-setup.exe')), JSON.stringify(r));
  assert.deepEqual(w.opened.filter((p) => !p.startsWith(H('Downloads'))), []);
});

test('D1: a step that would use the whole budget stops at its share, and only it is named', async () => {
  const files = { [H('left\\a.bin')]: { size: 5000, mtimeMs: OLD } };
  const w = slowDisk(files, { scope: ['C:\\'], budgetMs: 1000 });
  const had = {};
  const { budgetCheck } = require('../lib/scan/walk');
  const scanners = only({});
  scanners.caches = async (ctx) => {
    const over = budgetCheck(ctx);
    while (!over()) w.spend(10);
    return { findings: [] };
  };
  for (const k of ['programs', 'leftovers', 'downloads', 'buildOutput', 'duplicates', 'largeFiles']) {
    scanners[k] = async (ctx) => {
      had[k] = !budgetCheck(ctx)();
      w.spend(5);
      return { findings: [] };
    };
  }
  const r = await scanDisk(w.ctx, { scanners });
  assert.deepEqual(had, { programs: true, leftovers: true, downloads: true, buildOutput: true, duplicates: true, largeFiles: true });
  assert.match(r.notes[0], /^The time budget ran out, so these were not checked completely: caches\. /);
  assert.ok(w.clock() < 500, String(w.clock()));
  assert.deepEqual([w.ctx.budgetMs, w.ctx.scanStartedAt], [1000, 0], 'the budget of the scan is as it was');
});

test('D1: a query is not waited for much longer than the budget lasts', async () => {
  const waits = [];
  const answer = (cmd, args, opts) => {
    waits.push(opts.timeoutMs);
    return { stdout: '' };
  };
  const scanners = only({});
  scanners.programs = async (ctx) => {
    await ctx.exec.run('a', [], { timeoutMs: 600000 });
    await ctx.exec.ps('b', { timeoutMs: 1000 });
    return { findings: [] };
  };
  const w = slowDisk({}, { scope: ['C:\\'], budgetMs: 60000, exec: fakeExec(answer) });
  scanners.system = async (ctx) => {
    w.spend(1e6);
    await ctx.exec.run('c', [], { timeoutMs: 600000 });
    return { findings: [] };
  };
  const { exec } = w.ctx;
  await scanDisk(w.ctx, { scanners });
  assert.ok(waits[0] <= 30000 && waits[0] > 5000, String(waits));
  assert.deepEqual(waits.slice(1), [1000, 5000]);
  assert.equal(w.ctx.exec, exec);
  // without a budget nothing is changed
  waits.length = 0;
  scanners.system = async () => ({ findings: [] });
  await scanDisk(ctxFor({ exec: fakeExec(answer) }), { scanners });
  assert.deepEqual(waits, [600000, 1000]);
});

test('D1: when there is no time left to compare real places, the duplicates are left out and it is said', async () => {
  const w = slowDisk({ 'C:\\a': { size: 5, mtimeMs: OLD } }, { scope: ['C:\\'], budgetMs: 1000 });
  const { promises } = w.ctx.fs;
  promises.realpath = async (p) => { w.spend(4000); return p; };
  const r = await scanDisk(w.ctx, { scanners: only({
    caches: { findings: [f('cache', ['C:\\c1', 'C:\\c2', 'C:\\c3', 'C:\\c4'], { id: 'c' })] },
    duplicates: { findings: [f('duplicate', ['C:\\d1'], { id: 'd', evidence: { kept: 'C:\\d2' } })] },
  }) });
  assert.deepEqual(ids(r), ['c']);
  assert.equal(r.partial, true);
  assert.ok(r.notes.some((x) => /^1 duplicate left out: the time budget ran out before/.test(x)), r.notes.join('|'));
  assert.ok(w.clock() < 20000);
});

test('D1: old downloads stop at the budget and say so', async () => {
  const files = {};
  for (let i = 0; i < 600; i++) files[H(`Downloads\\s${i}.exe`)] = { size: 3 * MB, mtimeMs: OLD };
  const { scanDownloadsDetailed } = require('../lib/scan/disk/downloads');
  const cut = await scanDownloadsDetailed(ctxFor({ files, budgetMs: 1000, scanStartedAt: 0, clock: () => 5000 }));
  assert.equal(cut.partial, true);
  assert.ok(cut.findings.length > 0 && cut.findings.length < 600);
  assert.ok(cut.notes.some((x) => /time budget ran out/.test(x)), cut.notes.join('|'));
});

test('E1: the scanners of one scan share one path checker; another scope gets a new one', () => {
  const { checkerOf, makeGuard } = require('../lib/scan/disk/common');
  const ctx = ctxFor({ scope: ['C:\\'] });
  const one = checkerOf(ctx);
  assert.equal(makeGuard(ctx, { kind: 'installer' })(H('Downloads\\a.exe')).ok, true);
  assert.equal(checkerOf(ctx), one);
  ctx.scope = ['D:\\'];
  assert.notEqual(checkerOf(ctx), one);
  assert.equal(makeGuard(ctx, { kind: 'installer' })(H('Downloads\\a.exe')).reason, 'outside the run scope');
});
