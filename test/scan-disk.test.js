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

const QUIET = ['programs', 'caches', 'leftovers', 'downloads', 'buildOutput', 'duplicates', 'largeFiles', 'docker', 'system'];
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
