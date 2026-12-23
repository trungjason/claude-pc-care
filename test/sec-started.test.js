'use strict';
// Task 19 fix round 1, I2: every program a command starts is named before any other file. All data invented; nothing
// is run.
const test = require('node:test');
const assert = require('node:assert/strict');
const { maskCommand, maskList, shownLine, maskSecrets } = require('../lib/mask');
const { summarizePlan } = require('../lib/plan');
const { disableAction } = require('../lib/scan/security/actions');
const { listPersistence, PERSISTENCE_SCRIPT } = require('../lib/scan/security/persistence');
const { fakeExec } = require('./helpers/fake-exec');

const CMD = 'C:\\Windows\\System32\\cmd.exe';
const EVIL = 'C:\\apps\\x9\\evil.exe';
const decoys = (n) => Array.from({ length: n }, (_, i) => `C:\\data\\d${i}.exe`).join(' ');

async function planOfRun(value) {
  const scanned = {
    runKeys: [{ key: 'HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run', name: 'x9', value }], approved: [], startup: [], classes: [], netDrives: [], errors: [],
    tasks: [{ name: 'Other', folder: '\\', state: 'Ready', execute: 'C:\\apps\\o.exe', args: '' }],
    services: [{ name: 'OtherSvc', path: 'C:\\apps\\s.exe', start: 'Auto', delayed: false }],
  };
  const exec = fakeExec((cmd, args, opts) => (opts.input === PERSISTENCE_SCRIPT ? { stdout: JSON.stringify(scanned) } : { code: 1 }));
  const rows = await listPersistence({ platform: 'win32', env: { SystemRoot: 'C:\\Windows' }, home: 'C:\\h', isAdmin: false, exec });
  return summarizePlan({ items: disableAction(rows.filter((e) => e.name === 'x9')).map((action) => ({ title: 't', sizeBytes: 0, action })) });
}
const listed = (text) => (/it runs or names ([^\n]*)/.exec(text) || [])[1] || '';

for (const [what, tail] of [
  ['an operator without spaces', `&${EVIL}`], ['two of them', `&&${EVIL}`], ['parentheses', `& (${EVIL})`], ['parentheses without spaces', `&(${EVIL})`], ['@', `& @${EVIL}`],
  ['if exist', `& if exist x ${EVIL}`], ['if not', `& if not "a"=="b" ${EVIL}`], ['if with words', `& if /i a equ b (${EVIL})`], ['else', `& if exist x (echo a) else ${EVIL}`],
  ['for', `& for %i in (1) do ${EVIL}`], ['for with @', `& for %i in (1) do @${EVIL}`], ['for /f', `& for /f %i in ('${EVIL}') do echo %i`], ['a pipe', `|${EVIL}`],
  ['a line break', `\r\n${EVIL}`], ['an escaped name', '&C:\\apps\\x9\\ev^il.exe'], ['a redirect before it', `&>nul ${EVIL}`], ['start with a folder', `&start "t" /d C:\\dir /min ${EVIL}`],
  ['another shell', `&cmd /c"echo a&${EVIL}"`], ['PowerShell', `&powershell -w hidden -c "echo a;& '${EVIL}'"`],
]) {
  test(`I2: a started program is named first, whatever is before it: ${what}`, async () => {
    const text = await planOfRun(`${CMD} /c echo ${decoys(30)} ${tail}`);
    const names = listed(text).split(', ');
    const at = names.indexOf(EVIL);
    assert.ok(at >= 0 && names.slice(0, at).every((n) => !/\\data\\d/.test(n)), names.slice(0, 3).join(', '));
  });
}

test('I2: also in a short command, where nothing is cut', async () => {
  assert.ok(listed(await planOfRun(`${CMD} /c echo hi&${EVIL}`)).startsWith(EVIL));
  assert.ok(listed(await planOfRun(`${CMD} /c "echo hi&${EVIL}"`)).startsWith(EVIL));
});

test('I2: the POSIX reader', () => {
  const evil = '/opt/x9/evil';
  const many = Array.from({ length: 30 }, (_, i) => `/data/d${i}.sh`).join(' ');
  for (const tail of [`;${evil}`, `; if true;then ${evil}; fi`, `; for i in 1 2;do ${evil};done`, `$(${evil})`, `"$(${evil})"`, `\`${evil}\``, `&&(${evil})`, `|${evil}`, `\n${evil}`, `; A=1 ${evil}`, `; sudo -u nobody ${evil}`, `; ! ${evil}`, `; { ${evil}; }`]) {
    for (const m of [maskCommand(`echo ${many} ${tail}`, { shell: true }), maskList(['/bin/sh', '-c', `echo ${many} ${tail}`])]) {
      const { started, files } = shownLine(m);
      assert.ok(started.includes(evil), `${tail}: ${started}`);
      assert.ok(files.indexOf(evil) < files.indexOf('/data/d29.sh'), tail);
    }
  }
});

test('I2: more than ten started programs: ten are named, the others are said in a line of their own', async () => {
  const text = await planOfRun(`${CMD} /c echo ${decoys(30)}${Array.from({ length: 14 }, (_, i) => `&C:\\apps\\s${i}.exe`).join('')}`);
  for (let i = 0; i < 10; i++) assert.ok(listed(text).includes(`C:\\apps\\s${i}.exe`), String(i));
  assert.match(text, /^ +it starts 4 more programs that are not named here$/m);
  assert.match(listed(text), / and 24 more$/);
});

test('I2: a started program behind the 4000 characters that are judged is still named', async () => {
  assert.ok(listed(await planOfRun(`${CMD} /c echo ${'-v '.repeat(2000)}&${EVIL}`)).startsWith(EVIL));
});

test('I2: what is started but may not be shown is counted, not named; other arguments are no programs', () => {
  const m = shownLine(maskCommand(`${CMD} /c echo a&hunter2 b`));
  assert.ok(!JSON.stringify(m).includes('hunter2'));
  assert.equal(m.unnamed, 1);
  // no shell reads this: & is part of the argument
  const url = shownLine(maskCommand('C:\\apps\\a.exe https://x.invalid/?a=1&b=2 --password a&b'));
  assert.deepEqual([url.started, url.unnamed], [[], 0]);
  assert.equal(shownLine(maskCommand(`${CMD} /c C:\\apps\\a.exe 2>&1 >nul`)).unnamed, 0);
  assert.deepEqual(shownLine(maskCommand(`${CMD} /c "C:\\Program Files (x86)\\A\\a.exe" /q`)).started, []);
  assert.ok(!maskSecrets(`${CMD} /c echo a&hunter2`).includes('hunter2'));
});

test('I2: quotes and nesting do not make it slow or endless', () => {
  for (const s of ['"', "'", '(', '&', '$(', '`', 'cmd /c ', 'start ', '^', 'if ', 'for in ']) {
    const t = Date.now();
    maskCommand(`${CMD} /c ${s.repeat(8000)}`, { shell: true });
    assert.ok(Date.now() - t < 2000, `${s}: ${Date.now() - t} ms`);
  }
});
