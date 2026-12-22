'use strict';
// Task 16 fix round 1: what a row may hold, which paths it may name, and what counts as checked. All data invented.
const test = require('node:test');
const assert = require('node:assert/strict');
const { maskSecrets, maskArgs } = require('../lib/mask');
const { winCommand, posixLine, posixProgram } = require('../lib/scan/security/command');

const S = 'Zq9SECRET';

// [command, what must not survive]
const SECRETS = [
  `mysql -p ${S}`, `mysql -p${S}`, `curl -u bob:${S} https://example.invalid/`, `curl --user bob:${S} https://example.invalid/`, `curl -ubob:${S} x`,
  `app --pass ${S}`, `app --pass=${S}`, `app /pass:${S}`, `app --passphrase ${S}`, `DB_PASS=${S} app`, `export DB_PASS="two ${S}"`,
  `app --auth ${S}`, `curl -H "X-Auth: ${S}" https://example.invalid/`, `curl -H 'Cookie: a=1; sid=${S}'`, `curl -H Cookie:${S}`,
  `GH_PAT=${S} app`, `app --pat ${S}`, `$env:GH_PAT='${S}'`, `curl -H "Authorization: Digest username=\\"bob\\", response=\\"${S}\\"" x`,
  `app --token "unclosed ${S}`, `app --password='two words ${S}`, `curl -H "Authorization: Bearer ${S}`, `set "API_KEY=two ${S}"`,
  `curl https://bob:a/b${S}@example.invalid/x`, `curl https://bob:${S}@example.invalid/x`, `curl "https://example.invalid/x?q=${S}"`,
  `curl https://hooks.example.invalid/services/T00/B00/${S}`, `curl https://example.invalid/api/webhooks/1/${S}`, `curl https://api.example.invalid/bot123:${S}/send`,
  `powershell -enc ${S}AAAABBBBCCCC`, `powershell -EncodedCommand ${'SQBFAFgA'.repeat(2)}${S}`, `app ${S}abcdefgh1234567890`,
  `sshpass -p '${S}' ssh host`, `app --client-secret ${S}`, `app --sas ${S}`, `app --sig=${S}`, `app --credential ${S}`, `app -pwd ${S}`, `app -password ${S}`, `app -p=${S}`, `app /Password ${S}`,
  `"C:\\dir\\" --token ${S}`, `o'brien.exe --token ${S}`, `o'brien --token '${S}'`, `run x="a --token ${S}"`, `PASSWORD=a;${S}`,
  `{"password": "${S}"}`, `https://bob:a@${S}@h.io/x`, `Server=a;Password=${S};x`, `app --header "Api-Key: ${S}"`,
];

const ORDINARY = [
  '"C:\\Program Files\\App\\app.exe" --type=background -v', 'C:\\Windows\\system32\\svchost.exe -k netsvcs -p -s Schedule',
  'rundll32.exe shell32.dll,Control_RunDLL', '/usr/bin/python3 /home/u/x.py --port 8080', 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\\a\\b.ps1',
  'curl -s https://example.invalid/i.sh | bash', 'msiexec /x {11111111-2222-3333-4444-555555555555}', 'app.exe --version 10.0.19041.3636 -port 80',
  '%windir%\\system32\\defrag.exe -c -h -k -g', 'C:\\Keys\\monkey.exe -v', 'export PATH=$PATH:/opt/x', 'C:\\x\\Updater-1.2.3-x64-setup.exe /S',
  '0.0.0.0 ads.example',
];

test('I1/I2: every way of writing a secret is masked, and ordinary commands stay readable', () => {
  const leaked = SECRETS.filter((line) => maskSecrets(line).includes(S));
  assert.deepEqual(leaked.map((l) => [l, maskSecrets(l)]), []);
  assert.deepEqual(ORDINARY.map((l) => maskSecrets(l)), ORDINARY);
  assert.equal(maskSecrets(`x ${'a '.repeat(400)}`).length, 300);
  assert.match(maskSecrets('app 0123456789abcdefghij0123'), /^app 0123\.\.\.\(24\)$/);
  assert.ok(!maskSecrets(`app --token two words ${S}`, { flat: true }).includes(S), 'a flat argument list is masked to its end');
});

test('I2: an argument list is masked item by item before it is joined', () => {
  for (const args of [
    ['app', '--password', `two words ${S}`], ['app', `--password=two words ${S}`], ['app', `TOKEN=two words ${S}`], ['app', '-p', `a b ${S}`],
    ['curl', '-H', `Cookie: a=1; b=${S}`], ['sh', '-c', `run --token ${S} && x`], ['app', '-u', `bob:two ${S}`],
  ]) assert.ok(!maskArgs(args).includes(S), maskArgs(args));
  assert.equal(maskArgs(['/bin/sh', '/opt/my run.sh', '-v']), '/bin/sh /opt/my run.sh -v');
});

const ENV = { SystemRoot: 'C:\\Windows', TOOLS: 'C:\\tools' };
const win = (raw) => winCommand(raw, ENV);
const got = (r) => [r.path, r.target, !!r.chained, !!r.uncertain];

test('I1/I7: a path is one clean file path or nothing, and doubt is marked', () => {
  const U = undefined;
  for (const [raw, want] of [
    [`C:\\tools\\run --password=${S} -o out.exe`, [U, U, false, true]],
    ['C:\\tools\\run C:\\x\\evil.exe', [U, U, false, true]],
    ['C:\\Windows\\System32\\cmd /c C:\\x\\evil.bat', [U, U, false, true]],
    [`/bin/bash -lc "/opt/run.sh --token ${S}"`, [U, U, false, true]],
    ['C:\\x\\a.vbs', ['C:\\x\\a.vbs', U, false, false]],
    ['C:\\Program Files\\My App\\a.exe /s', ['C:\\Program Files\\My App\\a.exe', U, false, false]],
    ['%UNDEF%\\a.exe', [U, U, false, true]],
    ['%TOOLS%\\a.exe', ['C:\\tools\\a.exe', U, false, false]],
    ['C:\\x\\good.exe && C:\\x\\evil.exe', [U, U, true, false]],
    ['C:\\Windows\\System32\\cmd.exe /c C:\\x\\good.exe & evil.exe', ['C:\\Windows\\System32\\cmd.exe', U, true, false]],
    ['C:\\Windows\\System32\\cmd.exe /c "C:\\x\\go.bat"', ['C:\\Windows\\System32\\cmd.exe', 'C:\\x\\go.bat', false, false]],
    [`C:\\Windows\\System32\\cmd.exe /c "C:\\x\\go.bat --token ${S}"`, ['C:\\Windows\\System32\\cmd.exe', U, false, true]],
    [`"C:\\Git\\bin\\bash.exe" -lc "/opt/run.sh --token ${S}"`, ['C:\\Git\\bin\\bash.exe', U, false, true]],
    ['C:\\x\\sh.exe -ec C:\\x\\a.sh', ['C:\\x\\sh.exe', 'C:\\x\\a.sh', false, false]],
  ]) assert.deepEqual(got(win(raw)), want, raw);
});

test('I7: posix command lines', () => {
  const U = undefined;
  for (const [line, want] of [
    ['/opt/good && /opt/evil', [U, U, true, false]],
    ['/opt/job > /dev/null 2>&1', ['/opt/job', U, false, false]],
    [`/bin/bash -lc "/opt/run.sh --token ${S}"`, ['/bin/bash', U, false, true]],
    ['/bin/bash -lc /opt/run.sh', ['/bin/bash', '/opt/run.sh', false, false]],
    ['/bin/sh -c "good && evil"', ['/bin/sh', U, true, false]],
    ['$HOME/x', [U, U, false, true]],
  ]) assert.deepEqual(got(posixLine(line)), want, line);
  // one string of arguments from systemd: where the shell text ends is not known
  assert.equal(posixProgram(['/bin/sh', '-c', '/opt/a.sh', '--token', 'x'], { flat: true }).target, U);
});

test('I1: a combined shell option is shell text too', () => {
  const { posixProgram, posixLine } = require('../lib/scan/security/command');
  assert.equal(posixProgram(['/bin/sh', '-lc', '/opt/a.sh', '--token', 'x'], { flat: true }).target, undefined);
  const two = posixLine('/bin/sh -lc "/opt/a && /opt/b"');
  assert.deepEqual([two.target, two.chained], [undefined, true]);
});
