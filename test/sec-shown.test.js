'use strict';
// What a prompt, a plan and a report show of a command that is long, has several parts or hides something
// (Task 19 part 0: E11 and E12). All data invented; nothing is run.
const test = require('node:test');
const assert = require('node:assert/strict');
const { maskSecrets, maskText, maskCommand, shownLine } = require('../lib/mask');
const { summarizePlan } = require('../lib/plan');
const { renderSecurity } = require('../lib/report');
const { disableAction } = require('../lib/scan/security/actions');
const { listPersistence, PERSISTENCE_SCRIPT } = require('../lib/scan/security/persistence');
const { suspect, overlong } = require('../lib/scan/security/suspect');
const { fakeExec } = require('./helpers/fake-exec');

const SYS = 'C:\\Windows\\System32\\';
const EVIL = 'C:\\apps\\x9\\evil.exe';
const RUN = 'HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run';
const PAD = '-v '.repeat(300);
const decoys = (n) => Array.from({ length: n }, (_, i) => `C:\\data\\d${i}.exe`);

// The startup entries of an invented Windows PC.
async function entriesOf({ runKeys = [], tasks = [] }) {
  const value = {
    runKeys: runKeys.map((k) => ({ key: RUN, ...k })), approved: [], startup: [], classes: [], netDrives: [], errors: [],
    tasks: [{ name: 'Other', folder: '\\', state: 'Ready', execute: 'C:\\apps\\o.exe', args: '' }, ...tasks],
    services: [{ name: 'OtherSvc', path: 'C:\\apps\\s.exe', start: 'Auto', delayed: false }],
  };
  const exec = fakeExec((cmd, args, opts) => (opts.input === PERSISTENCE_SCRIPT ? { stdout: JSON.stringify(value) } : { code: 1 }));
  return listPersistence({ platform: 'win32', env: { SystemRoot: 'C:\\Windows' }, home: 'C:\\h', isAdmin: false, exec });
}
const planOf = (...actions) => summarizePlan({ items: actions.map((action) => ({ title: 't', sizeBytes: 0, action })) });
const planOfEntries = (rows) => planOf(...disableAction(rows));
const runText = async (value) => planOfEntries((await entriesOf({ runKeys: [{ name: 'x9', value }] })).filter((e) => e.name === 'x9'));
const names = (text) => (/it runs or names ([^\n]*)/.exec(text) || [])[1] || '';

test('E11: a task with several actions shows every one of them, whichever file the finding is about', async () => {
  const task = (execute, args = '', more = {}) => ({ name: 'T', folder: '\\', state: 'Ready', execute, args, ...more });
  const rows = (await entriesOf({ tasks: [task('C:\\apps\\a.exe', '/S'), task(EVIL, '--port 80'), task('C:\\apps\\c.exe')] })).filter((e) => e.name === 'T');
  const text = planOfEntries([rows[1]]);
  assert.match(text, /which runs: C:\\apps\\x9\\evil\.exe --port 80/);
  assert.match(text, /also runs: C:\\apps\\a\.exe \/S/);
  assert.match(text, /also runs: C:\\apps\\c\.exe/);
  assert.equal(text.match(/disable autostart T /g).length, 1);
  // each is cut by itself and says so, and a long list says how many are missing
  const many = (await entriesOf({ tasks: [task(EVIL, PAD), ...Array.from({ length: 14 }, (_, i) => task(`C:\\apps\\n${i}.exe`))] })).filter((e) => e.name === 'T');
  const long = planOfEntries([many[0]]);
  assert.match(long, /evil\.exe.* \.\.\. \(\d+ characters left out\)/);
  assert.equal(long.match(/also runs: /g).length, 10);
  assert.match(long, /and 4 more actions/);
  // an action that is Windows' own is not listed by the scan, but the task runs it all the same
  const mixed = (await entriesOf({ tasks: [{ ...task(`${SYS}defrag.exe`, '-c'), folder: '\\Microsoft\\X\\' }, { ...task(EVIL), folder: '\\Microsoft\\X\\' }] })).filter((e) => e.name === 'T');
  assert.match(planOfEntries(mixed), /1 more action.* Windows/);
});

test('E11: white space and invisible characters do not push an encoded part out of what is judged', () => {
  const b64 = 'aQBlAHgAIABmAG8AbwBiAGEAcgA=';
  for (const pad of [' ', '\t', '\u00a0', '\u3164', '\u200b']) assert.equal(suspect(`powershell.exe ${pad.repeat(9000)} -enc ${b64}`), 'encoded PowerShell', pad.codePointAt(0).toString(16));
  assert.equal(suspect('curl https://x.invalid/a -o b\necho c | sh'), null, 'two lines are still two commands');
  assert.equal(overlong(`a.exe ${' '.repeat(9000)}b`), false);
  assert.equal(overlong(`a.exe ${'-v '.repeat(3000)}`), true);
});

test('E11: the file that is started comes first behind a cut, whatever the number of decoys', async () => {
  for (const [value, first] of [
    [`${SYS}cmd.exe /c echo ${decoys(30).join(' ')} & ${EVIL}`, EVIL],
    [`${SYS}cmd.exe /c echo ${decoys(30).join(' ')} & evil.exe`, 'evil.exe'],
    [`${SYS}cmd.exe /c echo ${decoys(30).join(' ')} & x9svc`, 'x9svc'],
    [`${SYS}cmd.exe /c echo ${decoys(30).join(' ')} & start "" ${EVIL}`, EVIL],
    [`${SYS}cmd.exe /c echo ${decoys(30).join(' ')} & node late.js`, 'late.js'],
    [`"C:\\apps\\node.exe" ${decoys(30).map((d) => `--require ${d.replace('.exe', '.js')}`).join(' ')} C:\\apps\\late.js`, 'C:\\apps\\late.js'],
    [`"C:\\apps\\python.exe" ${decoys(30).map((d) => `-W ${d.replace('.exe', '.py')}`).join(' ')} C:\\apps\\late.py`, 'C:\\apps\\late.py'],
  ]) {
    const listed = names(await runText(value));
    assert.ok(listed.startsWith(first) || listed.startsWith(`node, ${first}`), `${first}: ${listed.slice(0, 200)}`);
    assert.match(listed, / and \d+ more/);
  }
});

test('E12a: file names that are not ASCII are named, and files behind what is judged are counted', async () => {
  for (const file of ['\u00e9vil.exe', '\u043f\u0440\u043e\u0433.js', '\u5b89\u88c5.bat']) {
    assert.ok(names(await runText(`"C:\\apps\\node.exe" ${PAD}${file}`)).includes(file), file);
  }
  assert.equal(maskSecrets('app \u043f\u0440\u043e\u0433.js \u043f\u0440\u043e\u0433'), 'app \u043f\u0440\u043e\u0433.js ***');
  // 7 bare names after 4000 characters: nothing else counts them
  const bare = Array.from({ length: 7 }, (_, i) => `late${i}.js`);
  const [row] = (await entriesOf({ runKeys: [{ name: 'x9', value: `"C:\\apps\\a.exe" ${'-v '.repeat(1500)}${bare.join(' ')}` }] })).filter((e) => e.name === 'x9');
  assert.equal(row.unlisted, 7);
  // paths there are counted once, not once by each reader
  const paths = decoys(9);
  const [other] = (await entriesOf({ runKeys: [{ name: 'x9', value: `"C:\\apps\\a.exe" ${'-v '.repeat(1500)}${paths.join(' ')}` }] })).filter((e) => e.name === 'x9');
  assert.equal(other.mentions.length + (other.behind || []).length + other.unlisted, 9);
});

test('E12b: a command that was masked and cut when it was read keeps its number in the report', () => {
  const stored = maskSecrets(`C:\\apps\\a.exe --token hunter2 ${'-v '.repeat(200)}`);
  const total = Number(/\((\d+) characters left out\)$/.exec(stored)[1]);
  const f = { id: 'a', severity: 'suspicious', title: 't', reasons: [], actions: [], evidence: { processes: [{ commandLine: stored }] } };
  const line = renderSecurity({ findings: [f] }).split('\n').find((l) => l.includes('Command:'));
  const body = stored.replace(/ \.\.\. \(\d+ characters left out\)$/, '');
  assert.equal(line, `    Command: ${body.slice(0, 160).trimEnd()} ... (${total + body.length - 160} characters left out)`);
});

test('E12c: characters that cannot be seen are said for a command, a path and a place, as for a name', async () => {
  const hint = /holds? hidden characters/;
  assert.match(await runText('C:\\apps\\a.exe C:\\x\\b\u200b.js'), hint);
  assert.doesNotMatch(await runText('C:\\apps\\a.exe\tC:\\x\\b.js'), hint);
  const entry = (more) => planOf({ type: 'disable-autostart', reversible: true, entries: [{ kind: 'run-key', name: 'x9', location: 'HKCU\\Run', command: 'a.exe', ...more }] });
  assert.doesNotMatch(entry({}), hint);
  assert.match(entry({ path: 'C:\\apps\\a\u202e.exe' }), /its path holds hidden characters/);
  assert.match(entry({ location: 'HKCU\\R\u3164un' }), /its place holds hidden characters/);
  assert.match(entry({ name: 'a\u200bb', path: 'C:\\apps\\a\u202e.exe' }), /its real name and path hold hidden characters/);
  assert.match(planOf({ type: 'quarantine-file', reversible: true, path: 'C:\\apps\\a\u200b.exe' }), /its path holds hidden characters/);
  assert.match(planOf({ type: 'stop-process', reversible: false, path: 'C:\\apps\\a\u200b.exe', processes: [{ pid: 9 }] }), /its path holds hidden characters/);
  assert.match(planOf({ type: 'uninstall', reversible: false, kind: 'exe', name: 'x', command: ['C:\\apps\\u\u200b.exe', '/S'], argLine: '/S' }), /its command holds hidden characters/);
});

test('E12d: names of signed programs in the report mark their cut', () => {
  const name = `${'n'.repeat(120)}.exe`;
  const f = { id: 'a', severity: 'look', title: 't', reasons: [], actions: [], innocent: 'i', evidence: { path: `C:\\apps\\${name}`, signals: ['user-writable-location'], signature: { status: 'valid' } } };
  assert.match(renderSecurity({ findings: [f] }), /n{80} \.\.\. \(44 characters left out\)/);
  assert.equal(maskText('plain'), 'plain');
});

test('quotes inside a word behind the end of what is judged: it is shown, and the files in that word are counted', () => {
  // what a shell makes of a quote inside quotes: '"'"' holds the words around it together as one
  const q = `'"'"'`;
  const tail = `x[${q}C:\\one two\\far.exe${q},(${q}run it${q},b)];`;
  const line = `C:\\Tools\\run.exe ${'first second '.repeat(900)}${tail}`;
  assert.match(maskSecrets(line), /characters left out\)$/);
  assert.ok(shownLine(maskCommand(line)).beyond.length > 0);
});
