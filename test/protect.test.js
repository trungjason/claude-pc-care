'use strict';
// Protected and sensitive paths (spec 6.2 rules 3 and 4). Every platform's rules are testable on any OS.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { isProtected, isSensitive, isInScope, normalizeTarget } = require('../lib/protect');

// Home paths are built from pieces so no personal-path literal lands in the repo (privacy test).
const WIN_HOME = ['C:', '\\Users\\alice'].join('');
const MAC_HOME = ['', 'Users', 'alice'].join('/');
const LIN_HOME = '/home/u';
const HOMES = { win32: WIN_HOME, darwin: MAC_HOME, linux: LIN_HOME };
const WIN_ENV = {
  LOCALAPPDATA: WIN_HOME + '\\AppData\\Local',
  APPDATA: WIN_HOME + '\\AppData\\Roaming',
  SystemRoot: 'C:\\Windows',
  ProgramFiles: 'C:\\Program Files',
  'ProgramFiles(x86)': 'C:\\Program Files (x86)',
};
const ENVS = { win32: WIN_ENV, darwin: {}, linux: {} };
const SCOPES = { win32: ['C:\\'], darwin: ['/'], linux: ['/'] };

function opts(platform, extra) {
  return { platform, home: HOMES[platform], env: ENVS[platform], scope: SCOPES[platform], ...extra };
}
const prot = (platform, p, extra) => isProtected(p, opts(platform, extra));

const PROTECTED = [
  ['win32', 'C:\\Windows\\System32\\x'],
  ['win32', 'c:\\windows\\temp\\x'],
  ['win32', 'C:/Windows/System32/x'],
  ['win32', 'C:\\Windows'],
  ['win32', 'C:\\Windows.\\System32\\x'],
  ['win32', '\\\\?\\C:\\Windows\\x'],
  ['win32', 'C:\\Program Files\\OldApp'],
  ['win32', 'C:\\Program Files (x86)\\OldApp\\bin'],
  ['win32', 'D:\\Program Files\\Other'],
  ['win32', WIN_HOME + '\\Documents\\report.docx'],
  ['win32', WIN_HOME + '\\Pictures'],
  ['win32', WIN_HOME + '\\Desktop\\a.txt'],
  ['win32', WIN_HOME + '\\Videos\\a.mp4'],
  ['win32', WIN_HOME + '\\Music\\a.mp3'],
  ['win32', WIN_HOME + '\\OneDrive\\Documents\\a.docx'],
  ['win32', WIN_HOME + '\\OneDrive\\Desktop\\a.txt'],
  ['win32', WIN_HOME + '\\onedrive\\pictures\\a.png'],
  ['win32', WIN_HOME + '\\.pc-care\\quarantine\\abc'],
  ['win32', 'C:\\data\\.pc-care-quarantine\\x'],
  ['win32', 'D:\\x'],
  ['win32', 'relative\\path'],
  ['darwin', '/System/Library/x'],
  ['darwin', '/usr/bin/env'],
  ['darwin', '/Library/Preferences/x'],
  ['darwin', '/Library'],
  ['darwin', MAC_HOME + '/Library/Preferences/x'],
  ['darwin', MAC_HOME + '/library/preferences/x'],
  ['darwin', MAC_HOME + '/Library'],
  ['darwin', MAC_HOME + '/Documents/a'],
  ['darwin', MAC_HOME + '/Desktop'],
  ['darwin', MAC_HOME + '/.pc-care/quarantine/q'],
  ['darwin', '~/Library/Preferences/x'],
  ['darwin', '~/Library/Caches/../Preferences/x'],
  ['darwin', '/etc/hosts'],
  ['darwin', '/private/etc/hosts'],
  ['linux', '/usr/lib/x'],
  ['linux', '/bin/sh'],
  ['linux', '/sbin/init'],
  ['linux', '/etc/passwd'],
  ['linux', '/boot/vmlinuz'],
  ['linux', LIN_HOME + '/Documents/a'],
  ['linux', LIN_HOME + '/Music'],
  ['linux', LIN_HOME + '/.pc-care/x'],
  ['linux', '/work/.pc-care-quarantine/x'],
  ['linux', 'relative/path'],
  ['linux', ''],
];

for (const [platform, p] of PROTECTED) {
  test(`protected (${platform}): ${p || '(empty)'}`, () => {
    const r = prot(platform, p);
    assert.equal(r.protected, true);
    assert.equal(typeof r.reason, 'string');
    assert.ok(r.reason.length > 0);
  });
}

const OPEN = [
  ['win32', WIN_HOME + '\\AppData\\Local\\Temp\\x'],
  ['win32', 'C:\\Windowsish\\x'],
  ['win32', 'C:\\ProgramData\\Vendor\\cache'],
  ['win32', WIN_HOME + '\\Downloads\\old.exe'],
  ['darwin', '~/Library/Caches/com.foo'],
  ['darwin', MAC_HOME + '/Library/Caches/com.foo'],
  ['darwin', MAC_HOME + '/Library/Logs/x.log'],
  ['darwin', '/Library/Caches/com.foo'],
  ['darwin', '/Library/Logs/DiagnosticReports/x'],
  ['darwin', MAC_HOME + '/Downloads/a.dmg'],
  ['linux', LIN_HOME + '/.cache/pip/x'],
  ['linux', '/var/tmp/x'],
  ['linux', LIN_HOME + '/Downloads/a.iso'],
];

for (const [platform, p] of OPEN) {
  test(`not protected (${platform}): ${p}`, () => {
    assert.deepEqual(prot(platform, p), { protected: false });
  });
}

test('case-sensitive on linux: /Etc is not /etc', () => {
  assert.equal(prot('linux', '/Etc/x').protected, false);
  assert.equal(prot('linux', LIN_HOME + '/documents/x').protected, false);
});

test('Program Files: medium-confidence leftover stays protected, high-confidence picked individually is not', () => {
  const p = 'C:\\Program Files\\OldApp';
  const high = { kind: 'leftover', confidence: 'high' };
  assert.equal(prot('win32', p, { finding: { kind: 'leftover', confidence: 'medium' }, individuallyPicked: true }).protected, true);
  assert.equal(prot('win32', p, { finding: high, individuallyPicked: false }).protected, true);
  assert.equal(prot('win32', p, { finding: high }).protected, true);
  assert.equal(prot('win32', p, { finding: { kind: 'other', confidence: 'high' }, individuallyPicked: true }).protected, true);
  assert.deepEqual(prot('win32', p, { finding: high, individuallyPicked: true }), { protected: false });
  assert.deepEqual(prot('win32', 'C:\\Program Files (x86)\\OldApp\\a', { finding: high, individuallyPicked: true }), { protected: false });
});

test('Program Files: an uninstall action is exempt from that rule only', () => {
  assert.deepEqual(prot('win32', 'C:\\Program Files\\OldApp', { action: 'uninstall' }), { protected: false });
  assert.equal(prot('win32', 'C:\\Windows\\System32\\x', { action: 'uninstall' }).protected, true);
  assert.equal(prot('win32', 'C:\\Program Files\\OldApp', { action: 'quarantine' }).protected, true);
  // scope still applies
  assert.equal(prot('win32', 'C:\\Program Files\\OldApp', { action: 'uninstall', scope: ['D:\\'] }).protected, true);
});

test('personal folders: unprotected only when the user picked the item individually', () => {
  for (const [platform, p] of [
    ['win32', WIN_HOME + '\\Documents\\a.docx'],
    ['win32', WIN_HOME + '\\OneDrive\\Pictures\\a.png'],
    ['darwin', MAC_HOME + '/Desktop/a'],
    ['linux', LIN_HOME + '/Videos/a'],
  ]) {
    assert.equal(prot(platform, p).protected, true, p);
    assert.deepEqual(prot(platform, p, { individuallyPicked: true }), { protected: false }, p);
  }
});

test('individual pick never lifts OS directory, quarantine, Library or scope protection', () => {
  const ip = { individuallyPicked: true, finding: { kind: 'leftover', confidence: 'high' } };
  assert.equal(prot('win32', 'C:\\Windows\\x', ip).protected, true);
  assert.equal(prot('win32', WIN_HOME + '\\.pc-care\\quarantine\\x', ip).protected, true);
  assert.equal(prot('win32', 'D:\\x', ip).protected, true);
  assert.equal(prot('darwin', MAC_HOME + '/Library/Preferences/x', ip).protected, true);
  assert.equal(prot('linux', '/etc/passwd', ip).protected, true);
});

test('the data dir named by PC_CARE_HOME is protected', () => {
  const dataDir = path.join(os.tmpdir(), 'pcc-data');
  const env = { ...ENVS.linux, PC_CARE_HOME: dataDir };
  const r = isProtected(path.join(dataDir, 'quarantine', 'x'), { platform: process.platform, home: LIN_HOME, env, scope: [path.parse(dataDir).root] });
  assert.equal(r.protected, true);
});

test('scope: only paths equal to or inside a scope entry are in scope', () => {
  assert.equal(prot('win32', 'D:\\x', { scope: ['C:\\'] }).protected, true);
  assert.equal(prot('win32', WIN_HOME + '\\Downloads\\a', { scope: ['C:\\'] }).protected, false);
  const scope = [WIN_HOME + '\\Downloads'];
  assert.equal(prot('win32', WIN_HOME + '\\Downloads\\a', { scope }).protected, false);
  assert.equal(prot('win32', WIN_HOME + '\\Downloads', { scope }).protected, false);
  assert.equal(prot('win32', WIN_HOME + '\\downloads\\A', { scope }).protected, false);
  assert.equal(prot('win32', WIN_HOME + '\\Downloads2\\a', { scope }).protected, true);
  assert.equal(prot('win32', WIN_HOME + '\\AppData\\a', { scope }).protected, true);
  assert.equal(prot('linux', '/var/tmp/x', { scope: ['/var/tmp'] }).protected, false);
  assert.equal(prot('linux', '/var/tmpx/x', { scope: ['/var/tmp'] }).protected, true);
  assert.equal(prot('linux', LIN_HOME + '/.cache/x', { scope: ['~/.cache'] }).protected, false);
});

test('scope: empty or missing scope means everything is out of scope', () => {
  assert.equal(prot('linux', '/var/tmp/x', { scope: [] }).protected, true);
  assert.equal(prot('linux', '/var/tmp/x', { scope: undefined }).protected, true);
  assert.equal(prot('win32', WIN_HOME + '\\Downloads\\a', { scope: [] }).protected, true);
});

test('.. cannot escape the scope or reach a protected place', () => {
  const scope = [LIN_HOME + '/.cache'];
  assert.equal(prot('linux', LIN_HOME + '/.cache/../.ssh/id_rsa', { scope }).protected, true);
  assert.equal(prot('linux', LIN_HOME + '/.cache/pip/../../Documents/a', { scope }).protected, true);
  assert.equal(prot('win32', WIN_HOME + '\\Downloads\\..\\..\\..\\Windows\\x', { scope: [WIN_HOME + '\\Downloads'] }).protected, true);
  assert.equal(prot('win32', WIN_HOME + '\\AppData\\Local\\..\\..\\Documents\\a').protected, true);
  assert.equal(prot('linux', LIN_HOME + '/.cache/a/../b', { scope }).protected, false);
});

test('a symlink out of scope is resolved when the path exists', (t) => {
  const dir = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'pcc-prot-')));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const inside = path.join(dir, 'inside');
  const outside = path.join(dir, 'outside');
  fs.mkdirSync(inside);
  fs.mkdirSync(outside);
  fs.writeFileSync(path.join(outside, 'secret'), 'x');
  try {
    fs.symlinkSync(outside, path.join(inside, 'link'), 'junction');
  } catch {
    t.skip('cannot create symlinks here');
    return;
  }
  const o = { platform: process.platform, home: dir, env: {}, scope: [inside] };
  assert.equal(isProtected(path.join(inside, 'link', 'secret'), o).protected, true);
  assert.equal(isProtected(path.join(inside, 'link', 'new-file'), o).protected, true);
  fs.writeFileSync(path.join(inside, 'real'), 'x');
  assert.equal(isProtected(path.join(inside, 'real'), o).protected, false);
  assert.equal(isProtected(path.join(inside, 'missing', 'x'), o).protected, false);
});

test('invalid input is protected, never throws', () => {
  for (const p of [undefined, null, 5, {}, 'a\0b', '   ']) {
    assert.equal(prot('linux', p).protected, true);
  }
});

// ---- sensitive ----

const SENSITIVE = [
  ['linux', LIN_HOME + '/.ssh/id_ed25519'],
  ['linux', '~/.ssh/id_ed25519'],
  ['linux', LIN_HOME + '/.ssh'],
  ['linux', LIN_HOME + '/.aws/credentials'],
  ['linux', LIN_HOME + '/.azure/x'],
  ['linux', LIN_HOME + '/.kube/config'],
  ['linux', LIN_HOME + '/.gnupg/pubring.kbx'],
  ['linux', '/home/u/project/.env'],
  ['linux', '/home/u/project/.env.production'],
  ['linux', '/home/u/project/sub/../.env'],
  ['linux', LIN_HOME + '/.config/Bitwarden/data.json'],
  ['linux', LIN_HOME + '/vault/work.kdbx'],
  ['linux', LIN_HOME + '/.mozilla/firefox/p.default/key4.db'],
  ['linux', LIN_HOME + '/.config/google-chrome/Default/Login Data'],
  ['darwin', MAC_HOME + '/Library/Keychains/login.keychain-db'],
  ['darwin', '/Library/Keychains/System.keychain'],
  ['darwin', MAC_HOME + '/Library/Application Support/Google/Chrome/Default/Cookies'],
  ['darwin', MAC_HOME + '/.ssh/config'],
  ['win32', WIN_HOME + '\\.ssh\\id_rsa'],
  ['win32', WIN_HOME + '\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Login Data'],
  ['win32', WIN_HOME + '\\appdata\\local\\google\\chrome\\user data\\default\\login data'],
  ['win32', WIN_HOME + '\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Network\\Cookies'],
  ['win32', WIN_HOME + '\\AppData\\Roaming\\Mozilla\\Firefox\\Profiles\\x.default\\key4.db'],
  ['win32', WIN_HOME + '\\AppData\\Roaming\\Microsoft\\Credentials\\ABC123'],
  ['win32', WIN_HOME + '\\AppData\\Roaming\\Microsoft\\Protect\\S-1-5-21\\key'],
  ['win32', WIN_HOME + '\\AppData\\Local\\Microsoft\\Vault\\x'],
  ['win32', WIN_HOME + '\\AppData\\Roaming\\Bitwarden\\data.json'],
  ['win32', 'D:\\code\\app\\.env'],
];

for (const [platform, p] of SENSITIVE) {
  test(`sensitive (${platform}): ${p}`, () => {
    assert.equal(isSensitive(p, { platform, home: HOMES[platform], env: ENVS[platform] }), true);
  });
}

const NOT_SENSITIVE = [
  ['linux', LIN_HOME + '/project/src/index.js'],
  ['linux', LIN_HOME + '/project/.environment/x'],
  ['linux', LIN_HOME + '/.sshx/a'],
  ['linux', LIN_HOME + '/project/.env/lib/python3/site.py'],
  ['linux', LIN_HOME + '/Downloads/a.zip'],
  ['darwin', MAC_HOME + '/Library/Caches/com.foo/x'],
  ['win32', WIN_HOME + '\\AppData\\Local\\Temp\\x.tmp'],
  ['win32', 'C:\\Windows\\System32\\notepad.exe'],
  ['win32', WIN_HOME + '\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Cache\\f_000001'],
];

for (const [platform, p] of NOT_SENSITIVE) {
  test(`not sensitive (${platform}): ${p}`, () => {
    assert.equal(isSensitive(p, { platform, home: HOMES[platform], env: ENVS[platform] }), false);
  });
}

test('sensitive: honours XDG_CONFIG_HOME and falls back to defaults when env vars are missing', () => {
  const xdg = { XDG_CONFIG_HOME: '/custom/cfg' };
  assert.equal(isSensitive('/custom/cfg/Bitwarden/x', { platform: 'linux', home: LIN_HOME, env: xdg }), true);
  assert.equal(isSensitive(LIN_HOME + '/.config/Bitwarden/x', { platform: 'linux', home: LIN_HOME, env: {} }), true);
  assert.equal(isSensitive(WIN_HOME + '\\AppData\\Roaming\\Microsoft\\Credentials\\x', { platform: 'win32', home: WIN_HOME, env: {} }), true);
  const odd = { APPDATA: 'E:\\Roam' };
  assert.equal(isSensitive('E:\\Roam\\Microsoft\\Credentials\\x', { platform: 'win32', home: WIN_HOME, env: odd }), true);
});

test('sensitive: invalid input is never sensitive-by-crash; a relative .env still asks', () => {
  assert.equal(isSensitive(undefined, { platform: 'linux', home: LIN_HOME, env: {} }), false);
  assert.equal(isSensitive('.env', { platform: 'linux', home: LIN_HOME, env: {} }), true);
});

test('the pattern data files are valid JSON with the expected top-level keys', () => {
  const dir = path.join(__dirname, '..', 'data');
  const prot = JSON.parse(fs.readFileSync(path.join(dir, 'protected-paths.json'), 'utf8'));
  const sens = JSON.parse(fs.readFileSync(path.join(dir, 'sensitive-paths.json'), 'utf8'));
  assert.ok(prot.osDirs && prot.library && prot.programFiles && prot.personal);
  assert.ok(sens.dirs && Array.isArray(sens.fileNames));
});

// ---- fix round 1 ----

test('C1: ancestors of protected roots are protected (a whole-tree move would carry them along)', () => {
  assert.equal(prot('linux', '/').protected, true);
  assert.equal(prot('linux', LIN_HOME).protected, true);
  assert.equal(prot('linux', '/home').protected, true);
  assert.equal(prot('win32', 'C:\\').protected, true);
  assert.equal(prot('win32', 'C:\\Users').protected, true);
  assert.equal(prot('win32', WIN_HOME).protected, true);
  assert.equal(prot('win32', WIN_HOME + '\\OneDrive').protected, true);
  assert.equal(prot('darwin', '/').protected, true);
  assert.equal(prot('darwin', MAC_HOME).protected, true);
  assert.equal(prot('darwin', '/Users').protected, true);
  // still not protected: siblings and unrelated parents
  assert.equal(prot('win32', WIN_HOME + '\\AppData').protected, false);
  assert.equal(prot('win32', WIN_HOME + '\\Downloads').protected, false);
  assert.equal(prot('darwin', MAC_HOME + '/Library/Caches').protected, false);
  assert.equal(prot('linux', LIN_HOME + '/.cache').protected, false);
  assert.equal(prot('linux', '/var/tmp').protected, false);
  // an individual pick never lifts an ancestor of a personal folder or of the data dir
  const ip = { individuallyPicked: true };
  assert.equal(prot('win32', WIN_HOME, ip).protected, true);
  assert.equal(prot('win32', WIN_HOME + '\\OneDrive', ip).protected, true);
  assert.equal(prot('linux', '/', ip).protected, true);
  // ...but the personal folder itself can be picked
  assert.equal(prot('win32', WIN_HOME + '\\Documents', ip).protected, false);
});

test('C1: an ancestor of Program Files is protected even for a picked high-confidence leftover', () => {
  const ip = { individuallyPicked: true, finding: { kind: 'leftover', confidence: 'high' } };
  assert.equal(prot('win32', 'C:\\', ip).protected, true);
  assert.equal(prot('win32', 'C:\\Program Files', ip).protected, true);
  assert.equal(prot('win32', 'C:\\Program Files\\OldApp', ip).protected, false);
});

test('I1: a link at the end of the path is judged as the entry itself, not its target', (t) => {
  const dir = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'pcc-link-')));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const docs = path.join(dir, 'Documents');
  const other = path.join(dir, 'Downloads', 'other');
  fs.mkdirSync(docs);
  fs.mkdirSync(other, { recursive: true });
  fs.writeFileSync(path.join(docs, 'plain'), 'x');
  try {
    fs.symlinkSync(other, path.join(docs, 'link'), 'junction');
  } catch {
    t.skip('cannot create symlinks here');
    return;
  }
  const o = { platform: process.platform, home: dir, env: {}, scope: [dir] };
  assert.equal(isProtected(path.join(docs, 'plain'), o).protected, true);
  assert.equal(isProtected(path.join(docs, 'link'), o).protected, true, 'link inside a protected folder');
  // a link outside protected places that points INTO one is also refused (target is protected)
  const into = path.join(dir, 'Downloads', 'into');
  fs.symlinkSync(docs, into, 'junction');
  assert.equal(isProtected(into, o).protected, true, 'link whose target is protected');
  assert.equal(isProtected(into, { ...o, individuallyPicked: true }).protected, false);
  // a harmless link stays unprotected
  const ok = path.join(dir, 'Downloads', 'ok');
  fs.symlinkSync(other, ok, 'junction');
  assert.equal(isProtected(ok, o).protected, false);
});

test('I2: missing home defaults to the real home on this platform, else fails safe', () => {
  const real = os.homedir();
  const sep = path.sep;
  const docs = real + sep + 'Documents' + sep + 'a';
  const noHome = { platform: process.platform, env: {}, scope: [path.parse(real).root] };
  assert.equal(isProtected(docs, noHome).protected, true);
  assert.equal(isSensitive(real + sep + '.ssh' + sep + 'id_rsa', { platform: process.platform, env: {} }), true);
  // another platform with no home: cannot know where personal folders are
  assert.equal(isProtected('/var/tmp/x', { platform: process.platform === 'win32' ? 'linux' : 'win32', env: {}, scope: ['/'] }).protected, true);
  assert.equal(isSensitive('/var/tmp/x', { platform: process.platform === 'win32' ? 'linux' : 'win32', env: {} }), true);
});

test('I3: OneDrive for Business folders are personal folders', () => {
  const biz = WIN_HOME + '\\OneDrive - Contoso';
  const env = { ...WIN_ENV, OneDriveCommercial: biz };
  assert.equal(prot('win32', biz + '\\Documents\\a', { env }).protected, true);
  assert.equal(prot('win32', biz + '\\Desktop', { env }).protected, true);
  assert.equal(prot('win32', biz, { env }).protected, true);
  // pattern match under home even when the env var is not set
  assert.equal(prot('win32', WIN_HOME + '\\OneDrive - Fabrikam Inc\\Pictures\\a.png').protected, true);
  assert.equal(prot('win32', WIN_HOME + '\\OneDrive - Fabrikam Inc\\Documents\\a', { individuallyPicked: true }).protected, false);
  assert.equal(prot('win32', WIN_HOME + '\\OneDrive - Fabrikam Inc\\Misc\\a').protected, false);
  assert.equal(prot('win32', 'E:\\Work\\OD\\Documents\\a', { env: { ...WIN_ENV, OneDriveCommercial: 'E:\\Work\\OD' }, scope: ['E:\\'] }).protected, true);
});

test('I4: more OS directories are protected; cache/log/tmp stay open', () => {
  for (const p of ['/lib/x', '/lib64/x', '/lib32/x', '/libx32/x', '/proc/1', '/sys/x', '/dev/null', '/run/x', '/var/lib/dpkg/x']) {
    assert.equal(prot('linux', p).protected, true, p);
  }
  for (const p of ['/var/cache/x', '/var/log/x', '/var/tmp/x', '/opt/vendor/x']) {
    assert.equal(prot('linux', p).protected, false, p);
  }
  assert.equal(prot('darwin', '/private/var/db/x').protected, true);
  assert.equal(prot('darwin', '/var/db/x').protected, true);
  for (const p of ['C:\\Boot\\x', 'C:\\Recovery\\x', 'C:\\System Volume Information\\x', 'C:\\pagefile.sys', 'C:\\hiberfil.sys', 'C:\\swapfile.sys', 'D:\\pagefile.sys', 'd:\\HIBERFIL.SYS']) {
    assert.equal(prot('win32', p, { scope: ['C:\\', 'D:\\'] }).protected, true, p);
  }
  assert.equal(prot('win32', 'D:\\data\\pagefile.sys', { scope: ['D:\\'] }).protected, false);
});

// ---- task 5 carry-over (quarantine roots, volumes, other profiles, link scope, normalisation) ----

test('T5-B1: every root recorded in the quarantine index is protected, whatever it is called', (t) => {
  const dir = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'pcc-qidx-')));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const data = path.join(dir, 'data');
  const root = path.join(dir, 'vol', 'odd-root-name');
  const other = path.join(dir, 'vol', 'other-dir');
  fs.mkdirSync(path.join(data, 'quarantine'), { recursive: true });
  fs.mkdirSync(root, { recursive: true });
  fs.mkdirSync(other, { recursive: true });
  const o = { platform: process.platform, home: path.join(dir, 'h', 'home'), env: { PC_CARE_HOME: data }, scope: [path.join(dir, 'vol')] };
  // no index yet: nothing recorded, so the odd name is just a folder
  assert.equal(isProtected(path.join(root, 'run1', 'f'), o).protected, false);
  fs.writeFileSync(path.join(data, 'quarantine', 'index.json'), JSON.stringify({ roots: [root] }));
  const r = isProtected(path.join(root, 'run1', 'f'), o);
  assert.equal(r.protected, true);
  assert.match(r.reason, /quarantine/);
  assert.equal(isProtected(root, o).protected, true);
  assert.equal(isProtected(other, o).protected, false);
  // a corrupt index never throws and never un-protects the fixed rules
  fs.writeFileSync(path.join(data, 'quarantine', 'index.json'), '{nope');
  assert.equal(isProtected(path.join(dir, 'vol', 'x'), o).protected, false);
  assert.equal(isProtected(path.join(dir, 'vol', '.pc-care-quarantine', 'x'), o).protected, true);
});

test('T5-B2: bare volume roots and UNC share roots are protected; system folders on any volume', () => {
  const both = { scope: ['D:\\', '\\\\nohost.invalid\\share'] };
  for (const p of ['D:\\', 'd:', 'E:/', '\\\\nohost.invalid\\share', '\\\\nohost.invalid\\share\\']) {
    assert.equal(prot('win32', p, { scope: ['D:\\', 'E:\\', '\\\\nohost.invalid\\share'] }).protected, true, p);
  }
  for (const p of ['D:\\System Volume Information\\x', 'D:\\system volume information', 'E:\\$Recycle.Bin\\S-1-5\\a', 'D:\\$RECYCLE.BIN']) {
    assert.equal(prot('win32', p, { scope: ['D:\\', 'E:\\'] }).protected, true, p);
  }
  assert.equal(prot('win32', 'D:\\data\\a', both).protected, false);
  assert.equal(prot('win32', '\\\\nohost.invalid\\share\\data\\a', both).protected, false);
  assert.equal(prot('win32', 'D:\\data\\$Recycle.Bin', both).protected, false);
});

test('T5-B3: other users\' profiles are protected (siblings of home), except Public / Shared', () => {
  const winParent = 'C:\\Users';
  assert.equal(prot('win32', winParent + '\\bob\\Downloads\\x').protected, true);
  assert.equal(prot('win32', winParent + '\\bob').protected, true);
  assert.equal(prot('win32', winParent + '\\BOB\\x').protected, true);
  assert.equal(prot('win32', winParent + '\\Public\\Downloads\\x').protected, false);
  assert.equal(prot('win32', WIN_HOME + '\\Downloads\\x').protected, false);
  assert.equal(prot('darwin', '/Users/bob/Downloads/x').protected, true);
  assert.equal(prot('darwin', '/Users/Shared/x').protected, false);
  assert.equal(prot('linux', '/home/bob/.cache/x').protected, true);
  assert.equal(prot('linux', '/home/Shared/x').protected, true, 'Shared is exempt only on macOS');
  assert.equal(prot('linux', '/home/u/.cache/x').protected, false);
  // a home directly under a root has no "sibling profiles": do not protect the world
  const rootHome = { home: '/root', scope: ['/var/tmp', '/opt'] };
  assert.equal(prot('linux', '/var/tmp/x', rootHome).protected, false);
  assert.equal(prot('linux', '/opt/x', rootHome).protected, false);
  assert.equal(prot('win32', 'D:\\data\\x', { home: 'D:\\alice', scope: ['D:\\'] }).protected, false);
});

test('T5-B4: an entry inside scope whose link target lies outside scope is refused', (t) => {
  const dir = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'pcc-lscope-')));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const inside = path.join(dir, 'inside');
  const outside = path.join(dir, 'outside');
  fs.mkdirSync(inside);
  fs.mkdirSync(outside);
  try {
    fs.symlinkSync(outside, path.join(inside, 'link'), 'junction');
  } catch {
    t.skip('cannot create symlinks here');
    return;
  }
  fs.mkdirSync(path.join(inside, 'real'));
  const o = { platform: process.platform, home: path.join(dir, 'h', 'home'), env: {}, scope: [inside] };
  const r = isProtected(path.join(inside, 'link'), o);
  assert.deepEqual(r, { protected: true, reason: 'link target outside scope' });
  assert.equal(isProtected(path.join(inside, 'real'), o).protected, false);
});

test('T5-B5: normalizeTarget strips trailing separators (not from a root) and isProtected judges the same path', () => {
  assert.equal(normalizeTarget('C:\\x\\y\\', 'win32'), 'C:\\x\\y');
  assert.equal(normalizeTarget('C:\\x\\y\\\\', 'win32'), 'C:\\x\\y');
  assert.equal(normalizeTarget('C:/x/y/', 'win32'), 'C:/x/y');
  assert.equal(normalizeTarget('C:\\', 'win32'), 'C:\\');
  assert.equal(normalizeTarget('\\\\srv\\share\\', 'win32'), '\\\\srv\\share\\');
  assert.equal(normalizeTarget('/a/b//', 'linux'), '/a/b');
  assert.equal(normalizeTarget('/', 'linux'), '/');
  assert.equal(normalizeTarget('/a/b', 'linux'), '/a/b');
  assert.equal(normalizeTarget(5, 'linux'), 5);
  assert.equal(prot('linux', '/var/tmp/x/', { scope: ['/var/tmp'] }).protected, false);
  assert.equal(prot('linux', '/etc/', { scope: ['/'] }).protected, true);
});

// ---- task 5 fix round 1: a backslash is a separator on win32 only ----

test('F1: on POSIX a trailing backslash is part of the file name, not a separator', () => {
  assert.equal(normalizeTarget('/a/b\\', 'linux'), '/a/b\\');
  assert.equal(normalizeTarget('/a/b\\', 'darwin'), '/a/b\\');
  assert.equal(normalizeTarget('/a/b\\/', 'linux'), '/a/b\\');
  assert.equal(normalizeTarget('C:\\a\\b\\', 'win32'), 'C:\\a\\b');
  // `~\x` is not a home-relative path on POSIX, but is on win32
  assert.equal(isSensitive('~\\.ssh', { platform: 'linux', home: LIN_HOME, env: {} }), false);
  assert.equal(isSensitive('~\\.ssh', { platform: 'win32', home: WIN_HOME, env: WIN_ENV }), true);
});

test('isInScope: the path itself must be inside a scope entry; a bare drive letter means the drive root', () => {
  const w = { platform: 'win32', home: WIN_HOME, env: {} };
  assert.equal(isInScope('D:\\$Recycle.Bin', ['D:\\'], w), true);
  assert.equal(isInScope('D:\\$Recycle.Bin', ['d:'], w), true);
  assert.equal(isInScope('D:\\$Recycle.Bin', ['D:\\Projects'], w), false);
  assert.equal(isInScope('D:\\Projects\\x', ['D:\\Projects'], w), true);
  assert.equal(isInScope('D:\\$Recycle.Bin', [], w), false);
  assert.equal(isInScope('D:\\$Recycle.Bin', undefined, w), false);
  assert.equal(isInScope('relative', ['D:\\'], w), false);
  const m = { platform: 'darwin', home: MAC_HOME, env: {} };
  assert.equal(isInScope(`${MAC_HOME}/.Trash`, [MAC_HOME], m), true);
  assert.equal(isInScope(`${MAC_HOME}/.Trash`, [`${MAC_HOME}/Documents`], m), false);
  assert.equal(isInScope(`${MAC_HOME}/.Trash`, ['/'], m), true);
});

// ---- Task 11 follow-up F1: 8.3 short names ----

test('F1 (short names): a short-name spelling of a protected folder is protected on any host', () => {
  for (const p of [
    'C:\\WINDOW~1\\System32\\drivers',
    'C:\\WINDOW~1',
    'C:\\PROGRA~1\\OldApp',
    'C:\\PROGRA~2\\OldApp\\bin',
    'c:\\progra~1\\oldapp',
    WIN_HOME.replace('alice', 'ALICE~1') + '\\Documents\\a.docx',
    'C:\\Windows\\SYSTEM~1\\x',
  ]) {
    assert.equal(prot('win32', p, { scope: ['C:\\'] }).protected, true, p);
  }
});

test('F1 (short names): an unresolvable short name is never an allow, even in a harmless-looking place', () => {
  // The folder does not exist (or this host is not Windows), so the short name cannot be mapped to a real one.
  const r = prot('win32', 'C:\\NOSUCH~1\\cache\\x', { scope: ['C:\\'] });
  assert.equal(r.protected, true);
  assert.match(r.reason, /short/i);
  assert.equal(prot('win32', 'C:\\data\\FILE~1.TMP', { scope: ['C:\\'] }).protected, true);
  // The same path with an ordinary name is fine.
  assert.equal(prot('win32', 'C:\\data\\cache\\x', { scope: ['C:\\'] }).protected, false);
});

test('F1 (short names): trailing dots and spaces in a segment are ignored, as Windows does', () => {
  for (const p of ['C:\\Windows .\\System32\\x', 'C:\\Windows...\\x', 'C:\\Program Files.\\OldApp', 'C:\\Windows \\x', 'C:\\Windows\\System32. \\x']) {
    assert.equal(prot('win32', p, { scope: ['C:\\'] }).protected, true, p);
  }
  assert.equal(prot('win32', 'C:\\data\\cache. \\x', { scope: ['C:\\'] }).protected, false);
});

test('F1 (short names): non-Windows platforms are untouched by the short-name rule', () => {
  assert.equal(prot('linux', '/var/tmp/FILE~1/x', { scope: ['/var/tmp'] }).protected, false);
  assert.equal(prot('darwin', MAC_HOME + '/.cache/A~1/x', { scope: [MAC_HOME + '/.cache'] }).protected, false);
});

test('F1 (short names): a real short-name spelling resolves to the long path and keeps working (the temp folder case)', { skip: process.platform !== 'win32' }, (t) => {
  const { execFileSync } = require('child_process');
  const dir = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'pcc-short-')));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const long = path.join(dir, 'a-rather-long-folder-name');
  fs.mkdirSync(long);
  fs.writeFileSync(path.join(long, 'f.txt'), 'x');
  let short;
  try {
    short = execFileSync('cmd.exe', ['/d', '/c', `for %I in ("${long}") do @echo %~sI`], { encoding: 'utf8' }).trim();
  } catch {
    t.skip('cannot ask for a short name here');
    return;
  }
  if (!/~\d/.test(short)) {
    t.skip('8.3 names are not generated on this volume');
    return;
  }
  const o = { platform: 'win32', home: dir, env: {}, scope: [dir] };
  // Resolves to a folder inside scope: allowed, as %TEMP% (often a short path) must keep working.
  assert.equal(isProtected(path.join(short, 'f.txt'), o).protected, false);
  assert.equal(isProtected(path.join(short, 'gone.txt'), o).protected, false);
  // The real Windows folder under its short name is still refused.
  const sys = execFileSync('cmd.exe', ['/d', '/c', `for %I in ("${process.env.SystemRoot}") do @echo %~sI`], { encoding: 'utf8' }).trim();
  assert.equal(isProtected(path.join(sys, 'System32'), { ...o, scope: ['C:\\'] }).protected, true);
});
