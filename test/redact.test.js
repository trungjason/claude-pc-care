'use strict';
// Task 19: what is taken out of text that is meant for other people. All names, addresses and paths are invented.
const test = require('node:test');
const assert = require('node:assert/strict');
const { redact, leftovers, sharePath, identityOf } = require('../lib/redact');
const { codeSpan, writer } = require('../lib/markdown');
// loaded where they are used, so that a missing one fails its own tests
const later = (name) => require(`../lib/${name}`);

const U = 'Users';
const WIN = (user, sep = '\\') => ['C:', U, user].join(sep);
const HOME = WIN('zoltan');
const ID = {
  platform: 'win32', home: HOME, username: 'zoltan', hostname: 'KESTREL-PC', domains: ['FJORDWORKS'], users: ['brunhilde', 'Ana Lopes'],
  ips: ['203.0.113.77', '2001:db8:5:6:7:8:9:a', 'fe80::1234'], macs: ['02:00:5e:10:20:30'],
};
const cases = (list, id = ID) => {
  for (const [text, want] of list) {
    const got = redact(text, id);
    assert.equal(got, want, text);
    assert.equal(redact(got, id), got, `twice: ${text}`);
    assert.deepEqual(leftovers(got, id), [], `left: ${got}`);
  }
};

test('the home folder in every spelling', () => {
  cases([
    [`${HOME}\\x.exe`, '<HOME>\\x.exe'],
    [`${WIN('zoltan', '/')}/x`, '<HOME>/x'],
    [WIN('ZOLTAN').toUpperCase(), '<HOME>'],
    [JSON.stringify(`${HOME}\\x.exe`), '"<HOME>\\\\x.exe"'],
    [`\\\\?\\${HOME}\\x`, '<HOME>\\x'],
    [`/c/${U}/zoltan/x`, '<HOME>/x'],
    [`/mnt/c/${U}/zoltan/x`, '<HOME>/x'],
    [`D:\\backup\\${U}\\zoltan\\x`, 'D:\\backup\\<HOME>\\x'],
    [encodeURIComponent(`${HOME}\\x.exe`), '<HOME>%5Cx.exe'],
    [encodeURIComponent(encodeURIComponent(HOME)), '<HOME>'],
    [WIN('ZOLTAN~1'), '<HOME>'],
    [`${WIN('zoltan.KESTREL-PC')}\\x`, '<HOME>\\x'],
  ]);
  cases([[`/${U}/zoltan/x`, '<HOME>/x'], ['/private/var/folders/ab/c1d2e3/T/x', '<TEMP>/x']], { ...ID, platform: 'darwin', home: `/${U}/zoltan` });
  cases([['/home/zoltan/x', '<HOME>/x'], ['/run/media/zoltan/x', '<USER-MEDIA>/x'], ['/home/zoltan', '<HOME>']], { ...ID, platform: 'linux', home: '/home/zoltan' });
  cases([['E:\\Profiles\\zoltan\\a.exe', '<HOME>\\a.exe']], { ...ID, home: 'E:\\Profiles\\zoltan' });
});

test('other people of this PC, known or not, but not the shared folders', () => {
  cases([
    [`${WIN('brunhilde')}\\x`, '<OTHER-HOME>\\x'], [`${WIN('nobody knows')}\\x`, '<OTHER-HOME>\\x'], [`${WIN('GUNTHE~2')}\\x`, '<OTHER-HOME>\\x'], ['/home/hagen/x', '<OTHER-HOME>/x'],
    ['Tool of Brunhilde', 'Tool of <USER>'], ['ana.lopes.exe', '<USER>.exe'], ['AnaLopes Tools', '<USER> Tools'], ['Lopes backup', '<USER> backup'],
    [`${WIN('Public')}\\x`, `${WIN('Public')}\\x`], [`${WIN('Default')}\\x`, `${WIN('Default')}\\x`],
  ]);
});

test('the user name anywhere, whatever its case, form or neighbours', () => {
  cases([
    ['ZoltanBackup.exe', '<USER>Backup.exe'], ['my_zoltan_tool', 'my_<USER>_tool'], ['D:\\apps\\Zoltan Tools\\a.exe', 'D:\\apps\\<USER> Tools\\a.exe'],
    ['zo\u200bltan', '<USER>'], ['\uff3a\uff4f\uff4c\uff54\uff41\uff4e', '<USER>'], ['z\u00f3lt\u00e1n', '<USER>'], ['zo\u0301lta\u0301n', '<USER>'],
    ['zolt%61n', '<USER>'], ['z\\u006fltan', '<USER>'], ['z&#111;ltan', '<USER>'],
  ]);
  cases([['J\u00f3zsef', '<USER>'], ['jo\u0301zsef', '<USER>'], ['JOZSEF~1', '<USER>']], { ...ID, username: 'J\u00f3zsef', home: WIN('J\u00f3zsef') });
});

test('the computer name, also around the user name, in shares, domains and addresses', () => {
  cases([
    ['made on kestrel-pc', 'made on <HOST>'], ['kestrel-pc.local', '<HOST>'], ['Kestrel PC', '<HOST>'], ['\\\\KESTREL-PC\\c$\\x', '\\\\<HOST>\\<SHARE>\\x'],
    ['\\\\nas07\\Family photos\\x.exe', '\\\\<HOST>\\<SHARE>\\x.exe'], ['//nas07/share/x', '\\\\<HOST>\\<SHARE>/x'], ['\\\\?\\UNC\\nas07\\share\\x', '\\\\<HOST>\\<SHARE>\\x'],
    ['KESTREL-PC\\zoltan', '<HOST>\\<USER>'], ['KESTREL-PC\\somebody', '<HOST>\\<USER>'], ['FJORDWORKS\\zoltan', '<DOMAIN>\\<USER>'], ['FJORDWORKS\\somebody', '<DOMAIN>\\<USER>'], ['fjordworks agent', '<DOMAIN> agent'],
    ['zoltan@kestrel-pc', '<USER>@<HOST>'], ['someone@otherbox', '<USER>@<HOST>'], ['DESKTOP-AB12CD3', '<HOST>'], ['printer.fritz.lan', '<HOST>'],
    ['OneDrive - Some Company\\x', 'OneDrive - <COMPANY>\\x'],
  ]);
  // longest first: a computer named after its user leaves no half of the name behind
  cases([['zoltan-laptop', '<HOST>'], ['zoltan', '<USER>'], ['zoltan-laptopx', '<HOST>x']], { ...ID, hostname: 'zoltan-laptop' });
  // two names that overlap without one holding the other
  assert.ok(!/anna|belmont|mont/.test(redact('annabelmont', { ...ID, users: ['annabel', 'belmont'] })));
});

test('names with characters that mean something in a pattern', () => {
  for (const name of ['ana-maria', 'a.b+c', 'x(y)z', 'o$[ne]', '{two}', '^#&-~', '\u674e\u660e', "d'arcy"]) {
    cases([[`${WIN(name)}\\x`, '<HOME>\\x']], { platform: 'win32', home: WIN(name), username: name, hostname: `${name}-pc`, dataDir: `D:\\t-${name}\\q` });
  }
  cases([['\u674e\u660e\u7684\u5de5\u5177', '<USER>\u7684\u5de5\u5177']], { platform: 'win32', home: WIN('\u674e\u660e'), username: '\u674e\u660e' });
});

test('addresses, account numbers and mail', () => {
  for (const ip of ['192.168.1.10', '10.0.0.5', '172.16.0.1', '172.31.255.9', '169.254.3.4', '100.64.0.1', '100.127.9.9', '203.0.113.77', 'fe80::1', 'FE80::1%12', 'fe80::1%eth0', 'fd12:3456::9', 'fc00::1', '::ffff:192.168.1.10', '2001:db8:5:6::ffff', '192-168-1-10']) {
    cases([[ip, '<LOCAL-IP>'], [`from ${ip}, port`, 'from <LOCAL-IP>, port'], [`[${ip}]:80`, '[<LOCAL-IP>]:80']]);
  }
  cases([['fe80::1', '<LOCAL-IP>'], ['febf::1%3', '<LOCAL-IP>'], ['fec0::1', 'fec0::1']], { ...ID, ips: [] });
  for (const other of ['127.0.0.1', '0.0.0.0', '::1', '::', '172.32.0.1', '100.128.0.1', '11.0.0.1', '10.0.19041.3636', '198.51.100.7', '12:34:56', '1.2.3']) cases([[other, other]]);
  cases([
    ['02:00:5E:10:20:31', '<MAC>'], ['02-00-5e-10-20-31', '<MAC>'], ['0200.5e10.2031', '<MAC>'], ['id 02005e102030', 'id <MAC>'],
    ['Task-S-1-5-21-1111111111-2222222222-3333333333-1001', 'Task-<SID>'], ['S-1-12-1-1-2-3-4', '<SID>'], ['S-1-5-18', 'S-1-5-18'],
    ['mail zoltan.k+x@mail.example.invalid now', 'mail <EMAIL> now'], ['zoltan%40mail.example.invalid', '<EMAIL>'], ['getty@tty1.service', 'getty@tty1.service'],
    ['{11111111-2222-3333-4444-555555555555}', '{11111111-2222-3333-4444-555555555555}'],
  ]);
});

test('links keep scheme and host only', () => {
  cases([
    ['https://hooks.example.invalid/services/T0/SECRET?x=1', 'https://hooks.example.invalid/<path left out>'],
    ['https://bob:pw@example.invalid/a', 'https://example.invalid/<path left out>'],
    ['http://example.invalid:8080', 'http://example.invalid:8080'],
    ['http://192.168.1.10/x', 'http://<LOCAL-IP>/<path left out>'],
    [`file:///C:/${U}/zoltan/x`, 'file:///<path left out>'],
  ]);
});

test('folders of pc-care and run numbers', () => {
  cases([
    ['C:\\.pc-care-quarantine\\20260615-120000-ab12\\0123456789\\x.exe.quarantined', '<QUARANTINE>\\x.exe.quarantined'],
    ['run 20260615-120000-ab12', 'run <RUN>'],
  ]);
});

test('a short or ordinary name is only taken out where an account stands', () => {
  for (const name of ['jo', 'user', 'admin', 'windows', 'pc']) {
    const id = { ...ID, username: name, home: WIN(name), hostname: 'pc', users: [] };
    cases([[`${WIN(name)}\\x`, '<HOME>\\x'], ['Windows user admin joins pc-tools', 'Windows user admin joins pc-tools'], [`PC\\${name}`, '<HOST>\\<USER>'], [`${name}@pc`, '<USER>@<HOST>'], [`/user:${name}`, '/user:<USER>']], id);
  }
  // three letters, or part of an ordinary word: whole words only
  const bob = { ...ID, username: 'bob', home: WIN('bob') };
  cases([['bobbin bob_tools BobTools bob2', 'bobbin <USER>_tools <USER>Tools <USER>2']], bob);
  cases([['Microsoft softly soft', 'Microsoft softly <USER>']], { ...ID, username: 'soft', home: WIN('soft') });
});

test('a name that is one of the placeholders does not break them', () => {
  for (const name of ['home', 'host', 'share', 'path']) {
    const id = { ...ID, username: name, home: WIN(name) };
    const once = redact(`${WIN(name)}\\x \\\\nas\\s\\y https://a.invalid/b`, id);
    assert.equal(once, '<HOME>\\x \\\\<HOST>\\<SHARE>\\y https://a.invalid/<path left out>');
    assert.equal(redact(once, id), once);
  }
});

test('the detector finds what redaction would take out, also written for Markdown, and never says the value', () => {
  for (const [text, kind] of [
    [`${HOME}\\x`, 'home folder'], [`${WIN('brunhilde')}\\x`, 'profile folder of another user'], ['zoltan', 'user name'], ['zol\\tan', null], ['ana\\.lopes', 'user name'], ['KESTREL\\-PC', 'computer name'],
    ['192.168.1.10', 'local address'], ['192\\.168\\.1\\.10', 'local address'], ['fe80::1', 'local address'], ['02:00:5e:10:20:31', 'network card address'], ['S-1-5-21-1-2-3-4', 'account number (SID)'],
    ['a.b(at)example.invalid', 'mail address'], ['a@example.invalid', 'mail address'], ['hxxps://example.invalid/secret', 'link with more than its host'], ['FJORDWORKS', 'domain or company name'], ['20260615-120000-ab12', 'number of a pc-care run'],
  ]) {
    const found = leftovers(text, ID);
    if (kind) assert.ok(found.includes(kind), `${text}: ${found}`);
    assert.ok(!found.some((k) => text.includes(k)));
  }
  assert.deepEqual(leftovers('A plain report about x9svc.exe in <HOME>\\AppData on port 8080', ID), []);
  // the words of our own text are not what is looked for
  const id = { ...ID, username: 'report', home: WIN('report') };
  assert.deepEqual(leftovers('A report about a report', id, 'A report about '), ['user name']);
  assert.deepEqual(leftovers('A report about', id, 'A report about '), []);
});

test('a shared path keeps program folders and leaves out folders of the user\'s own', () => {
  for (const [p, want] of [
    [`${HOME}\\AppData\\Roaming\\Divorce papers\\x9.exe`, '<HOME>\\AppData\\Roaming\\<FOLDER>\\x9.exe'],
    [`${HOME}\\AppData\\Local\\Google\\Chrome\\x9.exe`, '<HOME>\\AppData\\Local\\Google\\Chrome\\x9.exe'],
    [`${HOME}\\AppData\\Local\\Microsoft\\..\\Hidden client\\x9.exe`, '<HOME>\\AppData\\Local\\<FOLDER>\\x9.exe'],
    ['C:\\Program Files\\..\\Some Client\\x9.exe', 'C:\\<FOLDER>\\x9.exe'],
    [`${HOME}\\Documents\\Divorce papers\\x9.exe`, '<HOME>\\Documents\\<FOLDER>\\x9.exe'],
    ['D:\\Clients\\Some Name\\x9.exe', 'D:\\<FOLDER>\\<FOLDER>\\x9.exe'],
    ['C:\\Program Files\\Invented\\bin\\x9.exe', 'C:\\Program Files\\Invented\\bin\\x9.exe'],
    ['C:\\ProgramData\\Zoltan\\x9.exe', 'C:\\ProgramData\\<USER>\\x9.exe'],
    ['C:\\ProgramData\\Some Client\\x9.exe', 'C:\\ProgramData\\<FOLDER>\\x9.exe'],
    ['\\\\nas07\\pub\\private\\x9.exe', '\\\\<HOST>\\<SHARE>\\<FOLDER>\\x9.exe'],
    [`${WIN('Public')}\\Secret\\x9.exe`, `${WIN('Public')}\\<FOLDER>\\x9.exe`],
  ]) assert.equal(sharePath(p, ID), want, p);
  const mac = { ...ID, platform: 'darwin', home: `/${U}/zoltan` };
  assert.equal(sharePath(`/${U}/zoltan/Library/LaunchAgents/a.plist`, mac), '<HOME>/Library/LaunchAgents/a.plist');
  assert.equal(sharePath('/Volumes/Zoltans disk/a', mac), '/<FOLDER>/<FOLDER>/a');
  assert.equal(sharePath('/usr/local/bin/a', mac), '/usr/local/bin/a');
  assert.equal(sharePath('/usr/../Secret/a', mac), '/<FOLDER>/a');
  assert.equal(sharePath(`/${U}/zoltan/.config/Some Client/a`, mac), '<HOME>/.config/<FOLDER>/a');
});

test('who this PC belongs to is read from the system, its folders and its network cards', () => {
  const os = {
    hostname: () => 'kestrel-pc.fritz.box', userInfo: () => ({ username: 'zoltan' }),
    networkInterfaces: () => ({ eth: [{ address: '203.0.113.77', mac: '02:00:5e:10:20:30', internal: false }], lo: [{ address: '127.0.0.1', mac: '00:00:00:00:00:00', internal: true }] }),
  };
  const fs = { readdirSync: () => ['zoltan', 'brunhilde', 'Public', 'Default User', 'All Users', 'desktop.ini'] };
  const id = identityOf({ platform: 'win32', home: HOME, env: { USERNAME: 'zoltan', USERDOMAIN: 'FJORDWORKS', COMPUTERNAME: 'KESTREL-PC', OneDriveCommercial: `${HOME}\\OneDrive - Granit Partners` }, os, fs });
  const out = redact(`zoltan brunhilde KESTREL-PC kestrel-pc.fritz.box FJORDWORKS Granit Partners 203.0.113.77 02005e102030 127.0.0.1 ${WIN('Public')}`, id);
  assert.equal(out, `<USER> <USER> <HOST> <HOST> <DOMAIN> <DOMAIN> <LOCAL-IP> <MAC> 127.0.0.1 ${WIN('Public')}`);
  // what only the system says, and not the environment
  const quiet = identityOf({ platform: 'linux', home: '/home/zoltan', env: {}, os: { ...os, hostname: () => 'curlew' }, fs });
  assert.equal(redact('Curlew zoltan', quiet), '<HOST> <USER>');
  // a system that will not say is no reason to stop
  const bad = () => { throw new Error('no'); };
  assert.equal(redact(HOME, identityOf({ platform: 'win32', home: HOME, env: {}, os: { hostname: bad, userInfo: bad, networkInterfaces: bad }, fs: { readdirSync: bad } })), '<HOME>');
});

test('scanned text is inert in Markdown and in forum code', () => {
  assert.equal(codeSpan('a.exe'), '`a.exe`');
  assert.equal(codeSpan('a`b``c'), '```a`b``c```');
  assert.equal(codeSpan('`a`'), '`` `a` ``');
  assert.equal(codeSpan('a\n\n# x\u202e'), '`a # x`');
  assert.equal(codeSpan(''), '(empty)');
  assert.match(codeSpan('x'.repeat(900)), /^`x+ \.\.\. \(\d+ characters left out\)`$/);
  const md = writer((v) => v.toUpperCase());
  const inner = md`in ${'b'}`;
  const out = md`# T ${'<img src=x>'} ${inner} ${7}`;
  assert.equal(out.text, '# T `<IMG SRC=X>` in `B` 7');
  assert.ok(!/IMG|B|7/.test(out.own));
});

test('I3: short parts of a name, letters with a stroke, and other spellings', () => {
  const moe = { ...ID, users: ['Ingrid Moe'] };
  cases([
    ['Moe_Setup.exe', '<USER>_Setup.exe'], ['Backup for Moe', 'Backup for <USER>'], ['moe-tool.moe', '<USER>-tool.<USER>'], ['MoeSetup.exe', '<USER>Setup.exe'], ['MOESetup.exe', '<USER>Setup.exe'], ['getMoeFile', 'get<USER>File'],
    ['amoeba smoek', 'amoeba smoek'], ['IngridMoe', '<USER>'],
  ], moe);
  cases([['Moe tools', '<USER> tools']], { ...ID, username: 'IngridMoe', home: WIN('IngridMoe') });
  cases([['Tools for the test of Ann', 'Tools for the test of <USER>']], { ...ID, users: ['Test The Ann'] });
  cases([['\u674e\u660e tool', '<USER> tool']], { ...ID, users: ['Wang \u674e\u660e'] });
  const dang = { ...ID, users: ['\u0111\u1eb7ng'] };
  cases([['DangSetup.exe', '<USER>Setup.exe'], ['\u0110\u1eb6NG', '<USER>']], dang);
  const mu = { ...ID, username: 'M\u00fcller', home: WIN('M\u00fcller') };
  cases([['Mueller.exe', '<USER>.exe'], ['Muller.exe', '<USER>.exe'], ['M%FCller', '<USER>'], ['M%C3%BCller', '<USER>'], ['%C3%BC M%FCller', '%C3%BC <USER>'], ['MU\u0308LLER', '<USER>']], mu);
  cases([['M\u00fcller.exe', '<USER>.exe'], ['Muller x', '<USER> x']], { ...ID, username: 'mueller', home: WIN('mueller') });
  for (const [name, text] of [['S\u00f8rensen', 'soerensen sorensen'], ['\u00c6gir', 'aegir'], ['\u0152uvrard', 'oeuvrard'], ['\u00deorvald', 'thorvald'], ['Gu\u00f0run', 'gudrun'], ['Wei\u00dfkopf', 'weisskopf']]) {
    assert.equal(redact(text, { ...ID, users: [name] }).replace(/<USER>/g, '').trim(), '', name);
  }
});

test('I4: the check behind redaction shares none of its code and knows every spelling', () => {
  const { lastCheck, knownOf } = later('lastcheck');
  const known = knownOf({ ...ID, usernames: ['zoltan'], hostnames: ['KESTREL-PC'], homes: [HOME], users: ['Ingrid Moe', 'M\u00fcller', 'mark'] });
  const kindsOf = (text, own = '') => lastCheck(text, own, known).map((x) => `${x.certain ? 'sure' : 'unsure'} ${x.line}`);
  for (const text of ['z.o.l.t.a.n', 'xxzoltanxx', 'ZOLT\u00c1N', 'z%6fltan', 'Mueller', 'muller', 'M%FCller', 'fjord-works', 'myKestrelbox', '203.0.113.77', '203-0-113-77', '02 00 5E 10 20 30', 'fe80::1234']) assert.deepEqual(kindsOf(`a\n${text}`), ['sure 2'], text);
  for (const text of ['xmoex', 'bookmarks', 'mark']) assert.deepEqual(kindsOf(text), ['unsure 1'], text);
  for (const text of ['a plain line', '<USER> <HOST>\\<SHARE>', '1203.0.113.770', '']) assert.deepEqual(kindsOf(text), [], text);
  // our own words are not what is looked for, only what comes on top
  assert.deepEqual(kindsOf('mark this', 'mark this'), []);
  assert.deepEqual(kindsOf('mark this mark', 'mark this '), ['unsure 1']);
  // the source says so too
  assert.ok(!/require\('\.\/redact'\)/.test(require('fs').readFileSync(require.resolve('../lib/lastcheck'), 'utf8')));
});

test('I4: the full name of the account is asked of the system, and that it is not known is said', async () => {
  const { fullNamesOf } = later('accountname');
  const { fakeExec } = require('./helpers/fake-exec');
  assert.deepEqual(await fullNamesOf({ platform: 'win32', exec: fakeExec(() => ({ stdout: '["Ingrid Moe","Ingrid Moe",""]' })) }), ['Ingrid Moe']);
  assert.deepEqual(await fullNamesOf({ platform: 'darwin', exec: fakeExec({ 'id -F': { stdout: 'Ingrid Moe\n' } }) }), ['Ingrid Moe']);
  assert.equal(await fullNamesOf({ platform: 'win32', exec: fakeExec(() => ({ code: 1 })) }), null);
  for (const platform of ['win32', 'darwin']) assert.equal(await fullNamesOf({ platform, exec: fakeExec(() => ({ stdout: platform === 'win32' ? '[]' : ' ' })) }), null);
  assert.equal(await fullNamesOf({ platform: 'win32', exec: fakeExec(() => { throw new Error('x'); }) }), null);
});

test('I5: links and bare domains are written so that nothing opens them', () => {
  const { defang } = later('domains');
  for (const [text, want] of [
    ['https://evil.invalid/<path left out>', 'hxxps://evil[.]invalid/<path left out>'], ['www.evil.ninja', 'www[.]evil[.]ninja'], ['www.evil.qqq', 'www[.]evil[.]qqq'], ['EVIL.COM', 'EVIL[.]COM'], ['evil\uff0ecom', 'evil[.]com'], ['www\u3002evil\u3002qqq', 'www[.]evil[.]qqq'], ['.evil.com', '.evil[.]com'], ['-evil.com', '-evil[.]com'], ['@evil.com _evil.com', '@evil[.]com _evil[.]com'],
    ['.www.evil.qqq', '.www[.]evil[.]qqq'], ['http://evil.qqq', 'hxxp://evil[.]qqq'], ['http:\\\\evil.qqq', 'hxxp:\\\\evil[.]qqq'], ['http://evil\uff0eqqq', 'hxxp://evil[.]qqq'], ['a.b.co.uk:80', 'a[.]b[.]co[.]uk:80'],
    ['ftp://x', 'fxp://x'], ['steam://run', 'steam[:]//run'], ['javascript:x', 'javascript[:]x'], ['evil.sh', 'evil[.]sh'], ['//evil.com/x', '//evil[.]com/x'], ['m\u00fcnchen.de', 'm\u00fcnchen[.]de'],
    ['x9svc.exe setup.msi node.js 1.2.3', 'x9svc.exe setup.msi node.js 1.2.3'], ['/opt/x/run.sh', '/opt/x/run.sh'], ['Trojan:Win32/Invented.DE!ml', 'Trojan:Win32/Invented.DE!ml'], ['Trojan:Win32/evil.com', 'Trojan:Win32/evil[.]com'],
    ['C:\\a\\evil.com', 'C:\\a\\evil[.]com'],
  ]) {
    assert.equal(defang(text), want, text);
    assert.equal(defang(want), want, `twice: ${want}`);
  }
  assert.equal(defang('run.sh', { fileName: true }), 'run.sh');
  assert.equal(defang('evil.com', { fileName: true }), 'evil[.]com');
});

test('m6: other forms of mail, links without a scheme, wrapped local addresses, spaced card addresses', () => {
  cases([
    ['"bob k"@mail.example.invalid x', '<EMAIL> x'], ['bob(at)mail(dot)example(dot)com', '<EMAIL>'], ['bob [at] mail [dot] com', '<EMAIL>'],
    ['see evil.com/T0/SECRET?x now', 'see evil.com/<path left out> now'], ['evil.co.uk:80/a', 'evil.co.uk:80/<path left out>'],
    ['2002:c0a8:010a::1', '<LOCAL-IP>'], ['2002:c633:6407::1', '2002:c633:6407::1'], ['02 00 5E 10 20 31 end', '<MAC> end'], ['10 20 30 40 50 60', '10 20 30 40 50 60'],
    ['C:\\apps\\run.sh', 'C:\\apps\\run.sh'],
  ]);
});

test('m8: a name that is an ordinary word is only taken out as a whole word', () => {
  const mark = { ...ID, username: 'mark', home: WIN('mark') };
  cases([['bookmarks Marketing mark_tool MarkTool', 'bookmarks Marketing <USER>_tool <USER>Tool']], mark);
});

test('m9: a very long text neither ends with an error nor takes long', () => {
  const { maskCommand } = later('mask');
  const { winCommand, posixLine } = later('scan/security/command');
  const cpuMs = () => { const u = process.cpuUsage(); return (u.user + u.system) / 1000; }; // not the clock: a busy computer must not fail this
  const t = cpuMs();
  redact(`${'a b'.repeat(50000)}%41`, ID);
  const long = `C:\\apps\\a.exe ${'a'.repeat(32000)}`;
  maskCommand(long);
  winCommand(long, {});
  posixLine(long);
  assert.ok(cpuMs() - t < 5000, `${cpuMs() - t} ms`);
});
