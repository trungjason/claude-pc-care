'use strict';
// How the signs are read (spec 8.2). Pure: no file is opened and nothing is run. The signs, their weights and the
// lists they use are data/heuristics.json.
//   judge(subject, signals) -> { severity, reasons, innocent } | null (nothing to report)
//     subject: { platform, env, home, path?, signature?, installed?, registered?, autostart? }; signals: [{ id, detail? }]
// Only what is positively known is a sign: an unknown signature, or an entry that is not understood, is neither
// a sign nor a reason to clear anything.
const path = require('path');
const { envGet } = require('../disk/lastused');
const { inSystemFolder } = require('./command');
const DATA = require('../../../data/heuristics.json');

const BY_ID = new Map(DATA.signals.map((s) => [s.id, s]));
const MAX_INNOCENT = 3;
const NOT_PROOF = 'Strong signs, not proof: this is a combination of the signs below, and each can have an ordinary cause';
const POSIX_SYSTEM = /^\/(usr\/(bin|sbin|lib|lib64|libexec)|bin|sbin|lib|lib64|System)\//;

// ---------------------------------------------------------------- places

const libOf = (platform) => (platform === 'win32' ? path.win32 : path.posix);
const fold = (p, platform) => {
  const lib = libOf(platform);
  const n = lib.normalize(String(p).replace(/^[\\/]{2}\?[\\/](?=[A-Za-z]:)/, ''));
  return platform === 'linux' ? n : n.toLowerCase();
};

// "%APPDATA%/nvm" or "~/Downloads" -> a folder, or null when a part has no value.
function expandDir(pattern, { platform, env = {}, home }) {
  const fallback = {
    APPDATA: () => home && path.win32.join(home, 'AppData', 'Roaming'),
    LOCALAPPDATA: () => home && path.win32.join(home, 'AppData', 'Local'),
    TEMP: () => home && path.win32.join(home, 'AppData', 'Local', 'Temp'),
    PROGRAMDATA: () => 'C:\\ProgramData',
    PUBLIC: () => ['C:', 'Users', 'Public'].join('\\'),
    PROGRAMFILES: () => 'C:\\Program Files',
    SYSTEMROOT: () => 'C:\\Windows',
    'PROGRAMFILES(X86)': () => 'C:\\Program Files (x86)',
  };
  let missing = false;
  const out = pattern.replace(/^~(?=\/|$)/, () => home || ((missing = true), '')).replace(/%([^%]+)%/g, (all, name) => {
    const v = envGet(env, name) || (fallback[name.toUpperCase()] || (() => null))();
    if (!v) missing = true;
    return v || '';
  });
  return missing || !out ? null : libOf(platform).normalize(out);
}

function under(p, patterns, where) {
  if (!p) return false;
  const n = fold(p, where.platform);
  const sep = libOf(where.platform).sep;
  return (patterns || []).some((pattern) => {
    const dir = expandDir(pattern, where);
    return !!dir && n.startsWith(`${fold(dir, where.platform).replace(/[\\/]$/, '')}${sep}`);
  });
}

const inDropDir = (p, where) => under(p, DATA.dropDirs[where.platform], where);
const inInstallDir = (p, where) => under(p, DATA.installDirs[where.platform], where);
const inTempDir = (p, where) => under(p, DATA.tempDirs[where.platform], where);
// A folder only the system writes to, and only with packages whose signature it has checked as a whole.
const isPackageSigned = (p, where) => under(p, DATA.packageSignedDirs[where.platform], where);

// A folder of the system itself, which users cannot write to.
function isSystemPath(p, { platform, env }) {
  if (!p) return false;
  const bare = String(p).replace(/^[\\/]{2}\?[\\/](?=[A-Za-z]:)/, '');
  if (platform === 'win32') return inSystemFolder(bare, env || {});
  return POSIX_SYSTEM.test(path.posix.normalize(bare));
}

// ---------------------------------------------------------------- signers

const listed = (signer, names) => typeof signer === 'string'
  && names.some((n) => (n.endsWith('*') ? signer.startsWith(n.slice(0, -1)) && signer.length >= n.length : signer === n));

// Signed by the maker of the system, and the signature holds.
const isOsVendor = (signature) => !!signature && signature.status === 'valid' && listed(signature.signer, DATA.suppress.signers);

const isKnownVendor = (signature) => !!signature && signature.status === 'valid' && listed(signature.signer, [...DATA.suppress.signers, ...DATA.vendors]);

// A valid signature, a signer on the list and a system place: all three.
function suppressed(subject) {
  return isOsVendor(subject.signature)
    && (isSystemPath(subject.path, subject) || under(subject.path, DATA.suppress.dirs[subject.platform], subject));
}

// ---------------------------------------------------------------- names

// Edit distance in which two neighbouring letters swapped count once.
function distance(a, b) {
  const rows = [Array.from({ length: b.length + 1 }, (_, j) => j)];
  for (let i = 1; i <= a.length; i++) {
    const row = [i];
    for (let j = 1; j <= b.length; j++) {
      let d = Math.min(rows[i - 1][j] + 1, row[j - 1] + 1, rows[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) d = Math.min(d, rows[i - 2][j - 2] + 1);
      row.push(d);
    }
    rows.push(row);
  }
  return rows[a.length][b.length];
}

const WINDOWS_NAMES = DATA.lookalikes.filter((n) => n.endsWith('.exe')).map((n) => n.slice(0, -4));
const NAMES_OF = { win32: WINDOWS_NAMES, darwin: ['launchd', 'kernel_task'], linux: ['systemd'] };
const KNOWN = new Set(DATA.knownNames);

// Is this a real system file's own name, in a folder it belongs to?
function atHome(name, file, subject) {
  if (subject.platform !== 'win32') return isSystemPath(file, subject);
  if (!isSystemPath(file, subject)) return false;
  const root = envGet(subject.env || {}, 'SystemRoot') || 'C:\\Windows';
  const inRoot = fold(path.win32.dirname(file), 'win32') === fold(root, 'win32');
  return name === 'explorer' ? inRoot || /\\syswow64\\/i.test(file) : !inRoot;
}

// -> { id, detail } when the name imitates a system program, else null. A known vendor's good signature clears it.
function lookalike(subject) {
  const { platform, name, path: file } = subject;
  if (!name || isKnownVendor(subject.signature)) return null;
  const lower = String(name).toLowerCase();
  if (platform === 'win32' && !/\.(exe|com|scr|pif)$/.test(lower) && lower.includes('.')) return null;
  const stem = platform === 'win32' ? lower.replace(/\.(exe|com|scr|pif)$/, '') : lower;
  const targets = NAMES_OF[platform] || [];
  const shown = (t) => (platform === 'win32' ? `${t}.exe` : t);
  if (targets.includes(stem)) {
    return file && !atHome(stem, file, subject) ? { id: 'lookalike-name', detail: `${shown(stem)} outside the system folder it belongs in` } : null;
  }
  // names the system only uses from its own folder: elsewhere, and with nothing to say who made it, they are not
  if (DATA.systemOnly.includes(stem) && platform === 'win32') {
    const nobody = ['unsigned', 'untrusted'].includes((subject.signature || {}).status);
    return nobody && file && !isSystemPath(file, subject) ? { id: 'lookalike-name', detail: `${shown(stem)} outside the system folder it belongs in` } : null;
  }
  if (KNOWN.has(stem)) return null;
  const near = targets.find((t) => distance(stem, t) <= (t.length < 8 ? 1 : 2));
  return near ? { id: 'lookalike-name', detail: `looks like ${shown(near)}` } : null;
}

// ---------------------------------------------------------------- things that are not programs

const broadPermissions = (extension) => [...new Set([...(extension.permissions || []), ...(extension.hostPermissions || [])])]
  .filter((p) => DATA.broadPermissions.includes(p));

// the one of `list` this name is, or is below of
const domainOf = (name, list) => {
  const n = String(name).toLowerCase().replace(/\.$/, '');
  return list.find((d) => n === d || n.endsWith(`.${d}`));
};

const BLOCKED = /^(127(\.\d+){3}|0\.0\.0\.0|::1|::|0:0:0:0:0:0:0:[01])$/;

// A hosts line: a security or update host named at all, or a common domain sent to another computer.
function hostsSignal(entry) {
  const security = require('../../../data/security-hosts.json');
  const blocked = BLOCKED.test(String(entry.address));
  const guarded = (entry.names || []).filter((n) => domainOf(n, security));
  if (guarded.length) return { id: 'hosts-redirect', detail: `${guarded[0]} ${blocked ? 'is blocked' : `goes to ${entry.address}`}` };
  const common = blocked ? [] : (entry.names || []).filter((n) => domainOf(n, DATA.commonDomains));
  return common.length ? { id: 'hosts-redirect', detail: `${common[0]} goes to ${entry.address}` } : null;
}

// ---------------------------------------------------------------- judging

// what a sign means in fixed words, without its details. `ids`: a Set or Map of all signs seen
const wordsOf = (d, subject, ids) => (d.reasonNoFile && !subject.path ? d.reasonNoFile
  : d.reasonStartup && subject.autostart ? d.reasonStartup
    : d.reasonUntrusted && ids.has('untrusted-signature') ? d.reasonUntrusted : d.reason);

// The same for a list of ids, as a finding keeps them.
function signalWords(ids, subject) {
  const set = new Set(ids);
  return DATA.signals.filter((d) => set.has(d.id)).map((d) => wordsOf(d, subject, set));
}

// For each name of a hosts line that belongs to a site everybody knows, that site alone: what stands before it, and
// any other name, may be one of the user's own network.
function wellKnownHosts(names) {
  const lists = [...require('../../../data/security-hosts.json'), ...DATA.commonDomains];
  return (names || []).map((n) => domainOf(n, lists)).filter(Boolean);
}

// The sign a detection is, by the name the antivirus gave it. EICAR is the text every antivirus reports so that people
// can try it out.
const detectionSign = (name) => (/eicar/i.test(String(name)) ? 'av-test-file' : 'av-detection');

// The signs of any program somebody made and did not sign, installed for one user.
const PLAIN = new Set(['unsigned', 'autostart-unsigned', 'user-writable-location']);

function judge(subject, signals) {
  const all = new Map();
  for (const s of signals) {
    if (!BY_ID.has(s.id)) continue;
    if (!all.has(s.id)) all.set(s.id, new Set());
    if (s.detail) all.get(s.id).add(s.detail);
  }
  // the signs about what a file is are dropped for a system file; those about what happened never are
  if (suppressed(subject) && !all.has('av-detection') && !all.has('av-test-file') && !all.has('changed-after-start')) {
    for (const id of [...all.keys()]) if (!BY_ID.get(id).behaviour) all.delete(id);
  }
  if (all.size === 0) return null;

  // strong by itself; or, when it starts by itself, a command; or an unsigned autostart (or a bad signature on
  // one) in a drop folder that no installed program accounts for. One that is registered for a single user, which
  // anybody can do, accounts for it only while nothing else is odd
  const accounted = subject.installed || (subject.registered && [...all.keys()].every((id) => PLAIN.has(id)));
  const strong = (def) => def.weight === 'strong'
    || (!!def.strongAtStartup && !!subject.autostart)
    || (!!def.strongWith && (all.has(def.strongWith) || (!!subject.autostart && all.has('invalid-signature')))
      && !accounted && !!subject.path && !inInstallDir(subject.path, subject));
  const defs = DATA.signals.filter((d) => all.has(d.id));
  const strongCount = defs.filter(strong).length;
  const words = (d) => wordsOf(d, subject, all);
  const testFile = all.has('av-test-file') && !all.has('av-detection');
  const severity = testFile ? (strongCount > 0 ? 'suspicious' : 'look')
    : all.has('av-detection') || strongCount >= 2 ? 'likely' : strongCount === 1 || defs.length >= 2 ? 'suspicious' : 'look';
  const reasons = defs.map((d) => (all.get(d.id).size ? `${words(d)} (${[...all.get(d.id)].join(', ')})` : words(d)));
  if (severity === 'likely' && !all.has('av-detection')) reasons.unshift(NOT_PROOF);
  return { severity, reasons, innocent: [...new Set(defs.map((d) => d.innocent))].slice(0, MAX_INNOCENT).join('; or ') };
}

module.exports = {
  DATA, judge, detectionSign, signalWords, wellKnownHosts, lookalike, broadPermissions, hostsSignal, isSystemPath, isOsVendor, isKnownVendor, inDropDir, inInstallDir, inTempDir, isPackageSigned, expandDir,
};
