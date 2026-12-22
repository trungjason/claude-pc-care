'use strict';
// uninstall: start the program's own uninstaller. What it then does, asks and leaves behind is its own, so this only
// ever says "started". The command is the one the scan read from the system's list and checked; no shell runs it.
const nodeFs = require('fs');
const path = require('path');
const { splitCommand, allowFor } = require('../scan/disk/programs');
const { envGet } = require('../scan/disk/lastused');
const { isProtected } = require('../protect');
const { quarantineItem } = require('../quarantine');
const { cleanText } = require('../text');
const { refuse, needsAdmin, system32, plainName, psQuote, shQuote } = require('./_security');

const GUID = /^\{[0-9A-F]{8}(-[0-9A-F]{4}){3}-[0-9A-F]{12}\}$/i;
const PACKAGE = /^[a-z0-9][a-z0-9+._:@-]*$/i;
const WINGET_ID = /^[a-z0-9][\w+-]*(\.[\w+-]+)+$/i;
const BREW_MS = 10 * 60 * 1000;

const bad = () => refuse('E_BAD_COMMAND', 'its uninstall command is not one pc-care can start safely; remove it in the settings app');

async function launch(ctx, file, line) {
  const r = await ctx.exec.start(file, line);
  if (r.started) return;
  // Windows: the program asks for administrator rights, which only a start by the user can give it
  if (r.error === 'EACCES') throw needsAdmin('Its uninstaller', `Start-Process -FilePath ${psQuote(file)}${line ? ` -ArgumentList ${psQuote(line)}` : ''} (in PowerShell; Windows then asks you)`);
  throw r.error === 'ENOENT' ? refuse('E_GONE', 'its uninstaller is not there any more') : refuse('E_NATIVE_FAILED', `its uninstaller could not be started (${r.error})`);
}

const started = (what, more = {}) => ({ freedBytes: 0, heldBytes: 0, note: `started ${what}; finish it in its own window, and scan again to see what is left`, ...more });

const HOW = {
  async msi({ action }, ctx) {
    if (typeof action.id !== 'string' || !GUID.test(action.id)) throw bad();
    await launch(ctx, system32(ctx, 'msiexec.exe'), `/x ${action.id}`);
    return started('the Windows Installer');
  },

  async exe({ action }, ctx) {
    const command = Array.isArray(action.command) ? action.command : [];
    const line = action.argLine === undefined ? '' : action.argLine;
    // the list and the text must say the same: with arguments and no text, where their quotes were is not known
    if (typeof command[0] !== 'string' || typeof line !== 'string' || !/^[A-Za-z]:[\\/]/.test(command[0])) throw bad();
    const own = ctx.finding && ctx.finding.evidence && ctx.finding.evidence.installLocation;
    const again = splitCommand(`"${command[0]}" ${line}`, allowFor(ctx, own));
    if (!again.command || JSON.stringify(again.command) !== JSON.stringify(command)) throw bad();
    await launch(ctx, command[0], line);
    return started('its uninstaller');
  },

  async winget({ action }, ctx) {
    const local = envGet(ctx.env || {}, 'LOCALAPPDATA');
    if (typeof action.id !== 'string' || !WINGET_ID.test(action.id) || !local) throw bad();
    await launch(ctx, path.win32.join(local, 'Microsoft', 'WindowsApps', 'winget.exe'), `uninstall --exact --id ${action.id} --silent`);
    return started('winget');
  },

  // The bundle as a whole; a security finding names a file inside it.
  async 'app-bundle'(item, ctx) {
    const bundle = (/^(\/.*?\.app)(?:\/|$)/i.exec(String(item.paths[0] || '')) || [])[1];
    if (!bundle || cleanText(path.posix.basename(bundle).replace(/\.app$/i, '')) !== item.action.name) throw bad();
    const p = isProtected(bundle, { platform: ctx.platform, home: ctx.home, env: ctx.env, scope: ctx.scope, finding: ctx.finding, individuallyPicked: item.individuallyPicked === true, action: 'uninstall' });
    if (p.protected) throw refuse('E_PROTECTED', p.reason);
    if (!(ctx.fs || nodeFs).lstatSync(bundle).isDirectory()) throw bad();
    const r = quarantineItem({ src: bundle, runId: ctx.runId, findingId: item.findingId, ctx, security: ctx.skill === 'security-scan' });
    return { freedBytes: 0, heldBytes: r.sizeBytes, note: `moved the app to quarantine; its settings and data stay. To put it back: restore ${ctx.runId} ${item.findingId}` };
  },

  async brew({ action }, ctx) {
    if (typeof action.id !== 'string' || !PACKAGE.test(action.id)) throw bad();
    const r = await ctx.exec.run('brew', ['uninstall', '--cask', action.id], { timeoutMs: BREW_MS });
    if (r.code !== 0 || r.timedOut) throw refuse('E_NATIVE_FAILED', `Homebrew did not finish it; it may need your password. Run: brew uninstall --cask ${shQuote(action.id)}`);
    return { freedBytes: 0, heldBytes: 0, note: 'started its uninstall with Homebrew, which reported no error' };
  },

  async 'pkg-manager'({ action }) {
    const id = shQuote(plainName(action.id, 'package name', /[^\w+.:@-]|^-/));
    const tool = Array.isArray(action.command) ? action.command[0] : '';
    if (tool === 'flatpak') throw refuse('E_BY_HAND', `pc-care does not remove packages on Linux. Run: flatpak uninstall ${id}`);
    const sudo = { 'apt-get': 'apt remove', rpm: 'dnf remove', snap: 'snap remove' }[tool];
    if (!sudo) throw bad();
    throw needsAdmin('Removing a package', `sudo ${sudo} ${id}${tool === 'rpm' ? ' (or the same with your own package tool)' : ''}`);
  },
};
const PLATFORMS = { win32: ['msi', 'exe', 'winget'], darwin: ['app-bundle', 'brew'], linux: ['pkg-manager'] };

async function execute(item, ctx) {
  const { kind } = item.action;
  if (!(PLATFORMS[ctx.platform] || []).includes(kind)) throw bad();
  return HOW[kind](item, ctx);
}

module.exports = { execute };
