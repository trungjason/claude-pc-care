'use strict';
// Browser extensions: id, name, permissions (spec 8.1). Read-only, and the only files of a profile ever opened
// are an extension's manifest.json, its _locales/<locale>/messages.json and Firefox's extensions.json. Links
// are not followed. Not seen: unpacked extensions loaded from another folder, and Flatpak or Snap browsers.
//   listExtensionsDetailed(ctx) -> { items, complete, failed: string[] }
//   listExtensions(ctx)         -> its items
// Item = { browser: 'chrome'|'edge'|'brave'|'firefox', profile, id, version, name, permissions, hostPermissions,
//          enabled? }   enabled only for Firefox: Chromium keeps it in a file that is not read
const path = require('path');
const { envGet } = require('../disk/lastused');
const { cleanText, showText } = require('../../text');
const { maskText, readSmall, fsOf, gone } = require('./common');

const MAX_LIST = 200;

function places(ctx) {
  const P = ctx.platform === 'win32' ? path.win32 : path.posix;
  const at = (base, ...segs) => (base ? P.join(base, ...segs) : null);
  const home = ctx.home;
  const env = ctx.env || {};
  if (ctx.platform === 'win32') {
    const local = envGet(env, 'LOCALAPPDATA') || at(home, 'AppData', 'Local');
    const roaming = envGet(env, 'APPDATA') || at(home, 'AppData', 'Roaming');
    return {
      chrome: at(local, 'Google', 'Chrome', 'User Data'), edge: at(local, 'Microsoft', 'Edge', 'User Data'),
      brave: at(local, 'BraveSoftware', 'Brave-Browser', 'User Data'), firefox: at(roaming, 'Mozilla', 'Firefox', 'Profiles'),
    };
  }
  if (ctx.platform === 'darwin') {
    const base = at(home, 'Library', 'Application Support');
    return { chrome: at(base, 'Google', 'Chrome'), edge: at(base, 'Microsoft Edge'), brave: at(base, 'BraveSoftware', 'Brave-Browser'), firefox: at(base, 'Firefox', 'Profiles') };
  }
  const config = at(home, '.config');
  return { chrome: at(config, 'google-chrome'), edge: at(config, 'microsoft-edge'), brave: at(config, 'BraveSoftware', 'Brave-Browser'), firefox: at(home, '.mozilla', 'firefox') };
}

// JSON as browsers accept it: comments outside strings are removed. undefined when it still is not JSON.
function parseJsonc(text) {
  const bare = text.replace(/("(?:[^"\\\r\n]|\\.)*")|\/\/[^\r\n]*|\/\*[\s\S]*?\*\//g, (all, string) => string || ' ');
  try {
    return JSON.parse(bare);
  } catch {
    return undefined;
  }
}

// -> 'dir' | 'link' | 'other' | 'missing' | 'unreadable'
async function kindOf(ctx, p) {
  try {
    const st = await fsOf(ctx).promises.lstat(p);
    return st.isSymbolicLink() ? 'link' : st.isDirectory() ? 'dir' : 'other';
  } catch (e) {
    return gone(e) ? 'missing' : 'unreadable';
  }
}

// The names in a folder that is not a link; [] when there is none. Anything else is said.
async function namesIn(ctx, dir, label, out) {
  const kind = await kindOf(ctx, dir);
  if (kind === 'missing' || kind === 'other') return [];
  if (kind === 'link') out.failed.push(`${label}: a link, not followed`);
  else if (kind === 'dir') {
    try {
      return (await fsOf(ctx).promises.readdir(dir)).map(String).sort();
    } catch {
      out.failed.push(`${label}: could not be read`);
    }
  } else out.failed.push(`${label}: could not be read`);
  return [];
}

const textOf = (v) => (typeof v === 'string' ? maskText(v) : '');
const nameOf = (v) => showText(textOf(v)); // a cut is marked
const listOf = (v) => (Array.isArray(v) ? v.filter((x) => typeof x === 'string').slice(0, MAX_LIST).map(textOf) : []);

// "1.10.0_0" sorts after "1.2.0_0"
const newer = (a, b) => a.localeCompare(b, 'en', { numeric: true });

// __MSG_key__ from the extension's own default locale, else English; the placeholder stays when neither has it.
async function localName(ctx, dir, manifest) {
  const name = typeof manifest.name === 'string' ? manifest.name : '';
  const m = /^__MSG_(\w+)__$/.exec(name);
  if (!m) return name;
  for (const locale of [manifest.default_locale, 'en']) {
    if (typeof locale !== 'string' || !/^[\w-]+$/.test(locale)) continue;
    const folders = [path.join(dir, '_locales'), path.join(dir, '_locales', locale)];
    if ((await kindOf(ctx, folders[0])) !== 'dir' || (await kindOf(ctx, folders[1])) !== 'dir') continue;
    const r = await readSmall(ctx, path.join(folders[1], 'messages.json'), { links: false });
    const messages = r.text === undefined ? undefined : parseJsonc(r.text);
    const key = messages && typeof messages === 'object' && Object.keys(messages).find((k) => k.toLowerCase() === m[1].toLowerCase());
    if (key && messages[key] && typeof messages[key].message === 'string') return messages[key].message;
  }
  return name;
}

async function chromium(ctx, browser, root, out) {
  for (const profile of await namesIn(ctx, root, `${browser} profiles`, out)) {
    const profileDir = path.join(root, profile);
    // a profile without this folder has no extensions; other entries of User Data are not profiles
    if ((await kindOf(ctx, path.join(profileDir, 'Extensions'))) === 'missing') continue;
    if ((await kindOf(ctx, profileDir)) === 'link') {
      out.failed.push(`${browser} profile ${cleanText(profile)}: a link, not followed`);
      continue;
    }
    for (const id of await namesIn(ctx, path.join(profileDir, 'Extensions'), `${browser} extensions`, out)) {
      const label = `${browser} extension ${cleanText(id)}`;
      const idDir = path.join(profileDir, 'Extensions', id);
      const versions = await namesIn(ctx, idDir, label, out);
      if (versions.length === 0 || id === 'Temp') continue;
      // a plain file beside the version folders is not a version
      const folders = [];
      for (const v of versions.sort(newer)) {
        const kind = await kindOf(ctx, path.join(idDir, v));
        if (kind !== 'other' && kind !== 'missing') folders.push({ dir: path.join(idDir, v), kind });
      }
      if (folders.length === 0) continue;
      const { dir, kind } = folders[folders.length - 1];
      if (kind !== 'dir') {
        out.failed.push(`${label}: ${kind === 'link' ? 'a link, not followed' : 'could not be read'}`);
        continue;
      }
      const r = await readSmall(ctx, path.join(dir, 'manifest.json'), { links: false });
      const manifest = r.text === undefined ? undefined : parseJsonc(r.text);
      if (!manifest || typeof manifest !== 'object') {
        out.failed.push(`${label}: manifest ${r.why && r.why.startsWith('larger') ? r.why : 'could not be read'}`);
        continue;
      }
      out.items.push({
        browser, profile: cleanText(profile), id: cleanText(id), version: cleanText(manifest.version), name: nameOf(await localName(ctx, dir, manifest)),
        permissions: listOf(manifest.permissions), hostPermissions: listOf(manifest.host_permissions),
      });
    }
  }
}

// add-ons that ship inside Firefox itself
const BUILT_IN = new Set(['app-builtin', 'app-system-defaults']);

async function firefox(ctx, root, out) {
  for (const profile of await namesIn(ctx, root, 'firefox profiles', out)) {
    const label = `firefox profile ${cleanText(profile)}`;
    const kind = await kindOf(ctx, path.join(root, profile));
    if (kind === 'link' || kind === 'unreadable') out.failed.push(`${label}: ${kind === 'link' ? 'a link, not followed' : 'could not be read'}`);
    if (kind !== 'dir') continue;
    const r = await readSmall(ctx, path.join(root, profile, 'extensions.json'), { links: false });
    if (r.missing) continue;
    const doc = r.text === undefined ? undefined : parseJsonc(r.text);
    if (!doc || !Array.isArray(doc.addons)) {
      out.failed.push(`${label}: extensions.json ${r.why && r.why.startsWith('larger') ? r.why : 'could not be read'}`);
      continue;
    }
    for (const a of doc.addons) {
      if (!a || a.type !== 'extension' || BUILT_IN.has(a.location)) continue;
      const perms = a.userPermissions || {};
      out.items.push({
        browser: 'firefox', profile: cleanText(profile), id: cleanText(a.id), version: cleanText(a.version),
        name: nameOf(a.defaultLocale && a.defaultLocale.name), permissions: listOf(perms.permissions), hostPermissions: listOf(perms.origins),
        enabled: a.active === true,
      });
    }
  }
}

async function listExtensionsDetailed(ctx) {
  const out = { items: [], failed: [] };
  if (!ctx.home) out.failed.push('browser extensions: home folder unknown');
  else {
    const where = places(ctx);
    for (const browser of ['chrome', 'edge', 'brave']) await chromium(ctx, browser, where[browser], out);
    await firefox(ctx, where.firefox, out);
  }
  return { items: out.items, complete: out.failed.length === 0, failed: out.failed };
}

const listExtensions = async (ctx) => (await listExtensionsDetailed(ctx)).items;

module.exports = { listExtensions, listExtensionsDetailed };
