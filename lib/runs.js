'use strict';
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { paths } = require('./home');

const RUN_TTL_MS = 12 * 60 * 60 * 1000;
const SESSION_RE = /^[A-Za-z0-9_-]{1,128}$/;
const RUN_ID_RE = /^\d{8}-\d{6}-[0-9a-f]{4}$/;

function checkSession(sessionId) {
  if (typeof sessionId !== 'string' || !SESSION_RE.test(sessionId)) {
    throw new Error('invalid session id: must match /^[A-Za-z0-9_-]{1,128}$/');
  }
}

function checkRunId(runId) {
  if (typeof runId !== 'string' || !RUN_ID_RE.test(runId)) throw new Error('invalid run id');
}

// What a run holds (paths, names, commands) is for the user alone, where the system has such modes.
const DIR = 0o700;
const FILE = 0o600;

// Write to a temp file, then rename over the target, so a concurrent reader never sees half a file.
function writeAtomic(dst, data) {
  fs.mkdirSync(path.dirname(dst), { recursive: true, mode: DIR });
  const tmp = `${dst}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, data, { mode: FILE });
  fs.renameSync(tmp, dst);
}

function readJson(file) {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch {
    return null;
  }
}

function runDir(env, runId) {
  checkRunId(runId);
  return path.join(paths(env).runs, runId);
}

const pad = (n) => String(n).padStart(2, '0');

function newRunId(now) {
  const d = now;
  const stamp = `${d.getUTCFullYear()}${pad(d.getUTCMonth() + 1)}${pad(d.getUTCDate())}-` +
    `${pad(d.getUTCHours())}${pad(d.getUTCMinutes())}${pad(d.getUTCSeconds())}`;
  return `${stamp}-${crypto.randomBytes(2).toString('hex')}`;
}

// The run a session's pointer names, or null when the pointer or run file is missing or unusable.
function loadRun(env, sessionId) {
  const ptr = readJson(path.join(paths(env).active, `${sessionId}.json`));
  if (!ptr || typeof ptr.runId !== 'string' || !RUN_ID_RE.test(ptr.runId)) return null;
  const run = readJson(path.join(runDir(env, ptr.runId), 'run.json'));
  return run && run.id === ptr.runId ? run : null;
}

function endRun({ env, sessionId, now }) {
  checkSession(sessionId);
  const run = loadRun(env, sessionId);
  const pointer = path.join(paths(env).active, `${sessionId}.json`);
  if (!run || run.endedAt) {
    fs.rmSync(pointer, { force: true });
    return null;
  }
  const ended = { ...run, endedAt: now.toISOString() };
  writeAtomic(path.join(runDir(env, run.id), 'run.json'), JSON.stringify(ended, null, 2));
  fs.rmSync(pointer, { force: true });
  return ended;
}

function startRun({ env, sessionId, skill, scope, now }) {
  checkSession(sessionId);
  endRun({ env, sessionId, now });
  fs.mkdirSync(paths(env).runs, { recursive: true, mode: DIR });
  let id;
  for (;;) {
    id = newRunId(now);
    try {
      fs.mkdirSync(runDir(env, id), { mode: DIR }); // non-recursive: EEXIST means an id collision, so draw again
      break;
    } catch (e) {
      if (e.code !== 'EEXIST') throw e;
    }
  }
  const run = { id, skill, sessionId, scope: scope || [], startedAt: now.toISOString(), endedAt: null };
  writeAtomic(path.join(runDir(env, id), 'run.json'), JSON.stringify(run, null, 2));
  writeAtomic(path.join(paths(env).active, `${sessionId}.json`), JSON.stringify({ runId: id }));
  return run;
}

function activeRun({ env, sessionId, now }) {
  checkSession(sessionId);
  const run = loadRun(env, sessionId);
  if (!run || run.endedAt) return null;
  const started = Date.parse(run.startedAt);
  if (!Number.isFinite(started) || now.getTime() - started > RUN_TTL_MS) return null;
  return run;
}

// Every run this session started that is still on disk, ended and expired ones too, the newest first. Only for
// reading what was found: nothing may be done on the strength of an old run.
function runsOf({ env, sessionId }) {
  checkSession(sessionId);
  let names = [];
  try {
    names = fs.readdirSync(paths(env).runs).filter((n) => RUN_ID_RE.test(n));
  } catch {
    // no run yet
  }
  return names.map((id) => readJson(path.join(runDir(env, id), 'run.json')))
    .filter((r) => r && r.sessionId === sessionId && typeof r.id === 'string' && RUN_ID_RE.test(r.id))
    .sort((a, b) => (Date.parse(b.startedAt) || 0) - (Date.parse(a.startedAt) || 0));
}

module.exports = { runsOf, startRun, activeRun, endRun, runDir, checkRunId, writeAtomic, RUN_TTL_MS };
