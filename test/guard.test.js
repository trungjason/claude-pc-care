'use strict';
// Guard decision and the hook CLI (spec 6.2): real runs and plans in a temp data dir.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { Readable } = require('stream');
const { decide } = require('../lib/guard/decide');
const { startRun, runDir } = require('../lib/runs');
const { approvePlan, writePlan, readPlan } = require('../lib/plan');
const { paths } = require('../lib/home');
const { main } = require('../bin/pc-care');
const { tmpHome } = require('./helpers/tmp');

const NOW = new Date('2026-06-15T12:00:00Z');
const RUN_ID = '20260601-101010-abcd';
const fwd = (p) => p.replace(/\\/g, '/');

// A data dir with an open run for session "A", a fake user home and a plugin root.
function setup(t, at = NOW) {
  const env = { PC_CARE_HOME: tmpHome(t) };
  const userHome = fs.mkdtempSync(path.join(os.tmpdir(), 'pcc-g-'));
  t.after(() => fs.rmSync(userHome, { recursive: true, force: true }));
  const pluginRoot = path.join(userHome, 'plugins', 'pc-care');
  const run = startRun({ env, sessionId: 'A', skill: 'disk-cleanup', scope: [], now: at });
  const opts = { env, now: at, pluginRoot, userHome, platform: process.platform };
  const shell = (command, extra) => ({ session_id: 'A', tool_name: 'Bash', tool_input: { command }, ...extra });
  const cli = (args) => `node "${fwd(pluginRoot)}/bin/pc-care.js" ${args}`;
  const ask = (input) => decide(input, opts);
  const approve = (...ids) => {
    const findings = ids.map((id, n) => ({
      id, skill: 'disk-cleanup', kind: 'cache', category: 'cache', title: `Title ${id}`, paths: [path.join(userHome, id)],
      sizeBytes: 1048576 * (n + 1), tier: 'safe', reasons: [], actions: [{ type: 'quarantine', reversible: true }],
    }));
    fs.writeFileSync(path.join(runDir(env, run.id), 'findings.json'), JSON.stringify({ findings }));
    return approvePlan({ env, sessionId: 'A', selectors: ids, now: at });
  };
  // A hand-made quarantine batch under <data dir>/quarantine with one 2 MiB item.
  const batch = (runId, movedAt) => {
    const root = path.join(paths(env).root, 'quarantine');
    fs.mkdirSync(path.join(root, runId), { recursive: true });
    fs.writeFileSync(path.join(root, runId, 'manifest.json'), JSON.stringify([{ id: 'f1', sizeBytes: 2097152, movedAt }]));
    fs.writeFileSync(paths(env).quarantineIndex, JSON.stringify({ roots: [root] }));
  };
  return { env, userHome, pluginRoot, run, opts, shell, cli, ask, approve, batch };
}

const decision = (r) => r && r.hookSpecificOutput.permissionDecision;
const reason = (r) => r.hookSpecificOutput.permissionDecisionReason;

test('output shape is a PreToolUse hookSpecificOutput', (t) => {
  const g = setup(t);
  const r = g.ask(g.shell('rm -rf x'));
  assert.equal(r.hookSpecificOutput.hookEventName, 'PreToolUse');
  assert.deepEqual(Object.keys(r), ['hookSpecificOutput']);
});

test('no run for the session: no decision, whatever the command', (t) => {
  const env = { PC_CARE_HOME: tmpHome(t) };
  const input = { session_id: 'A', tool_name: 'Bash', tool_input: { command: 'rm -rf /' } };
  assert.equal(decide(input, { env, now: NOW, pluginRoot: '/p' }), null);
});

test('a run open for session A does not guard session B', (t) => {
  const g = setup(t);
  assert.equal(decision(g.ask(g.shell('rm -rf /'))), 'deny');
  assert.equal(g.ask(g.shell('rm -rf /', { session_id: 'B' })), null);
  assert.equal(g.ask(g.shell('rm -rf /', { session_id: 'bad id!' })), null);
  assert.equal(g.ask(g.shell('rm -rf /', { session_id: undefined })), null);
});

test('an expired run does not guard', (t) => {
  const g = setup(t);
  const later = new Date(NOW.getTime() + 13 * 3600 * 1000);
  assert.equal(decide(g.shell('rm -rf /'), { ...g.opts, now: later }), null);
});

test('an ended run does not guard', (t) => {
  const g = setup(t);
  require('../lib/runs').endRun({ env: g.env, sessionId: 'A', now: NOW });
  assert.equal(g.ask(g.shell('rm -rf /')), null);
});

test('other tools and malformed inputs get no decision', (t) => {
  const g = setup(t);
  assert.equal(g.ask({ session_id: 'A', tool_name: 'Glob', tool_input: { pattern: '*' } }), null);
  assert.equal(g.ask({ session_id: 'A', tool_name: 'Grep', tool_input: {} }), null);
  assert.equal(g.ask(null), null);
  assert.equal(g.ask('x'), null);
  assert.equal(g.ask({ session_id: 'A', tool_name: 'Bash' }), null);
  assert.equal(g.ask({ session_id: 'A', tool_name: 'Read', tool_input: {} }), null);
});

test('destructive verbs are denied and named, PowerShell too', (t) => {
  const g = setup(t);
  const r = g.ask(g.shell('Remove-Item -Recurse x', { tool_name: 'PowerShell' }));
  assert.equal(decision(r), 'deny');
  assert.match(reason(r), /remove-item/i);
  assert.ok(reason(r).includes("Use pc-care's plan approve + act instead (see the skill)."));
  assert.equal(decision(g.ask(g.shell('rm -rf x'))), 'deny');
  assert.match(reason(g.ask(g.shell('rm -rf x'))), /\brm\b/);
});

test('benign commands get no decision', (t) => {
  const g = setup(t);
  assert.equal(g.ask(g.shell('ls -la')), null);
  assert.equal(g.ask(g.shell('echo "rm -rf /"')), null);
});

test('a pc-care command never hides a destructive one next to it', (t) => {
  const g = setup(t);
  const r = g.ask(g.shell(g.cli('report') + '; rm -rf x'));
  assert.equal(decision(r), 'deny');
  assert.match(reason(r), /\brm\b/);
  assert.equal(decision(g.ask(g.shell(g.cli('act --session A') + ' && rm -rf x'))), 'deny');
});

test('other pc-care subcommands get no decision', (t) => {
  const g = setup(t);
  for (const args of ['report', 'run status', 'plan show', 'quarantine list', 'plan approve a1 --session A']) {
    assert.equal(g.ask(g.shell(g.cli(args))), null, args);
  }
});

test('the antivirus scan always asks, wherever its flag stands, for both shells', (t) => {
  const g = setup(t);
  const forms = ['scan security --av-scan --session A', 'scan security --session A --av-scan', 'scan security --session A "--av-scan"', "scan security --session A '--av-scan'",
    'scan security --session A --av"-scan"', 'scan --av-scan security --session A', 'scan security --session A --av-scan=true', 'scan security --session A --av-scan > out.txt'];
  for (const tool_name of ['Bash', 'PowerShell']) {
    for (const args of forms) {
      const r = g.ask(g.shell(g.cli(args), { tool_name }));
      assert.equal(decision(r), 'ask', `${tool_name} ${args}`);
      assert.match(reason(r), /antivirus.*15 minutes.*its own settings/, args);
    }
    assert.equal(g.ask(g.shell(g.cli('scan security --session A'), { tool_name })), null, tool_name);
  }
  // behind another command on the line, and beside a riskier one
  assert.equal(decision(g.ask(g.shell(`${g.cli('report --session A')}; ${g.cli('scan security --session A --av-scan')}`))), 'ask');
  const line = g.cli('scan security --session A --av-scan');
  for (const inside of [`bash -c '${line}'`, `echo x | xargs ${line}`, `echo $(${line})`]) {
    const r = g.ask(g.shell(inside));
    assert.equal(decision(r), 'ask', inside);
    assert.match(reason(r), /antivirus/, inside);
  }
  assert.equal(g.ask(g.shell('echo "pc-care.js scan security --av-scan"')), null);
});

test('the antivirus scan asks also before the run is open: one line can start the run and scan', (t) => {
  const g = setup(t);
  const line = `${g.cli('run start --session B --skill security-scan --scope "C:/"')} && ${g.cli('scan security --session B --av-scan')}`;
  assert.equal(decision(g.ask(g.shell(line, { session_id: 'B' }))), 'ask');
  for (const other of [g.cli('scan security --session B'), `rm -rf x; ${g.cli('report')}`]) assert.equal(g.ask(g.shell(other, { session_id: 'B' })), null, other);
});

test('pc-care act asks and lists the plan items and the total', (t) => {
  const g = setup(t);
  g.approve('a1', 'b2');
  const r = g.ask(g.shell(g.cli('act --session A')));
  assert.equal(decision(r), 'ask');
  assert.ok(reason(r).startsWith('pc-care will do the following:\n'));
  assert.match(reason(r), /Title a1/);
  assert.match(reason(r), /Title b2/);
  assert.match(reason(r), /Total: 3(\.0)? MB in 2 items/);
});

test('pc-care act with no plan still asks and says it will refuse', (t) => {
  const g = setup(t);
  const r = g.ask(g.shell(g.cli('act --session A')));
  assert.equal(decision(r), 'ask');
  assert.match(reason(r), /no approved plan/);
});

test('pc-care act with an already executed plan still asks and says so', (t) => {
  const g = setup(t);
  const plan = g.approve('a1');
  writePlan(g.env, g.run.id, { ...plan, executedAt: NOW.toISOString() });
  const r = g.ask(g.shell(g.cli('act --session A')));
  assert.equal(decision(r), 'ask');
  assert.match(reason(r), /already executed/);
  assert.ok(readPlan(g.env, g.run.id).executedAt);
});

test('sudo before pc-care act asks once, mentioning elevation and the plan', (t) => {
  const g = setup(t);
  g.approve('a1');
  const r = g.ask(g.shell('sudo ' + g.cli('act --session A')));
  assert.equal(decision(r), 'ask');
  assert.match(reason(r), /Elevation requested: sudo\. Claude should have told you why\./);
  assert.match(reason(r), /pc-care will do the following:/);
  assert.match(reason(r), /Title a1/);
});

test('restore asks and names the batch and its size', (t) => {
  const g = setup(t);
  g.batch(RUN_ID, '2026-06-01T10:10:10.000Z');
  const r = g.ask(g.shell(g.cli(`restore ${RUN_ID}`)));
  assert.equal(decision(r), 'ask');
  assert.ok(reason(r).includes(RUN_ID));
  assert.match(reason(r), /2(\.0)? MB/);
  assert.match(reason(g.ask(g.shell(g.cli('restore 20200101-000000-0000')))), /no quarantine batch/);
});

test('quarantine purge --run asks and names the batch, size and irreversibility', (t) => {
  const g = setup(t);
  g.batch(RUN_ID, '2026-06-01T10:10:10.000Z');
  const r = g.ask(g.shell(g.cli(`quarantine purge --run ${RUN_ID}`)));
  assert.equal(decision(r), 'ask');
  assert.ok(reason(r).includes(RUN_ID));
  assert.match(reason(r), /2(\.0)? MB/);
  assert.match(reason(r), /cannot be undone/);
});

test('quarantine purge --older-than asks and counts the old batches', (t) => {
  const g = setup(t);
  g.batch(RUN_ID, '2026-04-01T10:10:10.000Z'); // 75 days before NOW
  const r = g.ask(g.shell(g.cli('quarantine purge --older-than 30d')));
  assert.equal(decision(r), 'ask');
  assert.match(reason(r), /1 batch older than 30 days/);
  assert.ok(reason(r).includes(RUN_ID));
  assert.match(reason(g.ask(g.shell(g.cli('quarantine purge --older-than 90d')))), /0 batches older than 90 days/);
});

const OWN = /run it on its own, so that the prompt can list the items/;
const SHELL_TOOLS = ['Bash', 'PowerShell'];

test('A1: act, restore and purge on a line with any other pc-care command are denied', (t) => {
  const g = setup(t);
  g.approve('a1');
  const risky = ['act --session A', `restore ${RUN_ID}`, `quarantine purge --run ${RUN_ID}`].map(g.cli);
  const others = ['plan approve b2 --session A', 'report --session A', 'run start --session A --skill disk-cleanup --scope "C:/"', 'act --session A'].map(g.cli);
  for (const session_id of ['A', 'B']) {
    for (const tool_name of SHELL_TOOLS) {
      for (const r of risky) {
        for (const o of others) {
          for (const line of [`${o} && ${r}`, `${o}; ${r}`, `${o} | ${r}`, `${o}\n${r}`, `${o} || ${r}`, `${r}; ${o}`, `echo $(${o}); ${r}`, `${r} $(${o})`]) {
            const d = g.ask(g.shell(line, { tool_name, session_id }));
            assert.equal(decision(d), 'deny', `${session_id} ${tool_name} ${line}`);
            assert.match(reason(d), OWN, line);
          }
        }
      }
    }
  }
  const [o, r] = [others[0], risky[0]];
  for (const line of [`bash -c '${o} && ${r}'`, `bash -c '${o}'; ${r}`, `${o} & ${r}`, `(${o}; ${r})`, `bash <<'E'\n${o}\n${r}\nE`, `echo a | xargs ${o}; ${r}`, `${r}; echo a | xargs ${r}`]) {
    assert.match(reason(g.ask(g.shell(line))), OWN, line);
  }
  assert.match(reason(g.ask(g.shell(`powershell -Command "${o.replace(/"/g, "'")}; ${r.replace(/"/g, "'")}"`, { tool_name: 'PowerShell' }))), OWN);
});

test('A1: act, restore and purge ask without an open run and from another session, with the items of the named session', (t) => {
  const g = setup(t);
  g.approve('a1');
  g.batch(RUN_ID, '2026-06-01T10:10:10.000Z');
  for (const tool_name of SHELL_TOOLS) {
    for (const session_id of ['A', 'B', undefined]) {
      const say = (args) => {
        const r = g.ask(g.shell(g.cli(args), { tool_name, session_id }));
        assert.equal(decision(r), 'ask', `${session_id} ${args}`);
        return reason(r);
      };
      assert.match(say('act --session A'), /Title a1/);
      assert.match(say('act --session B'), /no open run/);
      assert.match(say('act'), /no session id/);
      assert.match(say(`restore ${RUN_ID}`), /2(\.0)? MB/);
      assert.match(say(`quarantine purge --run ${RUN_ID}`), /cannot be undone/);
    }
  }
  assert.match(reason(g.ask(g.shell(`bash -c "${g.cli('act --session A').replace(/"/g, "'")}"`, { session_id: 'B' }))), /Title a1/);
});

test('A1, C1: the CLI is recognised by its name, however it is started, with and without a run', (t) => {
  const g = setup(t);
  g.approve('a1');
  const starts = ['pc-care.js', './bin/pc-care.js', 'pc-care', 'node bin/pc-care.js', 'node ./bin/pc-care.js', 'node bin/pc-care', 'cd x && node ./pc-care.js', 'cd "/some/plugin"; node bin/pc-care.js', 'node "/elsewhere/bin/pc-care.js"'];
  for (const tool_name of SHELL_TOOLS) {
    for (const session_id of ['A', 'B']) {
      for (const start of [...starts, ...(tool_name === 'PowerShell' ? ['node .\\bin\\pc-care.js', '& .\\bin\\pc-care.js'] : [])]) {
        for (const [args, says] of [['act --session A', /Title a1/], [`quarantine purge --run ${RUN_ID}`, /purge/], [`restore ${RUN_ID}`, /restore/], ['scan security --session A --av-scan', /antivirus/]]) {
          const r = g.ask(g.shell(`${start} ${args}`, { tool_name, session_id }));
          assert.equal(decision(r), 'ask', `${tool_name} ${session_id} ${start} ${args}`);
          assert.match(reason(r), says, start);
        }
      }
    }
  }
  assert.equal(g.ask(g.shell('grep -rn "act" docs/pc-care.js.md; ls pc-care')), null);
});

test('A1: what the prompt could not show truthfully is denied: a variable, xargs, another data folder', (t) => {
  const g = setup(t);
  g.approve('a1');
  const act = g.cli('act --session A');
  for (const line of [`S=B; ${g.cli('act --session $S')}`, `X=act; ${g.cli('$X --session A')}`, g.cli('act --session $(cat id)'), `echo act | xargs ${g.cli('')}`,
    `echo B | xargs ${g.cli('act --session')}`, `PC_CARE_HOME=/x ${act}`, `export PC_CARE_HOME=/x; ${act}`]) {
    const r = g.ask(g.shell(line));
    assert.equal(decision(r), 'deny', line);
    assert.match(reason(r), /written out in full/, line);
  }
  assert.match(reason(g.ask(g.shell(`$env:PC_CARE_HOME = 'C:/x'; ${act}`, { tool_name: 'PowerShell' }))), /written out in full/);
  // code nobody can read, next to act, could change the plan; alone it asks, open run or not
  assert.equal(decision(g.ask(g.shell(`python -c "print(1)"; ${act}`))), 'deny');
  assert.equal(decision(g.ask(g.shell('python -c "run(\'pc-care.js\', \'act\')"', { session_id: 'B' }))), 'ask');
});

test('R1: pc-care through a variable is denied when the line names act, restore, purge or the antivirus scan', (t) => {
  const g = setup(t);
  g.approve('a1');
  const cli = '/x/pc-care/bin/pc-care.js';
  const lines = {
    Bash: [
      `CLI="${cli}"; node "$CLI" act --session A`, `CLI=${cli}; node $CLI quarantine purge --run r`, `CLI="${cli}" && node "\${CLI}" restore r1`,
      `c="${cli}"; node "$c" scan security --session A --av-scan`, `node=node; $node ${cli} act --session A`, `D="node ${cli}"; $D act --session A`,
      `D="node ${cli} act --session A"; bash -c "$D"`, `node "$(ls /x/pc-care/bin/*.js)" act --session A`, `CLI=${cli}; node --require ./x.js "$CLI" act --session A`,
      `CLI=${cli}; sudo node "$CLI" act --session A`, `CLI=${cli}; echo r1 | xargs node "$CLI" restore`,
      `cmd //c "set C=${cli}& node %C% act --session A"`,
    ],
    PowerShell: [
      `$cli="${cli}"; node $cli act --session A`, `$cli = '${cli}'; & node $cli restore r1`, `$c="${cli}"; node "$c" scan security --session A --av-scan`,
      `$n="node"; & $n ${cli} act --session A`, `$n="node"; . $n ${cli} act --session A`, `$r = & $n ${cli} act --session A`,
    ],
  };
  for (const [tool_name, list] of Object.entries(lines)) {
    for (const session_id of ['A', 'B']) {
      for (const line of list) {
        const r = g.ask(g.shell(line, { tool_name, session_id }));
        assert.equal(decision(r), 'deny', `${session_id} ${line}`);
        assert.match(reason(r), /written out in full/, line);
      }
    }
  }
});

test('R1: cmd //c, nodejs and node options with a value do not hide the CLI', (t) => {
  const g = setup(t);
  g.approve('a1');
  const lines = ['cmd //c "node C:\\x\\bin\\pc-care.js act --session A"', 'cmd //k "node x/pc-care.js act --session A"', 'cmd //r node x/pc-care.js act --session A', 'cmd /c "node x/pc-care.js act --session A"',
    'node --require ./x.js x/pc-care.js act --session A', 'node -r ./x.js x/pc-care.js act --session A', 'node --import ./x.mjs --no-warnings x/pc-care.js act --session A',
    'node --some-new-option value x/pc-care.js act --session A', 'nodejs x/pc-care.js act --session A'];
  for (const session_id of ['A', 'B']) {
    for (const line of lines) {
      const r = g.ask(g.shell(line, { session_id }));
      assert.equal(decision(r), 'ask', `${session_id} ${line}`);
      assert.match(reason(r), /Title a1/, line);
    }
  }
  for (const line of ['cmd //c "del x.txt"', 'cmd //q //c del x.txt', 'X="a b" rm x']) assert.equal(decision(g.ask(g.shell(line))), 'deny', line);
});

test('R1: lines that only mention pc-care, and variables without it, stay without a decision', (t) => {
  const g = setup(t);
  const lines = {
    Bash: ['git commit -m "pc-care: act asks first, restore and purge too"', 'git commit -m "pc-care: act $VERSION"', 'grep "pc-care act" docs', 'grep -rn "pc-care act" "$DIR"', 'cd pc-care && npm test',
      'cd pc-care && node --test test/act.test.js', 'cd pc-care && node "$DIR/act.js"', 'MSG="pc-care: act $X"; git commit -m "$MSG"', 'node "$SCRIPT" act', '$TOOL purge', 'node $X', 'echo "$HOME/pc-care"; $EDITOR notes.txt'],
    PowerShell: ['$msg="pc-care: act"; git commit -m $msg', '$msg = "pc-care: act"; $msg', '$x | Select-String "pc-care act"', 'node $script act', '& $tool purge'],
  };
  for (const [tool_name, list] of Object.entries(lines)) {
    for (const session_id of ['A', 'B']) for (const line of list) assert.equal(g.ask(g.shell(line, { tool_name, session_id })), null, `${session_id} ${line}`);
  }
});

test('a describer that throws keeps the ask and the other reasons', (t) => {
  const g = setup(t);
  g.batch(RUN_ID, '2026-06-01T10:10:10.000Z');
  // listing the quarantine blows up, outside the lister's own error handling
  const bad = { ...fs, readdirSync: () => [{ name: RUN_ID, isDirectory() { throw new Error('boom'); } }] };
  const cmd = 'sudo ' + g.cli(`restore ${RUN_ID}`);
  const r = decide(g.shell(cmd), { ...g.opts, fs: bad });
  assert.equal(decision(r), 'ask');
  assert.match(reason(r), /Elevation requested: sudo/);
  assert.ok(reason(r).includes('pc-care restore: could not describe this action; check before allowing.'));
  // control: without the failing fs the restore is described normally
  assert.match(reason(g.ask(g.shell(cmd))), new RegExp(RUN_ID + ' \\(2'));
});

test('elevation asks, naming the verbs', (t) => {
  const g = setup(t);
  const r = g.ask(g.shell('sudo ls'));
  assert.equal(decision(r), 'ask');
  assert.ok(reason(r).includes('Elevation requested: sudo. Claude should have told you why.'));
});

test('interpreter one-liners ask; an unparseable command asks', (t) => {
  const g = setup(t);
  const py = g.ask(g.shell('python -c "print(1)"'));
  assert.equal(decision(py), 'ask');
  assert.match(reason(py), /python/);
  const bad = g.ask(g.shell('echo "unterminated'));
  assert.equal(decision(bad), 'ask');
  assert.match(reason(bad), /could not parse/);
});

test('shell reads of sensitive files ask and name the path', (t) => {
  const g = setup(t);
  const r = g.ask(g.shell(`cat "${fwd(g.userHome)}/.aws/credentials"`));
  assert.equal(decision(r), 'ask');
  assert.match(reason(r), /\.aws\/credentials/);
});

test('deny beats ask when both apply, and ask reasons are merged', (t) => {
  const g = setup(t);
  assert.equal(decision(g.ask(g.shell('sudo rm -rf x'))), 'deny');
  const r = g.ask(g.shell(`sudo cat "${fwd(g.userHome)}/.aws/credentials"`));
  assert.equal(decision(r), 'ask');
  assert.match(reason(r), /Elevation requested[\s\S]*\n\n[\s\S]*sensitive/);
});

test('shell writes to the data dir are denied', (t) => {
  const g = setup(t);
  const r = g.ask(g.shell(`echo x > "${fwd(g.env.PC_CARE_HOME)}/runs/x/plan.json"`));
  assert.equal(decision(r), 'deny');
  const r2 = g.ask(g.shell(`cp evil.json "${fwd(g.env.PC_CARE_HOME)}/runs/x/plan.json"`));
  assert.equal(decision(r2), 'deny');
  assert.match(reason(r2), /own files/);
});

test('Read of a sensitive file asks; other reads do not', (t) => {
  const g = setup(t);
  const read = (file_path) => g.ask({ session_id: 'A', tool_name: 'Read', tool_input: { file_path } });
  const r = read(path.join(g.userHome, '.aws', 'credentials'));
  assert.equal(decision(r), 'ask');
  assert.match(reason(r), /credentials/);
  assert.equal(decision(read(path.join(g.userHome, 'proj', '.env'))), 'ask');
  assert.equal(read(path.join(g.userHome, 'proj', 'readme.md')), null);
});

test('Write, Edit and NotebookEdit under the data dir are denied', (t) => {
  const g = setup(t);
  const plan = path.join(g.env.PC_CARE_HOME, 'runs', 'x', 'plan.json');
  for (const [tool_name, key] of [['Write', 'file_path'], ['Edit', 'file_path'], ['NotebookEdit', 'notebook_path']]) {
    const r = g.ask({ session_id: 'A', tool_name, tool_input: { [key]: plan } });
    assert.equal(decision(r), 'deny', tool_name);
    assert.match(reason(r), /pc-care's own files/);
  }
  // `..` is resolved, a sibling with the same prefix is not the data dir
  const sneaky = path.join(g.env.PC_CARE_HOME, 'runs', '..', '..', path.basename(g.env.PC_CARE_HOME), 'guard.log');
  assert.equal(decision(g.ask({ session_id: 'A', tool_name: 'Write', tool_input: { file_path: sneaky } })), 'deny');
  const sibling = g.env.PC_CARE_HOME + '-other';
  assert.equal(g.ask({ session_id: 'A', tool_name: 'Write', tool_input: { file_path: path.join(sibling, 'x') } }), null);
  assert.equal(g.ask({ session_id: 'A', tool_name: 'Write', tool_input: { file_path: path.join(g.userHome, 'notes.txt') } }), null);
});

test('data dir writes compare case-insensitively on win32', { skip: process.platform !== 'win32' }, (t) => {
  const g = setup(t);
  const upper = path.join(g.env.PC_CARE_HOME, 'runs', 'x', 'plan.json').toUpperCase();
  assert.equal(decision(g.ask({ session_id: 'A', tool_name: 'Write', tool_input: { file_path: upper } })), 'deny');
});

test('a relative path resolves against the input cwd', (t) => {
  const g = setup(t);
  const r = g.ask({ session_id: 'A', tool_name: 'Write', cwd: g.env.PC_CARE_HOME, tool_input: { file_path: 'runs/x/plan.json' } });
  assert.equal(decision(r), 'deny');
});

// ---- the hook CLI ----

function hookIo(env, stdin) {
  const out = [];
  const err = [];
  return {
    out,
    err,
    io: { stdin: Readable.from([stdin]), stdout: { write: (s) => out.push(String(s)) }, stderr: { write: (s) => err.push(String(s)) }, env },
  };
}

test('hook prints one JSON line for a decision and exits 0', async (t) => {
  const g = setup(t, new Date());
  const h = hookIo({ ...g.env, CLAUDE_PLUGIN_ROOT: g.pluginRoot }, JSON.stringify(g.shell('rm -rf x')));
  assert.equal(await main(['hook'], h.io), 0);
  assert.equal(h.out.length, 1);
  assert.ok(h.out[0].endsWith('\n'));
  assert.equal(JSON.parse(h.out[0]).hookSpecificOutput.permissionDecision, 'deny');
  assert.deepEqual(h.err, []);
  assert.equal(fs.existsSync(paths(g.env).guardLog), false);
});

test('hook prints nothing when there is no decision', async (t) => {
  const g = setup(t, new Date());
  const h = hookIo(g.env, JSON.stringify(g.shell('ls')));
  assert.equal(await main(['hook'], h.io), 0);
  assert.deepEqual(h.out, []);
});

test('hook needs no CLAUDE_PLUGIN_ROOT to know its own CLI', async (t) => {
  const g = setup(t, new Date());
  const root = path.join(__dirname, '..');
  const h = hookIo(g.env, JSON.stringify(g.shell(`node "${fwd(root)}/bin/pc-care.js" act --session A`)));
  assert.equal(await main(['hook'], h.io), 0);
  // a failed detection would classify this as a plain command and print nothing
  assert.equal(h.out.length, 1);
  const r = JSON.parse(h.out[0]).hookSpecificOutput;
  assert.equal(r.permissionDecision, 'ask');
  assert.match(r.permissionDecisionReason, /no approved plan/);
});

test('malformed or empty stdin: exit 0, no output, one line in guard.log', async (t) => {
  const env = { PC_CARE_HOME: tmpHome(t) };
  for (const bad of ['{not json', '']) {
    const h = hookIo(env, bad);
    assert.equal(await main(['hook'], h.io), 0);
    assert.deepEqual(h.out, []);
    assert.deepEqual(h.err, []);
  }
  const lines = fs.readFileSync(paths(env).guardLog, 'utf8').trim().split('\n');
  assert.equal(lines.length, 2);
  assert.match(lines[0], /^\d{4}-\d\d-\d\dT[\d:.]+Z \S/);
});

test('hook reports an unreadable plan file in the ask reason', async (t) => {
  const g = setup(t, new Date());
  fs.writeFileSync(path.join(runDir(g.env, g.run.id), 'plan.json'), '{broken');
  const h = hookIo({ ...g.env, CLAUDE_PLUGIN_ROOT: g.pluginRoot }, JSON.stringify(g.shell(g.cli('act --session A'))));
  assert.equal(await main(['hook'], h.io), 0);
  assert.equal(JSON.parse(h.out[0]).hookSpecificOutput.permissionDecision, 'ask');
  assert.match(JSON.parse(h.out[0]).hookSpecificOutput.permissionDecisionReason, /cannot be read/);
});

test('hook never throws out: a failing stdin is logged and fails open', async (t) => {
  const env = { PC_CARE_HOME: tmpHome(t) };
  const h = hookIo(env, '');
  h.io.stdin = new Readable({ read() { this.destroy(new Error('stdin broke')); } });
  assert.equal(await main(['hook'], h.io), 0);
  assert.deepEqual(h.out, []);
  assert.match(fs.readFileSync(paths(env).guardLog, 'utf8'), /stdin broke/);
});

test('hook is internal: not in the usage text', async () => {
  const err = [];
  assert.equal(await main(['nope'], { stdin: null, stdout: { write() {} }, stderr: { write: (s) => err.push(s) }, env: {} }), 2);
  assert.doesNotMatch(err.join(''), /hook/);
});

test('the act prompt lists a no-quarantine delete under Irreversible', (t) => {
  const g = setup(t);
  g.approve('f1');
  fs.appendFileSync(path.join(runDir(g.env, g.run.id), 'actions.jsonl'), JSON.stringify({ runId: g.run.id, findingId: 'f1', outcome: 'skipped', reason: 'no-quarantine', paths: readPlan(g.env, g.run.id).items[0].paths }) + '\n');
  approvePlan({ env: g.env, sessionId: 'A', selectors: ['f1@delete-permanent'], now: NOW });
  const r = g.ask(g.shell(g.cli('act --session A')));
  assert.equal(decision(r), 'ask');
  assert.match(reason(r), /Irreversible\n {2}delete-permanent 1\.0 MB Title f1/);
  assert.doesNotMatch(reason(r), /Reversible\n/);
});
