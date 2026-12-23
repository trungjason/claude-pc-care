# Command reference

The skills run these for you. To run one yourself, go to the plugin folder
(`~/.claude/plugins/cache/pc-care/pc-care/<version>`) and use `node bin/pc-care.js <command>`.
`<session-id>` is your Claude Code session id. Flags may be written `--name value` or `--name=value`.

Exit codes: `0` fine, `1` something failed or was refused, `2` unknown command.

## Commands

| Command | What it does |
|---|---|
| `run start --session <id> --skill <name> --scope <path>` | Opens a run. `--skill` is `disk-cleanup` or `security-scan`. Repeat `--scope` for more folders. Ends any run already open in the session. Lists quarantine batches 30 days or older. |
| `run end --session <id>` | Closes the run. |
| `run status --session <id>` | Says whether a run is open. |
| `scan disk --session <id> [--budget-s <seconds>]` | Scans the scope for space to reclaim. Default budget: 900 seconds. Needs a `disk-cleanup` run. |
| `scan security --session <id> [--av-scan]` | Looks over the whole computer for signs of malware. `--av-scan` also starts the antivirus quick scan (up to 15 minutes); it takes no value. Needs a `security-scan` run. |
| `report --session <id> [--json]` | Prints the last scan again. Needs an open run. `--json` gives all details. |
| `plan approve --session <id> <selectors...>` | Writes the plan. Replaces the earlier one. |
| `plan show --session <id>` | Shows the plan. |
| `act --session <id>` | Carries out the approved plan, once. In Claude Code it has to be a command of its own, not on one line with `plan approve`. |
| `evidence <finding-id> --session <id>` | Writes what is known about a security finding, with drafts. Nothing is sent. Also works after the run ended or expired. |
| `quarantine list` | Lists quarantined batches with size, place and date, and which hold something "(from a security check)". |
| `quarantine purge --run <run-id>` | Deletes one batch for good. |
| `quarantine purge --older-than <n>d` | Deletes batches older than `n` days (1 or more), for good. Give exactly one of `--run` and `--older-than`. |
| `restore <run-id> [finding-id ...]` | Puts quarantined items back and switches startup entries on again. Without ids, what a security run took away stays away. |
| `--version` | Prints the version. |

There is also an internal `hook` command that Claude Code calls for the guard.

### Plan selectors

| Selector | Picks |
|---|---|
| `<id>` | One finding, with its first action. The id of a line that sums up several small items picks all of them |
| `<id>@<action>` | One finding with another of its actions |
| `tier:safe`, `tier:check`, `tier:yours` | Disk findings of a tier. Items that need care are left out until named by id. |
| `severity:likely`, `severity:suspicious`, `severity:look` | A security group. Security findings are still only taken when named by id. |

A plan holds one action per finding. `tier:handsoff` is refused. `<id>@delete-permanent` for a disk item that is
normally quarantined works only after `act` skipped it with `no-quarantine`; it is not offered for security findings.

## Data folder

Everything is kept in `~/.pc-care` on every system. The environment variable `PC_CARE_HOME` puts it elsewhere.

| Path | What it holds |
|---|---|
| `active/<session-id>.json` | Which run a session has open |
| `runs/<run-id>/run.json` | Skill, scope, start and end |
| `runs/<run-id>/findings.json` | The scan results, with full paths |
| `runs/<run-id>/plan.json` | The approved plan |
| `runs/<run-id>/actions.jsonl` | What `act` did |
| `runs/<run-id>/switched-off.json` | What is needed to switch startup entries on again |
| `runs/<run-id>/put-back.json` | Records of files put back from quarantine |
| `log.jsonl` | Every action, all runs, with full paths |
| `pc-care.log` | Messages from scans |
| `guard.log` | Errors of the guard |
| `quarantine/index.json` | Where the quarantine folders are |
| `quarantine/<run-id>/` | Quarantined items, only if the folder at the top of the home drive cannot be used |
| `evidence/<date>-<name>/` | Evidence bundles (private files and files to share) |

Quarantine is `.pc-care-quarantine` at the top of the drive an item was on, the home drive too (hidden on Windows).
`quarantine list` shows the place. Each batch has a `manifest.json`
with the original places; files up to 100 MB also get a SHA-256 hash. Files of 100 to 500 MB therefore have no
VirusTotal link once they have been put back.

### Cleaning up old records

pc-care keeps `runs`, the logs and `evidence` until you delete them. To delete them, close the run first, then
remove the folders in your file manager. Before you delete a run folder, restore anything you still want back:
without it, pc-care can no longer switch that run's startup entries on again. Do not delete `quarantine` while it
holds something: empty it with `quarantine purge` first.
