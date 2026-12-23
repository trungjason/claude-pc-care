# pc-care: disk cleanup and security scan skills for Claude Code

Date: 2026-12-14
Status: approved 2026-12-14
Repo: `github.com/trungjason/claude-pc-care` (public, MIT).

## 1. Intent and why

The author used Claude Code, with no skill, to clean up their C: and D: drives. It went well:
it freed real space, it explained what to double-check before anything was removed, and along
the way it found an unwanted program that turned out to be malware. They want that experience
to be repeatable, safer by construction (not only by Claude's good behaviour), and shareable
with anyone as a public, well-documented Claude Code plugin.

The plugin, `pc-care`, ships two skills that share one safety layer:

- **`disk-cleanup`**: find what is taking space, rank it from "safe and big" to "risky", remove
  only what the user picks, reversibly, and end with advice on keeping the disk tidy.
- **`security-scan`**: look at the OS level (processes, open ports, autostart, recent installs,
  browser extensions, hosts file, built-in AV), report what looks suspicious and why, collect
  evidence, and help the user report it to Microsoft / the AV vendor or a community forum.

Two skills rather than one because they are used at different moments (disk full vs. "something
feels off") and carry different risks (deleting files vs. stopping processes / changing autostart).
They cross-reference each other: cleanup flags a suspicious item and suggests running the scan.

## 2. Goals

1. **Unused programs**: list installed programs with an estimate of when each was last used,
   and its size.
2. **Stale caches and leftovers**: package-manager and app caches, temp files, crash dumps, old
   installers, old build output (`node_modules`, `bin/obj`, `target`, `.venv`) in projects not
   touched for a long time, and folders left behind by programs that are no longer installed.
3. **Tiered, sorted report**: four tiers (below), largest first within each tier.
4. **Security scan**: processes, listening ports and their owners, autostart/persistence,
   recently installed programs, browser extensions, hosts file, built-in AV status and scan.
   Report, explain, collect evidence.
5. **Reporting help**: for a confirmed-suspicious file, build an evidence bundle and draft a
   submission to the Microsoft Security Intelligence portal (or the platform's equivalent) and
   a post for a relevant community forum. The user submits/posts; the plugin never does.
6. **Tidy-disk advice** at the end of a cleanup, tailored to what was found.
7. **Safety guard** enforced by a hook, not just by skill text (section 6).
8. **Windows, macOS and Linux.** Windows is built and tested first; macOS and Linux work from
   v1 with the same tiers and guard, and are covered by CI.
9. **Public-quality repo**: README, docs, LICENSE, CHANGELOG, CONTRIBUTING, SECURITY,
   issue templates, CI matrix, plugin marketplace install, mirroring `claude-credit-guard`.

## 3. Non-goals

- Not an antivirus. It never says a machine is "clean". It points at red flags and defers to the
  OS scanner and to the user.
- No automatic actions. Every change is chosen by the user from a report.
- No registry "cleaning", driver updates, "PC optimizer" tweaks, or defragmentation.
- No uploading anything anywhere (no VirusTotal upload, no auto-submission, no telemetry).
- Not a defence against a deliberately adversarial model; the guard catches mistakes and
  overreach, not a determined bypass (for example a hand-written script that deletes files).

## 4. Anti-goals (would be a failure even if it "works")

- Deleting anything the user did not explicitly pick, or deleting it with no way back.
- Reading the contents of personal or secret files (documents, SSH keys, browser password
  stores, credential files) as part of a scan. Sizes and timestamps are fine; contents are not.
  Hashing inside the CLI (duplicate detection, quarantine manifest) is allowed: only the hash is
  kept, and no content ever reaches Claude or the report.
- Scaring the user: calling something malware on weak evidence, or reporting a long list of
  "suspicious" Microsoft-signed system processes.
- Silently elevating to admin/root.
- A report so long the user stops reading it before the useful part.

## 5. Approaches considered

| Option | Trade-off | Decision |
|---|---|---|
| A. One combined skill | Simple to invoke, but every cleanup turns into a long security scan and loads all its instructions | Rejected |
| **B. Two skills in one plugin, sharing a guard and helper scripts** | Focused skills that trigger at the right moment; one safety layer; cross-reference each other | **Chosen by the user** |
| C. Two independent repos | Safety rules duplicated and drifting | Rejected |

## 6. The safety layer (shared)

### 6.1 Runs

Both skills work inside a **run**: one scan → report → user choices → actions → summary.
A run is started by the package's own script (`pc-care run start --skill disk-cleanup --scope D:\`),
which writes a run state file (run id, skill, Claude session id, scope, start time) under the
plugin's data directory (`~/.pc-care/` on every OS). The run ends with `pc-care run end`, or
automatically when it is older than 12 hours.

**The guard is active only while a run is open for the current session.** Outside a run the
hook does nothing, so the plugin does not interfere with normal development work.

### 6.2 The guard hook

A `PreToolUse` hook (Node, `matcher: "Bash|PowerShell|Read|Write|Edit|NotebookEdit"`) inspects
these tool calls during an active run:

1. **Destructive actions only through the package.** Shell commands that delete, move, kill,
   uninstall or change autostart/services/registry/firewall (`rm`, `del`, `rd`, `Remove-Item`,
   `Move-Item`, `mv`, `Clear-RecycleBin`, `reg delete`, `Remove-ItemProperty`, `sc delete`,
   `Stop-Process`, `taskkill`, `kill`, `launchctl`, `systemctl disable|stop`, `apt remove`,
   `brew uninstall`, `winget uninstall`, `netsh`, `Set-MpPreference`, and similar) are **denied**
   with a reason telling Claude to use `pc-care act`. Interpreter one-liners that could do the same
   (`python -c`, `node -e`, `powershell -EncodedCommand`) get **ask** (the user sees a prompt).
2. **Approved plan only, confirmed by the user.** `pc-care act` refuses any action not in the
   run's approved plan file (section 6.3). `Write`/`Edit` to anything under `~/.pc-care/` is denied,
   so only `pc-care plan approve` can write a plan. The hook answers **ask** for every
   `pc-care act` call, and the permission prompt's reason lists the items and total size, so the
   user confirms the plan in Claude Code's own prompt, not only in chat. *(Designer's call: a
   Claude-run CLI cannot prove the user chose; the native prompt can.)* `act`, `restore` and
   `quarantine purge` ask with or without an open run. The prompt describes the state before the line
   runs, so on a line with another pc-care command they are denied: each runs on its own.
3. **Protected paths, always.** Even through `pc-care act`, these are refused: OS directories
   (`C:\Windows`, `/System`, `/usr`, `/bin`, `/sbin`, `/etc`, `/boot`), `/Library` and
   `~/Library` except their `Caches` and `Logs` subfolders, `C:\Program Files*` except (a) an
   official uninstaller and (b) a leftover finding of **high** confidence that the user picked
   individually (needs admin; see 6.4), the user's documents/pictures/desktop unless the user picks
   the item individually, the quarantine itself, and anything outside the run's scope.
4. **Sensitive reads ask.** `Read` (and shell commands like `cat`, `type`, `Get-Content`) on
   sensitive locations get **ask**: `~/.ssh`, `~/.aws`, `~/.azure`, `~/.kube`, `~/.gnupg`, `.env`
   files, browser profile `Login Data`/`Cookies`/`key4.db`, macOS Keychains, Windows Credential
   Manager / DPAPI folders, password-manager vaults. The scanners themselves record only size and
   timestamps of such locations, never contents.
5. **No silent elevation.** `sudo`, `runas`, `Start-Process -Verb RunAs`, `gsudo` get **ask**,
   and the skill must first tell the user why elevation is needed.

The hook prefers **deny with a clear reason** over a silent block, so Claude can recover and
explain. It fails open (no decision) on its own internal errors, and logs the error, so a bug in
the guard cannot brick a session; this is a deliberate trade-off and is documented.

### 6.3 Plans, actions, quarantine, restore

- Scanners write findings (JSON) into the run folder. Each finding has a stable id.
- Claude shows the report; the user picks ids, tiers, or "all of tier 🟢".
- `pc-care plan approve <ids...>` writes the approved plan. Only ids from this run's findings
  can be approved.
- `pc-care act` executes the approved plan. Action types:
  - `quarantine`: move files/folders to `<same volume>/.pc-care-quarantine/<run-id>/`
    (same volume so the move is instant and does not need free space), with a manifest
    (original path, size, SHA-256 for files up to 100 MB, timestamps). Default for leftovers,
    old installers, build output, user-picked files.
  - `native-clean`: run the owning tool's own cleaner (`npm cache clean --force`,
    `pip cache purge`, `dotnet nuget locals all --clear`, `docker image prune`, `brew cleanup`,
    Windows `cleanmgr`/`Dism /StartComponentCleanup`, `journalctl --vacuum-time`). These are not
    reversible; the report marks them so. For 🟢 items they are the default. For 🟡 items that
    have no quarantine path (old Docker images, VM snapshots) they are offered, labelled
    "irreversible", and listed separately in the `act` prompt.
  - `empty-recycle-bin` / `empty-trash`: irreversible; asks separately.
  - `uninstall`: launch the program's registered uninstaller (or `brew`/package manager; never through `winget`).
  - `disable-autostart`: disable (not delete) a startup entry, scheduled task, service, login item,
    or launch agent, recording how to re-enable it.
  - `stop-process`: stop a process by PID after re-checking it is the same image path.
  - `quarantine-file` (security): move a suspicious executable to quarantine and strip execute
    permission / add `.quarantined` suffix.
- `pc-care restore <run-id> [ids]` puts quarantined items back and re-enables disabled entries.
- `pc-care quarantine list | purge --older-than 30d` shows and permanently empties quarantine;
  purge is always a separate, explicit user request.
- Every action is appended to `~/.pc-care/log.jsonl`.
- **Quarantine location.** Pick the first writable spot on the **same volume** as the item: the
  volume root (`D:\.pc-care-quarantine`), then `~/.pc-care/quarantine` if home is on that volume.
  If neither works (sealed macOS system volume, root-owned Linux mount), the item is not moved:
  the report offers "delete permanently" as a separately confirmed, irreversible action, or skip.
  *(Designer's call.)*

### 6.4 Privileges *(designer's call)*
Non-admin is the supported baseline. Scanners and actions that need admin/root (Prefetch, `Dism`,
Windows Update cleanup, some services/tasks, `/var/log` vacuum, `Program Files` leftovers) are
skipped and listed in the report under "Needs admin", each with what it would add. The user can
relaunch Claude Code elevated and rerun. The plugin never elevates itself.

### 6.5 Invocation *(designer's call)*
Installed as a Claude Code plugin only (no npm package). The skills call
`node "${CLAUDE_PLUGIN_ROOT}/bin/pc-care.js" <cmd> --session ${CLAUDE_SESSION_ID} …`; Claude Code
substitutes both variables in plugin skill text, and the same form in `allowed-tools` pre-approves
the read-only subcommands. *(Revised while planning: `CLAUDE_ENV_FILE` variables whose value holds
a path do not reach PowerShell commands on Windows.)* The guard recognises the CLI by its resolved
script path, not by the word `pc-care`.

## 7. `disk-cleanup` skill

### 7.1 Flow
1. Ask which drives/folders are in scope (default: system drive + any drive the user names).
   Start a run.
2. Run scanners (read-only). Show progress; large drives can take minutes.
3. Present the tiered report (below). Explain anything in 🟡/🟠 in one line each.
4. User picks. Approve plan. Act. Report two numbers, bytes really deleted plus the measured gain of tools:
   **"Freed now"** (native-clean, emptied bins, permanent deletes) and **"Held in quarantine"**.
5. Offer: "Empty this run's quarantine now, or keep it as a safety net?" (user's choice, A).
   Emptying is its own `act` with its own permission prompt.
6. Advice (section 7.4). End the run.

At the **start** of every run, quarantine batches older than 30 days are listed with their size
and offered for emptying. Nothing is ever emptied automatically and there is no background task.

### 7.2 Tiers
| Tier | Meaning | Examples |
|---|---|---|
| 🟢 Safe | Rebuilds itself; no user data | Temp, browser caches, package-manager caches, crash dumps, Windows Update cleanup, thumbnail cache |
| 🟡 Check first | Almost certainly unneeded, but someone might want it | Leftovers of uninstalled programs, installers in Downloads older than 90 days, build output in projects untouched for a year, old Docker images, old VM/emulator images |
| 🟠 Your call | Personal or possibly in use | Unused programs, large old personal files, duplicates |
| 🔴 Hands off | Shown for information only; never acted on | `hiberfil.sys`, pagefile, `WinSxS`, system restore points, with the safe *setting* that shrinks them (explained, not changed) |

Sorted by tier, then size descending. Items under 50 MB are rolled into a per-category total.
Suspicious items found while scanning (unsigned executable autostarting from AppData, etc.) get a
⚠ line pointing to `security-scan`; cleanup never acts on them itself.

Report sketch:
```
D:\ scan: 48.2 GB reclaimable

🟢 SAFE: rebuilds itself (21.4 GB)
   12.1 GB  npm / pip / NuGet caches
    6.0 GB  Windows Temp + browser caches
🟡 CHECK FIRST (18.9 GB)
    9.2 GB  Leftovers: C:\ProgramData\OldApp  (no installed program matches)
    7.1 GB  Old installers in Downloads (>90 days)
🟠 YOUR CALL (7.9 GB)
    5.4 GB  Unused program: Foo Studio (last run ~14 months ago, confidence: medium)
🔴 HANDS OFF
   hiberfil.sys 12 GB → how to turn hibernation off, if you want
⚠  ~\AppData\Roaming\x9svc.exe: unsigned, auto-starts → run security-scan
```

### 7.3 Detection
- **Unused programs.** Installed list from the uninstall registry keys + `winget list` (Windows),
  `/Applications` + `brew list` (macOS), `dpkg`/`rpm`/`flatpak`/`snap` (Linux). Last-used estimate,
  combined from: Windows Prefetch (`*.pf` timestamps), UserAssist, executable last-access time
  (only if NTFS last-access updates are enabled); macOS `kMDItemLastUsedDate`; Linux `.desktop`
  launch data and binary atime. Every estimate shows a confidence (high/medium/low) and its source.
  Programs never get a 🟢 tier.
- **Leftovers.** Folders under `ProgramData`, `AppData\{Local,Roaming}`, `Program Files*`
  (Windows), `~/Library/{Application Support,Caches,Preferences,Containers}` (macOS),
  `~/.config`, `~/.cache`, `~/.local/share` (Linux) whose name/vendor/bundle id matches no
  installed program. Matching is fuzzy; anything matched with low confidence goes to 🟠, not 🟡.
- **Caches** come from a data file of known cache locations per OS (`data/caches.json`),
  each entry with tier, owner, and native-clean command if any. Contributors extend this file.

### 7.4 Advice
Short and specific to the findings, for example: turn on Storage Sense / set its schedule; set an
npm/pip cache limit; move the Downloads folder clean-up to monthly; put large projects' build
output on a dev drive; uninstall rather than delete program folders; run `disk-cleanup` monthly.
A generic list is the fallback only.

## 8. `security-scan` skill

### 8.1 What it collects (read-only)
- **Processes**: image path, signer and signature status, parent, command line, start time, user.
- **Network**: listening ports and established connections with owning process.
- **Persistence**: Run/RunOnce keys, Startup folders, scheduled tasks, services, WMI event
  subscriptions (Windows); LaunchAgents/LaunchDaemons, login items, cron, configuration profiles
  (macOS); systemd units, cron, `~/.config/autostart`, shell rc files (Linux).
- **Recently installed** programs (last 30 days) and recently created executables in user-writable
  locations.
- **Browser extensions** (Chrome, Edge, Firefox, Brave): id, name, permissions.
- **Hosts file** entries that are not the defaults.
- **Built-in AV**: Defender status and quick scan (`MpCmdRun -Scan -ScanType 1`) on Windows,
  XProtect/Gatekeeper status on macOS, ClamAV if installed on Linux (offered, not installed silently).

### 8.2 How it judges
Heuristics, each finding citing which ones fired:
unsigned or invalid signature; runs from Temp/AppData/Downloads/`/tmp`; name imitating a
system binary (`svch0st.exe`, `explorer.exe` outside `C:\Windows`); autostarts and is unsigned;
listens on a port to the internet with no known owner; parent/child mismatch (e.g. Office
spawning PowerShell); recently installed and unrecognized by the user; AV detection.
Microsoft/Apple/distro-signed binaries in their expected locations are suppressed by default.

Severity: **Likely malicious** (AV detection, or several strong signals), **Suspicious** (one
strong or several weak), **Worth a look** (unusual but plausible). Each finding says, in plain words,
what it is, why it was flagged, and what an innocent explanation would look like.

### 8.3 Evidence bundle
For each finding the user marks "suspicious", `pc-care evidence <finding-id>` writes
`~/.pc-care/evidence/<date>-<name>/` containing: `report.md` (human summary), `evidence.json`
(path, SHA-256, size, signature details, timestamps, parent process, command line, network
connections, persistence entries, AV result), and a VirusTotal **hash lookup link**
(`https://www.virustotal.com/gui/file/<sha256>`, no upload). The file sample itself stays in
quarantine.

**Redaction**: user name, machine name, local IPs and user-profile paths are replaced with
placeholders in anything meant to be shared. The user can see the redacted text before using it.

### 8.4 Reporting help
- **Vendor submission**: a ready-to-paste draft for the Microsoft Security Intelligence file
  submission portal (Windows), or Apple / ClamAV equivalents, covering both "undetected malware" and
  "false positive" cases, plus step-by-step instructions to submit the quarantined sample. The skill
  looks up the current submission URL and requirements at run time (web search), since these change.
- **Community post**: Claude searches for existing threads about the same file name/hash/behaviour
  and, if relevant, drafts a post for an appropriate forum (for example Microsoft Community,
  BleepingComputer, MalwareTips, or a relevant subreddit), linking existing threads rather than
  duplicating them.
- The plugin never submits or posts. Before any web search that includes evidence, the skill
  states what will be searched (hash, file name) and asks; no personal data goes into a search.

## 9. Repo layout (based on `claude-credit-guard`)

```
claude-pc-care/
  .claude-plugin/{plugin.json, marketplace.json}
  hooks/hooks.json            # PreToolUse → node ${CLAUDE_PLUGIN_ROOT}/bin/pc-care.js hook
  bin/pc-care.js              # CLI entry: run, scan, plan, act, restore, quarantine, evidence, hook
  lib/                        # guard, runs, plan, actions, quarantine, redact, report
  lib/scan/{windows,macos,linux}/…  # collectors (Node, calling OS tools: PowerShell, mdls, ss, lsof…)
  data/{caches.json, protected-paths.json, sensitive-paths.json, heuristics.json}
  skills/disk-cleanup/SKILL.md (+ reference files)
  skills/security-scan/SKILL.md (+ reference files)
  test/                       # node --test; fixtures per OS
  docs/{how-it-works.md, safety.md, reference.md, contributing-data.md}
  README.md CHANGELOG.md LICENSE .github/(CI, templates, SECURITY.md, CONTRIBUTING.md)
```

## 10. Decisions made in this conversation

- Two skills, one plugin, shared guard (user picked option B).
- Security findings: report, explain, collect evidence, and help report to Microsoft Defender /
  vendor and community forums (user).
- Quarantine lifecycle, option A: 🟢 items freed immediately; 🟡/🟠 quarantined; end-of-run
  offer to empty; quarantine older than 30 days offered at the next run; no auto-purge (user).
  Rejected: B, auto-empty after N days (needs a background task, deletes without a final yes);
  C, permanently delete 🟡 (no undo for the middle tier).
- Separate folder, new **public** repo under the `trungjason` GitHub account (user).
- Develop through a written implementation plan (user). The plan includes creating the public
  repo under `trungjason`, pushing, and making the marketplace install work.

## 11. Calls made by the designer (correct any)

- Repo name `claude-pc-care`, plugin name `pc-care`, skills `disk-cleanup` and `security-scan`.
  Marketplace name `pc-care` (not `trungjason`, which `claude-credit-guard` already uses).
- Node ≥ 20 for all packaged code, same as `claude-credit-guard`; OS-native tools are called
  from Node. One language, one test runner, one CI matrix (Windows/macOS/Linux × Node 20/22/24).
  No npm dependencies.
- Removal is reversible by default (same-volume quarantine); irreversible actions are labeled and
  asked separately.
- Guard active only during a run.
- Windows first, and full. macOS and Linux ship in v1 marked **beta** in the README: caches,
  leftovers, installed programs, processes, ports, LaunchAgents/systemd/cron persistence and the AV
  check. Configuration profiles, login items, flatpak/snap last-use and browser extensions on
  those OSes are "if time allows". They are verified by CI runners actually running the read-only
  scanners plus fixture tests, not on real hardware.
- Duplicates: size match first, then hash only same-size files over 50 MB. Personal folders only
  when in scope.
- English only.

## 12. Left to the builder

- Exact command-matching rules in the guard and their test cases.
- Fuzzy matching for leftovers, and the confidence thresholds.
- Heuristic weights and severity thresholds, as long as Microsoft/Apple-signed system binaries
  in expected locations do not show up by default.
- Scanner performance strategy on large drives (depth limits, skipping `node_modules` inside
  scanned projects, time budget with partial results).
- Report formatting details, as long as the tier order and the "biggest first" rule hold.
- How the skills are tested: `node --test` for code; pressure/scenario tests for skill text
  following the writing-skills guidance.
- Switch `gh` to `trungjason` for repo creation and push.
