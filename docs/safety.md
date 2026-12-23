# Safety

pc-care is **not an antivirus**. It points at things worth checking. You and your antivirus decide.

## The guard

The guard checks shell commands (Bash and PowerShell) and Claude's file tools (Read, Write, Edit, NotebookEdit), and
only while a pc-care run is open in your Claude Code session (at most 12 hours). A few commands of pc-care itself are
checked always, open run or not: `act`, `restore`, `quarantine purge` and the antivirus scan.

**Blocked**

- The usual shell commands that delete, move, stop programs, uninstall, remove or switch off startup entries and
  services, or change the registry, the firewall or antivirus settings. The list is not complete: other commands follow
  Claude Code's normal permission rules. Examples: `rm`, `del`, `Remove-Item`, `mv`,
  `Clear-RecycleBin`, `reg delete`, `sc delete`, `Stop-Process`, `taskkill`, `kill`, `launchctl`,
  `systemctl stop`, `apt remove`, `brew uninstall`, `winget uninstall`, `netsh`, `Set-MpPreference`, `git clean`.
  Changes have to go through `pc-care act`.
- Writing into pc-care's own data folder, so a plan can only be made by `pc-care plan approve`.
- `pc-care act`, `restore` or `quarantine purge` on one line with another pc-care command or with code the guard cannot
  look into, or with variables in it or in the name of the program or script that is run. The prompt describes how things stand before the line runs, so each of them has to
  run on its own, written out in full. `plan approve` and `act` are therefore always two commands.

**You are asked first**

- `pc-care act`: the prompt lists what will happen, for the session named in the command.
- `pc-care restore` and `pc-care quarantine purge`: the prompt names the batch and its size.
- Any pc-care command that starts the antivirus scan (`--av-scan`).
- Code the guard cannot look into (such as `python -c`, `node -e`, encoded PowerShell), or a command it cannot read.
- Reading sensitive places with the Read tool or a common read command such as `cat` or `Get-Content`: SSH and cloud
  keys, `.env` files, browser passwords and cookies, keychains, password managers. Searches (such as `grep`) are not
  checked for this.
- Asking for administrator rights (`sudo`, `runas` and the like).

### What the guard is not

- It **fails open**: if the guard itself has an error, it makes no decision and Claude Code carries on with its
  normal permission rules. The error is written to `guard.log`. This is on purpose, so a bug cannot lock up
  your session.
- It catches mistakes and overreach. It is **not** a defence against a **determined** bypass, for example a
  script written on purpose to delete files.
- It reads the command, not the files a command runs, and only at the moment you are asked. A script on the same line as
  `pc-care act` (`./x.sh; ...`), or a plan that is changed while the prompt is open, is **not** caught.
- It does not check other tools, such as ones added by other plugins or servers.
- It needs Node on the `PATH`. Without Node it does not run, and Claude Code shows a hook error.

## Places pc-care protects

Even through `pc-care act`, these are refused: operating system folders, `/Library` and `~/Library`
(except their `Caches` and `Logs`), Program Files (except a program's own uninstaller, or a sure leftover you pick by
itself), the quarantine, and anything outside the run's scope. Files in your Documents, Pictures, Desktop, Videos and
Music are only taken when you pick that item by itself.

## Quarantine and undo

Quarantined items are moved to a `.pc-care-quarantine` folder at the top of the same drive (a hidden folder on Windows).
Only if that folder cannot be used, and your home folder is on the same drive, they go to `~/.pc-care/quarantine`.
`quarantine list` shows the place. They take up the same space **until it is emptied**, so quarantine frees
nothing before that. Nothing is emptied automatically; after 30 days you are reminded.

The easiest way is to ask Claude. The commands, run from the plugin folder
(`~/.claude/plugins/cache/pc-care/pc-care/<version>`):

```
node bin/pc-care.js quarantine list
node bin/pc-care.js restore <run-id>
node bin/pc-care.js restore <run-id> <finding-id>
node bin/pc-care.js quarantine purge --run <run-id>
node bin/pc-care.js quarantine purge --older-than 30d
```

- `restore` puts items back. If something new is now at the old place, the item comes back under a new name.
- What a security run took away comes back only when you name its finding id. Its file and its startup entries come
  back together.
- `quarantine purge` deletes for good, also what is marked "(from a security check)" in the list.
- On Linux, a file quarantined from a folder kept in memory (often `/tmp`) is lost at the next restart; the plan says so.
- Restore or empty the quarantine before you uninstall the plugin: the commands go with it, the files stay.

Right before it acts, pc-care looks again. Skipped as `changed`: a temporary file used since the scan, a duplicate edited
since the scan, and, when they would be deleted for good, a large file, an old installer or build output changed since
the scan. A duplicate is also left alone when the copy to keep is not the one of the scan any more (`kept-copy-changed`).

**These can't be undone:** deleting for good (much of the Safe tier, because it rebuilds itself), system clean-up
commands, Docker clean-ups (prunes), emptied bins, a stopped program (unsaved work is lost) and an uninstall.

## What the security scan asks of you

If files are being locked or renamed right now, a ransom note is showing, or someone else is controlling your
computer: disconnect from the network, don't switch off or pay, use another device and get professional help.
On a work computer, call your company's IT.

## Privacy

- pc-care **uploads nothing**. There is no telemetry, and no file or report is submitted for you.
- While it checks file signatures (in security scans, and for startup programs in disk scans), Windows itself may
  contact **certificate** authorities, as it does when programs start.
- What pc-care prints is part of your Claude Code conversation, so names and paths in a report reach Claude.
- Before a web search about a finding, the skill has Claude name the exact words and wait for your yes.
- Reports kept on your computer hold full paths. See [reference.md](reference.md#data-folder) for how to remove them.

## Platforms

Windows is the main target. macOS and Linux are **beta**: they are tested only by automated tests (CI), with
made-up data and a read-only scan.

Not yet run on a real system, only on stand-ins: switching off startup entries, stopping programs and uninstalling
(on any system, Windows included), and every action that changes something on a real Mac or Linux computer.
Uninstalling uses the program's registered uninstaller (on macOS the app goes to quarantine, or Homebrew is used).
Sometimes pc-care only gives you the command to run yourself.
