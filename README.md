<p align="center"><img src="assets/logo.svg" alt="pc-care logo" width="96" height="96"></p>

# pc-care

A Claude Code plugin that helps you free disk space and look for signs of trouble on your computer.
It shows you what it found, you choose, and most things it moves can be put back.

| Skill | What it does |
|---|---|
| `disk-cleanup` | Finds caches, temporary files, leftovers, old installers, duplicates, large old files and unused programs |
| `security-scan` | Looks for signs of malware: startup entries, running programs, open ports, browser extensions, the hosts file, new files |

While either one is at work, a **guard** watches what Claude runs, and blocks or asks before risky commands.

pc-care is **not an antivirus**. It never tells you that a computer is "clean" or "infected". Keep your antivirus on.

## What it never does

- It never changes anything on its own. You pick, then Claude Code asks you for permission.
- It never uploads your files or sends reports anywhere.
- It never makes itself administrator.
- It never deletes quarantined files by itself. They stay until you say so.
- It does no registry "cleaning", driver updates, "PC optimizer" tweaks or defragmenting.

One thing to know: pc-care itself sends nothing, but what it prints (file names, folder paths, program names)
is part of your Claude Code conversation, like anything else Claude reads.
More in [docs/safety.md](docs/safety.md).

## Requirements

- [Node.js](https://nodejs.org) 20 or newer, on your `PATH`. Without it the guard does not run, and Claude Code shows
  a hook error.
- Claude Code 2.1.139 or newer; tested with 2.1.357. In an older version the guard may not work.

## Install

Inside Claude Code:

```
/plugin marketplace add trungjason/claude-pc-care
/plugin install pc-care@pc-care
```

## Use it

Just ask, in your own words:

- "Clean up my D drive"
- "My C: drive is full, what can I remove?"
- "Check my PC for anything suspicious"
- "What is this program that starts when I log in?"

Claude scans (this can take several minutes), shows you a report and waits for your answer.

## The cleanup tiers

| Tier | Meaning | Examples |
|---|---|---|
| 🟢 Safe | Rebuilds itself, no personal data | Temporary files, browser and package caches, crash dumps |
| 🟡 Check first | Almost surely unneeded, but someone might want it | Leftovers, old installers, output of old projects |
| 🟠 Your call | Personal, or maybe still in use | Unused programs, large old files, duplicates |
| 🔴 Hands off | Shown so you know; never touched | Page file, hibernation file, system restore points |

The security report uses three groups instead: **Likely malicious**, **Suspicious** and **Worth a look**.
These are signs to check, not proof.

## Undo

Files moved to **quarantine** stay on the same drive and can be put back. They free no space until you empty it.
Some actions can't be undone: deleting for good (used for many caches), system clean-up commands,
Docker clean-ups, emptying a bin, stopping a program and uninstalling. The report and the permission prompt say which.

Ask Claude to "put it back", or see [docs/safety.md](docs/safety.md) for the commands.

**Before you uninstall the plugin**, put back or empty what is in quarantine. Uninstalling leaves those files where
they are, but takes away the commands that restore them.

## Which systems

| System | Status |
|---|---|
| Windows | Full support |
| macOS | **beta**: tested only by automated tests (CI) |
| Linux | **beta**: tested only by automated tests (CI) |

The security actions (switching off a startup entry, stopping a program, moving a file, uninstalling)
are new and have only been tested on simulated systems, on Windows too.

## Read more

- [How it works](docs/how-it-works.md)
- [Safety, the guard and undo](docs/safety.md)
- [Command reference](docs/reference.md)
- [Adding caches and signs](docs/contributing-data.md)

Want to help? See [CONTRIBUTING](.github/CONTRIBUTING.md). Found a security problem? See [SECURITY](.github/SECURITY.md).

## License

[MIT](LICENSE)
