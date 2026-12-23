# How it works

pc-care has three parts.

1. **Two skills** (`skills/disk-cleanup`, `skills/security-scan`): instructions that tell Claude which steps to follow.
2. **A command-line tool** (`bin/pc-care.js`): does the scanning and is the only part that changes things.
3. **A guard** (`hooks/hooks.json`): a check that runs before Claude uses a tool.

## One run, step by step

1. **Start.** A "run" is opened for your Claude Code session, with a scope (the drives or folders you named).
   A run lasts until it is ended, and at most 12 hours. The guard is active only while a run is open;
   `act`, `restore`, `quarantine purge` and the antivirus scan always ask.
2. **Scan.** The tool reads the computer and writes the findings into the run's folder. A scan changes nothing on
   your computer apart from pc-care's own files.
3. **Report.** Claude shows you the report.
4. **Approve.** What you pick is written into a plan.
5. **Act.** The tool carries out the plan and nothing else. Claude Code asks you first and lists the items.
6. **End.** The run is closed.

## What the disk scan looks at

Caches and temporary files, installed programs that look unused (about 180 days), folders left behind by
removed programs, installers in Downloads older than 90 days, build output of projects untouched for a year,
duplicate files over 50 MB, files over 1 GB untouched for a year, and Docker data.

A scan can leave things out, and the report says so:

- It has a time budget (900 seconds unless changed). Each check gets a share of the time that is
  left, so none uses it all up. When it runs out, some checks stay unfinished and are named. Queries to other
  programs can take the scan somewhat past the budget.
- Only what lies in the scope is measured.
- Without administrator rights some places in the scope cannot be measured or cleaned ("Needs admin").
- Folders and files that cannot be read are skipped.
- What could not be judged safely (for example a duplicate whose other copy can't be verified) is not offered.

## What the security scan looks at

The whole computer: startup entries, running programs, listening ports, browser extensions, the hosts file,
recently arrived files, file signatures, and what your antivirus has recorded. It can also start the antivirus
quick scan, only if you say yes (Microsoft Defender on Windows, ClamAV on Linux if installed, none on macOS).
Your antivirus may then act by its own settings.

It does not look inside files. Programs whose file cannot be read are counted, not judged. Disguised commands,
UDP services on high ports and programs that hide from the system can be missed.

## Evidence

For a security finding, `pc-care evidence` writes a folder with a private report, a redacted copy, a draft for an
antivirus maker and a draft forum post. Nothing is sent. Redaction cannot know every private word, so read a file
before you share it.
