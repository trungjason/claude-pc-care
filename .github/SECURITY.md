# Security policy

Please report security problems privately: on this repository, open the **Security** tab and choose
**Report a vulnerability** (GitHub private vulnerability reporting). Do not open a public issue.

Include the version (`node bin/pc-care.js --version`), your operating system and the steps to reproduce.
Remove names, computer names and private paths.

Useful reports include: a way to make pc-care change something the user did not approve, to reach a protected
place, or to leak private data into a file meant for sharing.

The guard is a safety net against mistakes and is not a defence against a determined bypass, and it fails open by
design (see [safety.md](../docs/safety.md)). Gaps in it are still welcome as reports.

Only the latest version gets fixes.
