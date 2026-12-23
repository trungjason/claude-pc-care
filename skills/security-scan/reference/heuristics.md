# What the signs mean

A sign is something unusual, not proof. Most have an ordinary cause, and that cause belongs in what you tell the user.

## The three groups

| Group | In `report --json` | When |
|---|---|---|
| Likely malicious | `likely` | The antivirus recorded a detection, or two or more strong signs |
| Suspicious | `suspicious` | One strong sign, or two or more weak ones |
| Worth a look | `look` | One weak sign. Ordinary programs, most of the time |

Programs of the system with a valid signature, in the place where they belong, are not listed unless something happened to them.

## The signs

`report --json` lists them under `evidence.signals`.

| Sign | Weight | In plain words | Often harmless when |
|---|---|---|---|
| `av-detection` | strong | The antivirus recorded a threat for this file, or says one is still active | It was a false positive; the antivirus shows what it did with it |
| `av-test-file` | weak | The antivirus found the EICAR test file, which every antivirus reports on purpose | Always: it is a harmless test file for checking antivirus software |
| `invalid-signature` | strong | The file was changed after its maker signed it, or the certificate is blocked | The file is damaged or was patched by hand; reinstalling from the maker settles it |
| `lookalike-name` | strong | The name imitates a system program (`svch0st.exe`), or has its exact name in another folder | Another program just has a similar name |
| `autostart-unsigned` | strong | It starts by itself, and nobody signed it | A small or open-source tool that runs in the background |
| `hosts-redirect` | strong | The hosts file blocks a security site, or sends a well-known site elsewhere | An ad blocker, or a company or developer setup |
| `parent-mismatch` | strong | A document program or browser started a command shell | An add-in, a macro, or a helper of the company |
| `script-autostart-from-temp` | strong | A script in a temporary folder starts by itself | An installer or updater that has not finished |
| `encoded-or-download-command` | weak, strong at startup | The command is encoded, or downloads something and runs it | Device management, deployment tools, package managers |
| `unsigned` | weak | Nobody signed the file, so nothing says who made it | Open-source tools, small utilities, programs the user built |
| `untrusted-signature` | weak | Signed, but the system does not trust the certificate: it is expired or self-made | Old programs, tools signed by a developer or a company |
| `user-writable-location` | weak, strong for some unsigned startup programs | It runs from a folder any program can write to (AppData, Temp, Downloads, ProgramData) | It was installed for one user: Chrome, Teams, Discord, Zoom and VS Code do this. An unsigned startup program that is registered as installed this way is "Suspicious", not "Likely malicious", while nothing else is odd about it |
| `public-listener-unknown` | weak | Other computers may be able to connect to it, and no trusted signature says who made it | A development server or file sharing the user started; a firewall may block it |
| `recent-unrecognized` | weak | It arrived in the last 30 days, and nothing says who made it | The user installed or built it |
| `extension-broad-permissions` | weak | A browser extension can read many sites, or talk to programs on the PC | Ad blockers, password managers and developer tools need this |
| `shell-rc-download` | weak | A shell start-up file downloads or decodes something each time | The set-up line of a tool the user added |
| `path-mismatch` | weak | The running program and the file on disk have different names, so the file could not be checked | An unusual way to start a program |
| `unpackaged-in-temp` | weak | It belongs to no installed package and runs from a temporary folder (Linux) | Something built or unpacked there, or an AppImage, which runs from such a folder |
| `changed-after-start` | weak | The file changed while the program was running | An update that takes effect at the next start |

Developer tools that listen only on this computer (localhost) are not a sign and are not listed.

## Good questions to ask

- Do you know this program? Did you install or build something around that date?
- Is this a work computer? Then the company's IT may have put it there: ask them before changing it.
- Does the folder or publisher belong to something you use?

## What the scan does not see

Say this when the user takes a short report for an all-clear.

- It judges names, places, signatures and startup entries. It does not look inside files.
- Programs whose file cannot be read, often for lack of administrator rights, are counted, not judged.
- Obfuscated commands beyond the common forms are not recognised, and scripts reached in a roundabout way may be missed. Common ways around it: a download that is piped into Python or another interpreter, a file that is downloaded first and started afterwards, and a batch file that is running (`cmd /c x.bat`).
- A running interpreter or shell (Python, Node, bash, PowerShell and the like) that was given a script is counted as "given a command that was not judged"; what the script does is not known. Code typed straight into the command line of one is mostly not counted either.
- On Linux, a program that belongs to no package has nothing that says who made it. If it runs, listens or starts by itself and has no other sign, it is named in a note, not listed as a finding.
- A UDP service on a high port is not seen as open to the network.
- A program that hides from the system hides from pc-care too.
- macOS and Linux support is new and was tested with invented data only.
