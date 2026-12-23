# Evidence, submitting and asking

The user sends and posts. You prepare, explain and wait.

## The evidence folder

| File | For |
|---|---|
| `evidence.json`, `report.md` | The user alone: exact paths, names and addresses. `report.md` also says where the file is and how to pack it. |
| `report.redacted.md` | Sharing. Shown by the command. |
| `vendor-submission.md` | A draft for the antivirus maker. Only there when a program file is known. |
| `forum-post.md` | A draft for a forum. The text to post begins below "Text to post". |
| `virustotal.txt` | A lookup link. Only there when the hash is surely that of the file that was found. |

The first line of the output names the folder. It holds the user's name: tell the user where the folder is, but never put that line into a post or a search.

## What the lines of the output mean

| Line | Tell the user |
|---|---|
| `Check <file>, line N` | This line may hold part of a private name, or only look like it. Show that line and let them decide. Every one of these needs a look. |
| `Look through <file>` | An ordinary word in it is also a name of this PC. Probably chance; one look through the file is enough. |
| `Note: the scan was made ... ago` | The PC may have changed since. From a day on, offer a new scan. |
| `Note: the full name of the account is not known` | Nothing looked for their full name. They should. |
| `Note: the file name was changed ...` | A name of this PC was in it. Search by the hash, not by the name. If there is no hash, or it may be of another version, no search is possible: say so. |
| `Note: a detection name was changed ...` | A name of this PC was in it. The user compares it with the name their antivirus shows; do not search it. |
| `Note: no program file is known ...` | The finding is about a command, a line or an extension. There is no file to send, no hash and no draft for an antivirus maker. |
| `Note: no hash and so no VirusTotal link ...` | The reason follows. A search is possible by name only. If the file changed, offer a new scan. |
| `Note: ... is not certain that the hash is ...` | The hash may be of another version of the file. Do not search by it; a new scan gives a sure one, if the file is still in its place. |
| `... was not written` | It still held something private after redaction. Leave it out; do not rebuild it by hand. |

What redaction cannot find: private words pc-care does not know, such as a customer or project in a file, program or task name.

## Where the hash comes from

`sha256From` in `evidence.json`; the redacted report says it in words.

| Value | Meaning | Link and search by hash |
|---|---|---|
| `file` | The file has not changed since the scan | Yes |
| `quarantine-record` | Taken when the file was moved to quarantine; nothing changed it between the scan and the move, or after it was put back | Yes |
| `quarantined-copy` | Read from the copy in quarantine | Yes |
| `file-now` | The scan did not note enough to compare | No, may be another version |
| `file-touched` | The name, place or permissions changed since the scan | No, may be another version |
| `quarantined-copy-unsure`, `quarantine-record-unsure` | It cannot be told whether it is the file of the scan | No, may be another version |

No hash at all: the file changed since the scan, is gone, is too big (over 500 MB), or cannot be read. If it changed, offer a new scan and give no hash.

The quarantine records a hash for files up to 100 MB. A bigger one (100 to 500 MB) that was put back shows as `file-touched`, so it has no link until a new scan.

## Looking it up

- Before any search, name the exact words and wait for a yes, each time: the file name and the hash, nothing else.
- The VirusTotal link looks up a hash. The user opens it, not you. That tells VirusTotal the hash and sends no file. Uploading a file there shares it with others: do not suggest it.
- "Not found" means nobody has uploaded that file. It does not mean that it is harmless.
- A file name proves little, as anybody can use it. A match of the hash counts for more.

## Sending a file to an antivirus maker

Two cases, and the draft has a text for each: **A, undetected malware** (the user believes it is malicious and it was not stopped), and **B, false positive** (the antivirus reports something the user trusts).

1. Check the page. Pages and rules change: look up the maker's present submission page and what it asks for (name these words too and wait for a yes; they hold nothing about the user or the file), and compare it with the draft.
2. The user reads the draft and fills in the parts in [brackets].
3. The user packs the file as `report.md` says: a zip with the password `infected`, made with a tool that can set one. pc-care does not copy, pack or send it.
4. The user opens the page, uploads the zip and pastes the text.
5. Their antivirus may take the file away meanwhile. That means it knows it, and there is nothing left to send as undetected. The antivirus stays on.

| System | Page | Know before |
|---|---|---|
| Windows | https://www.microsoft.com/wdsi/filesubmission | Both cases, files up to 50 MB, may ask to sign in |
| Linux (ClamAV) | https://www.clamav.net/reports/malware for case A, https://www.clamav.net/reports/fp for case B | Asks for full name and mail address, and publishes names unless "Do not publish my name" is ticked; keeps files |
| macOS | https://support.apple.com/contact | No page for malware samples is known: ask Apple Support before sending a file |

## Asking on a forum

It helps when the antivirus finds nothing, the hash is unknown, and the user still wants to know. It is not needed when the antivirus already dealt with the file, or for a work computer: that is for the company's IT.

| Forum | For | Note |
|---|---|---|
| [MalwareTips](https://malwaretips.com/forums/windows-malware-removal-help-support.10/) | Windows, malware removal | Topics start at https://malwaretips.com/get-help/ with an account |
| [BleepingComputer](https://www.bleepingcomputer.com/forums/f/22/virus-trojan-spyware-and-malware-removal-help/) | Windows, malware removal | Check first that the page is still there and takes such questions |
| [Microsoft Q&A](https://learn.microsoft.com/en-us/answers/tags/824/windows-home/) | Windows, general help | |
| [MacRumors](https://forums.macrumors.com/) | macOS, general help | Check first that the page is still there and which section fits |
| [Ubuntu Community Hub](https://discourse.ubuntu.com/c/support-and-help/306) | Linux, general help | |

- Suggest one that fits the system, and search it for the file name or hash first (only after the user's yes to the exact words).
- The user reads the rules of the forum, posts, and answers in their own topic only.
- They give nobody remote access or a password.

**Never post:** `evidence.json`, `report.md`, a log nobody read first, account or computer names, full paths, addresses, or the file itself.
