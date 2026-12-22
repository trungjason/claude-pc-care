# Tiers

| Tier | Meaning | Examples | How it is picked |
|---|---|---|---|
| 🟢 Safe (`safe`) | Rebuilds itself; no user data | Temporary files, browser caches, package-manager caches, crash dumps, thumbnail cache | `tier:safe` or ids |
| 🟡 Check first (`check`) | Almost certainly unneeded, but someone might want it | Leftovers of uninstalled programs, old installers in Downloads, build output of untouched projects, old Docker images | `tier:check` or ids; some only by id |
| 🟠 Your call (`yours`) | Personal or possibly in use | Unused programs, large old files, duplicates | `tier:yours` or ids; many only by id |
| 🔴 Hands off (`handsoff`) | Shown for information; never acted on | The items below | Cannot be approved |

"Unused" is an estimate. Give the confidence and its source with it.

## Hands-off items

Explain these; never run the commands yourself. They are settings the user may change.

### hiberfil.sys (hibernation file)

- Only if you never hibernate: powercfg /hibernate off (as administrator) removes it and frees the space; powercfg /hibernate on brings it back. Fast Startup needs it.
- Windows saves memory here for hibernation and Fast Startup. pc-care never changes it.

### pagefile.sys (virtual memory)

- Leave it to Windows: System Properties > Advanced > Performance Settings > Advanced > Virtual memory, keep "Automatically manage paging file size for all drives". Removing it can make programs crash.
- Windows uses it as extra memory when RAM runs short. pc-care never changes it.

### swapfile.sys (app swap file)

- Managed together with the page file by the same Virtual memory setting; Windows shrinks or removes it by itself when it is no longer needed.
- Used by Microsoft Store apps. pc-care never changes it.

### WinSxS (Windows component store)

- The safe way to shrink it is Windows Update cleanup (Dism /Online /Cleanup-Image /StartComponentCleanup) or Settings > System > Storage > Temporary files. Never delete files in it by hand.
- Holds system files and update history. Most of it is shared with Windows, so the folder size seen in Explorer overstates what it really uses. pc-care never changes it directly.

### System Restore points

- To limit it: System Properties > System Protection > Configure, then lower Max Usage. Deleting every restore point removes your way back from a bad update or driver.
- Restore points (shadow copies) let Windows undo system changes. pc-care never changes them.

### Local Time Machine snapshots

- macOS removes them by itself when it needs the space. To remove them now: tmutil deletelocalsnapshots <date> for each snapshot date, or turn off automatic Time Machine backups.
- Snapshots keep recent versions of your files on this disk between backups. macOS does not report how much space they use. pc-care never changes them.

### Swap file

- To shrink or remove it: sudo swapoff <file>, resize or delete the file, then update /etc/fstab. With too little swap, programs can be killed when RAM runs out.
- Swap holds memory pages when RAM is full, and the hibernation image. pc-care never changes it.

`Windows Update cleanup`, named under WinSxS, can also appear in the report as a 🟢 item (administrator only). Approving that item through pc-care is fine.
