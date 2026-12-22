# Advice by finding category

Pick the rows that match what was found, largest first, at most five. Keep only what fits the user's system.

| Category | Advice |
|---|---|
| temporary files | Windows: turn on Storage Sense (Settings > System > Storage) and set how often it runs. |
| system cache | Let the system clear its own caches: Settings > System > Storage > Temporary files on Windows. |
| browser cache | The cache refills as you browse. If it grows very large, lower it or clear it from the browser's own settings. |
| crash reports | Repeated crash dumps usually mean one program keeps crashing: update or reinstall it. |
| developer cache | Clear it after finishing with a toolchain or project; the tool downloads or rebuilds it when needed. |
| package cache | npm and pip have no size limit: clear them now and then (`npm cache clean --force`, `pip cache purge`), or move them to a bigger drive (`npm config set cache <folder>`, `PIP_CACHE_DIR`). |
| recycle bin | Windows: Storage Sense can empty files that have been in the Recycle Bin for a set number of days. |
| user cache | It comes back with use; clear it only when space is short. |
| programs | Uninstall programs you no longer use instead of deleting their folders. |
| leftovers | Uninstall through Settings or the program's uninstaller, not by deleting the folder, so less is left behind. |
| old installers | Review Downloads once a month; an installer can usually be downloaded again. |
| build output | Delete build output of parked projects; on Windows 11 a Dev Drive can hold large projects and their caches. |
| duplicates | Keep one copy and link or share it instead of saving it again. |
| large old files | Move what you want to keep but rarely open to another drive or a backup. |
| docker | Check `docker system df` now and then and remove images you no longer need. |
| system file | These are managed by the operating system; change the setting, never the file (see tiers.md). |

## If nothing matches

- Run `disk-cleanup` once a month.
- Windows: turn on Storage Sense.
- Review the Downloads folder once a month.
- Uninstall programs rather than deleting their folders.
