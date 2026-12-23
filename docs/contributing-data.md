# Adding caches and signs

Much of what pc-care knows is plain data in `data/`. Use made-up paths and names in examples and tests.

## A cache (`data/caches.json`)

```json
{
  "id": "example-cache",
  "platforms": ["linux"],
  "category": "developer cache",
  "title": "Example tool cache",
  "tier": "safe",
  "paths": ["~/.cache/example"],
  "reason": "The tool downloads these again when it needs them."
}
```

- `id`: lowercase letters, digits and dashes, not used before.
- `platforms`: from `win32`, `darwin`, `linux`.
- `tier`: `safe` or `check`. Use `safe` only when it rebuilds itself and holds no personal data.
- `paths`: a list, or an object of lists by platform. They may start with `~`, `%TEMP%` and similar. Never a whole
  home folder, `..` or a browser profile: browser entries list cache folders only.
- Optional: `contents: true` (remove what is inside, not the folder), `minAgeHours`, `needsAdmin: true`, `note`.
- At most one of `nativeClean` (the tool's own clean command, `reversible: false`), `emptyBin`, or `infoOnly`
  (tell the user how, do nothing). Entries without paths need a `location`.

The test that guards this is `test/scan-caches.test.js`: every entry must pass `validateEntry`
(in `lib/scan/disk/caches.js`), and it has checks for admin and browser entries.

```
node --test test/scan-caches.test.js
```

## A security sign (`data/heuristics.json`)

Lists such as `lookalikes`, `vendors`, `tempDirs`, `installDirs` or `broadPermissions` can be extended with data only.

A new sign needs all of this:

1. An entry under `signals` with `id`, `weight` (`strong` or `weak`), `reason` and `innocent` (when it would be
   harmless). Do not write a verdict such as "malware" or "infected".
2. Code in `lib/scan/security/heuristics.js` that raises it.
3. A row in `skills/security-scan/reference/heuristics.md` with the same weight.
4. Tests in `test/heuristics.test.js`, including a harmless case that must not be flagged.

```
node --test test/heuristics.test.js test/skills.test.js
```

Before you open a pull request, run `node --test`. It includes a check that no personal paths or names are in the files.
