# StorageSentry — Local Windows Storage Auditor & Cleaner
Version 1.1 • 31 December 2026 • Windows 10/11 target

A small, source-readable, on-demand tool designed for Muzamil's low-space Windows PC.
It is intentionally conservative: **audit first, verify, select, preview, confirm, clean, rescan**.
No third-party Python package, installation, scheduled task, cloud service, telemetry, AI model,
credential access, or administrator rights are required.

## V1.1 eligibility diagnostic update

V1.0's deletion rules and Windows test gate are unchanged. Each measured AUTO file now has one
primary classification (links/unknown identity, timestamp, extension, read-only attribute, or
candidate). Counts are aggregate only; skipped entries are separate. Partial coverage withholds
all matching candidates. A match is not proof of free disk recovery or absence of a lock; the
deletion-time native verification still applies. Manual/vendor actions remain manual; INFO and
deep discovery are always read-only. The UI shows why each checkbox is disabled and refreshes
local history automatically on a completed scan/cleanup. Re-run RUN_TESTS.cmd in the new
extracted folder: the file fingerprint invalidates previous QA stamps. No actual cleanup
occurs during tests (only isolated dummy fixtures).

## Quick start (Roman Urdu)

1. ZIP ko ek nayi folder mein fully extract karo. Existing projects ya protected folder mein
   extract na karo. C drive critically low ho to available local drive/folder use karo.
2. Python 3.10+ chahiye. Tumhare PC par Python already installed tha (pip command ka output
   verify hua tha). Python version confirm karna ho to CMD mein `py -3 --version`.
3. **RUN_TESTS.cmd** double-click karo (normal user, NOT Administrator). Y press karne ke baad
   isolated temporary fixtures create/test/delete hongi. Actual PC caches scan ya delete nahi hongi.
   Windows-native tests pass hone par `windows_qa_pass.json` marker create hota hai.
4. **START.cmd** double-click karo. Default browser local page open karega. Agar nahi, CMD mein
   shown local session URL copy/paste karo. CMD window open rehne do.
5. **Scan safe caches** press karo. Ye read-only hai. Har location ka exact folder path, logical
   size, count, eligible size, status, and recommended action show hoga.
6. Optional **Deep read-only discovery** press karo for additional non-protected top-level
   directories on fixed drives. Explicit non-sensitive folders bhi type kar sakte ho (maximum 5).
   Optional privacy exclusions mein exact absolute paths enter karo, one per line.
7. Open folder buttons se exact folders khud verify karo. Eligible category checkboxes by default
   unchecked hain. Select sirf desired categories.
8. **Preview selected cleanup** → exact folder/count/estimated logical bytes verify karo.
   Active installers/builds/VS Code close karo if relevant. `CLEAN SELECTED` type karo aur confirm.
9. Result mein confirmed removals, logical bytes, changed/blocked/locked/skipped files and actual
   drive free-space delta show hoga. **Scan safe caches** again for a fresh snapshot.
10. **Export JSON report** se current session ka report save kar sakte ho. **Refresh history**
    shows local snapshots (audit + cleanup). Use **Exit** to stop the local server.

If the QA gate is locked, the audit and reports still work. Do not bypass the gate. If tests
fail, send the output to the assistant (review it for privacy first). The native deletion gate
requires the code fingerprint to match the version tested. Re-run tests after editing source.

## Design

```
START.cmd
   -> Python local server (127.0.0.1, randomized port)
      -> HTML / CSS / JavaScript UI
      -> read-only Windows drive metrics + CIM memory/pagefile
      -> curated fixed-path cache registry + optional bounded discovery
      -> in-memory immutable eligible-file manifest
      -> selected rows only -> short-lived one-use preview token
      -> typed confirmation -> revalidate identity, path, file age and size
      -> Windows exclusive-handle deletion -> aggregate outcome -> local history
```

### Exact scope

| Scope | Policy |
|---|---|
| Fixed local drives | Native drive detection; capacity/free space for all detected fixed volumes. GUID deduplication when available. No network or removable scan. |
| Fast curated cache audit | npm, npx, pip, uv, Electron, VS Code cache/VSIX, old user temp, Windows Temp and Update downloads, DirectX, Yarn, pnpm, Playwright, Puppeteer, Gradle, NuGet, Chrome/Edge known cache subfolders (existing Default/Profile N only). |
| Auto-eligible | Old Electron ZIP/7z downloaded archives; old VS Code .vsix cached installer files; .tmp/.temp files in standard user temp older than 7 days. Each category is file-extension and age limited. No directory deletion. |
| Manual / advisory | Browser cache via browser settings, npm/pip/uv/Yarn/pnpm via vendor-supported tools, Windows-managed caches via Windows Storage. Their internals are not directly erased. |
| Info only | npx executables, developer/browser automation binaries and other cached state that may be required by current work. |
| Deep discovery | Metadata-only, top-level aggregated folders on local fixed drives outside protected system/user roots. No directory or file contents opened; top-level paths displayed locally. Budgeted, never cleanup-eligible. |
| Explicit custom folders | User-selected absolute non-sensitive folder paths on fixed drives. Whole drive, whole user profiles, protected trees, other profiles and AppData blocked; only specific child folders of own Desktop/Documents/Downloads may be opted in. No automatic cleanup. |
| Windows Storage | Opens official Windows Settings UI. It does not change Storage Sense settings or launch a cleanup automatically. |

Default scan uses metadata only; discovery may name folder addresses, never individual
files. It is not an unrestricted disk forensic scan. Private folders are excluded deliberately.
System space, inaccessible/hidden/reparse trees, filesystem metadata, hardlinks and excluded
data mean that folder totals do NOT reconcile exactly with total drive consumption.
All sizes in the UI are binary (GiB/MiB), not physical allocation measurements.

## Protection and privacy

- Always block the user's "My CV & GD" path component, case-insensitively. The standard
  whole Desktop/Documents/Downloads/Users/OneDrive/system/credential trees are not traversed
  by deep discovery. Only an explicit specific child folder of own Desktop/Documents/Downloads
  can be inspected under the custom policy; the named protected folder remains blocked.
- Explicit per-scan exclusions are available. Unknown confidential folder names are not
  automatically recognizable; exclude them before choosing Deep discovery.
- No file contents, credentials, browser cookies/history/passwords, service-worker storage,
  cloud or application databases are read. The browser profile directory is enumerated only
  to identify Default/Profile N names and scan exact cache folders.
- No admin elevation, security disabling, process termination, registry modification, Windows
  updates cleanup automation, pagefile/hiberfile deletion or system file deletion.
- No scan deletion, no select-all default, no automatic cleanup/background schedule.
- Auto cleanup is restricted to **allowlisted exact paths**, extension, minimum age,
  single-link regular files, and immutable scan-time file records. Partial scans are blocked.
- Reparse/junction/symlink paths and hard-linked files are excluded. Changed, newly added,
  accessible-but-locked, read-only or denied files are skipped. Windows native cleanup obtains
  an exclusive file handle, checks the final path and file identity, and marks that handle
  for deletion. It never force-closes another program or broad-deletes directories.
- UI uses a randomized local session token and same-origin/Host validation. No CORS,
  no externally accessible server, no external assets, no external requests by app backend.
  Do not share the session URL; shut down the tool after use. Other local software running
  with the same permissions is outside the threat model.
- Cleanup is permanent and is not an undoable transaction. A cancelled cleanup may have
  already removed selected files. Even with fail-closed checks, software cannot guarantee
  zero possible errors, and an unsupported filesystem can cause conservative skips.
- Local logs are written only to:
  `%USERPROFILE%\AppData\Local\StorageSentry\logs\YYYY-MM-DD.jsonl`
  They contain timestamps, aggregate sizes, exact audited folder paths, statuses and outcomes;
  no individual file names or file contents. Logs are local and not automatically removed.
  A single day's log stops accepting entries after approximately 5 MB; a warning is shown.
  Reports are manually exported using the browser.

## Performance, coverage, and diagnosing growth

- Safe known-path scans use Python's `os.scandir` metadata iteration with a 60-second and
  250,000-entry budget per rule; a category with incomplete coverage is not eligible.
- Deep read-only discovery: total 180-second budget; up to 100,000 entries per root and
  depth limit 64. Work can be cancelled; Windows filesystem I/O can delay cancellation.
  Explicit custom targets share the discovery budget; for priority, enter them and use
  **Scan safe caches** (no root discovery).
- Audit and cleanup snapshots record drive free space, resource usage and category sizes
  with timestamps. Use repeated scans (e.g. morning/evening) to diagnose actual growth,
  not just one-time file sizes. No background monitor is installed.
- Actual free-space delta can differ from logical selected bytes (compression, filesystem
  allocation, other processes). Audit growth is evidence for diagnosis, not attribution
  to one process. Windows Storage is available for protected system usage categories.

## Known limitations & acceptance

The included Linux fixture suite passed 16 backend/API/policy tests, with 3 native Windows
checks skipped (execution host is Linux). UI mock-DOM/API event wiring and JS syntax passed.
A real Chromium visual/end-to-end run could not start in the supplied environment because
the browser executable was missing. No claim of verified Windows-native cleanup is made.
The explicit Windows QA gate is mandatory before cleanup, and if it fails audit-only mode
remains usable. The three native checks run against dummy temp files/volume information.
Depending on endpoint protection, sharing modes, filesystem semantics or permissions, some
cache files may be skipped. This is intentional. No risk-free guarantee is possible.

## Official design references

- Windows drive enumeration:
  https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getlogicaldrives
- Windows free space:
  https://learn.microsoft.com/en-us/windows/desktop/api/fileapi/nf-fileapi-getdiskfreespaceexw
- Windows Storage Sense:
  https://support.microsoft.com/en-us/windows/experience/storage-filemanagement/manage-drive-space-with-storage-sense
- Python uv supported cache operations:
  https://docs.astral.sh/uv/concepts/cache/
- npm supported cache operations:
  https://docs.npmjs.com/cli/v11/commands/npm-cache/

## Source files

- `core.py`: cache policies, audited path traversal, manifests, Windows APIs, cleanup, logs.
- `app.py`: loopback HTTP server and authenticated local UI endpoints.
- `index.html`, `style.css`, `ui.js`: basic UI; no npm or frontend build needed.
- `START.cmd`: launcher.
- `RUN_TESTS.cmd`, `validate_windows.py`, `test_core.py`: explicit isolated QA and safety gate.
- `test_ui.js`: optional Node.js mock DOM/interaction test, not needed to run the app.
- `QA_REPORT.txt`: actual build-time test results.
