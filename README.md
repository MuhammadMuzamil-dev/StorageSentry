# StorageSentry v1.2 — Local Windows Storage Auditor
31 December 2026 | Windows 10/11 | Python 3.10+ | No dependencies

## Start here (Roman Urdu)

1. V1.1 ko **Exit** se close karo. Is ZIP ko nayi, non-private folder mein fully extract karo.
2. **RUN_TESTS.cmd** double-click karo, **Y** select karo. Normal user ke taur par run karo,
   Administrator nahi. Fixture tests dummy temporary files use karte hain; actual cache
   folders read/delete nahi karte. Windows-native volume, allocation and deletion checks
   passed hon to QA marker banta hai. Agar FAIL aaye to output share karo; gate bypass mat karo.
3. **START.cmd** double-click karo. Browser local session kholega. CMD window open rakho.
4. **Scan safe caches**: fast known-cache audit. Measured size, allowed candidates, detailed
   rejection reasons, manual actions and exact directory addresses show hongi.
5. **Deep audit options** expand karo. Standard first run: 3-minute/2-million-entry target
   budget per drive. Extended: 15-minute/10-million-entry target per drive.
   D: ya USB/external removable drive inspect karna ho to **Include removable local drives**
   check karo. Network and optical drives always excluded.
6. **Deep local-drive audit** click karo. Ordinary hidden files/folders included in allowed
   scope. Scan strictly read-only. Per-drive completed hierarchy shows up during scan.
   Largest folders at any depth and file-category totals help diagnose large storage consumers.
   For actual allocation of measured files, turn **Measure allocated bytes (slower)** on
   before a fresh deep scan. Standard logical scan is the fast default.
7. **Deep storage hierarchy** expand karo. Top eight children per displayed level (three
   levels) plus top fifty folders at any scanned depth shown, but every traversed entry
   contributes to totals. To inspect deeper, use a folder's selection button (fills optional
   selected-folder text field); then click Scan safe caches or Deep local-drive audit and
   accept the read-only confirmation. Selected paths stay read-only.
8. **Matching cleanup candidates** filter shows policy matches even while QA locked.
   All checkboxes unchecked by default. When gate unlocked, check only desired AUTO rows.
   Preview the selected folder/count/bytes, close relevant apps/builds and type **CLEAN SELECTED**
   only if you actually want permanent file deletion. Do not force cleanup if no candidates.
9. Manual rows: copy the displayed supported command/settings address. Read instructions first;
   browser cleanup requires the correct browser profile and selecting only cached images/files;
   Windows Storage settings can be opened from the app. Manual commands are not executed by
   StorageSentry. Read-only (INFO) and discovery rows are never cleanup-eligible.
10. Review result; rescan after cleanup. History shows net drive and comparable cache changes
    between last two audit snapshots. Export JSON only if needed; review private folder names
    before sharing. Use Exit to stop local server.

## What changed from v1.1

Important Windows bug: Python's Windows DirEntry.stat() intentionally returns zero for
st_ino, st_dev and st_nlink. V1.1 used these fields directly to classify candidates, so it
rejected ordinary files as unknown identity. V1.2 checks cheap age/extension/attribute
conditions first, then calls os.stat(path, follow_symlinks=False) on plausible Windows
candidates. It verifies real identity, exactly one link, regular file, stable size and
timestamps. Missing identities, hard links, recent files, protected attributes, changed
metadata, wrong extensions and read-only files still fail closed. A valid match is not a
guarantee of unlocked file or actual reclaimable bytes. At deletion, existing exclusive
native handle, final-path and snapshot validation remain mandatory. No fabricated candidates.

Added Electron Builder old archive rule and npm diagnostic-log advisory. Broad auto-cleanup
of browser data, package-manager stores, installed software, personal data, Windows system
directories, other discovered files or arbitrary paths is deliberately not supported.

## Scan scope, time, privacy and accounting

* Quick cache rules: per-rule 60-second/250,000-entry safety budget; incomplete category
  withholds its entire cleanup manifest. Curated Chrome/Edge cache paths, npm/npx/pip/uv,
  Electron/Electron Builder, VS Code cache/VSIX, user temp, Windows Temp/Update, DirectX,
  Yarn/pnpm/Playwright/Puppeteer/Gradle/NuGet and npm logs. Only allowlisted AUTO rows can
  become cleanup candidates. Type/age rules remain narrow (.tmp/.temp older than seven days,
  Electron ZIP/7z and VSIX older than one day).
* Local drive overview uses Windows logical drive enumeration and OS free/used/total.
  Fixed volumes default, removable volumes opt-in. Volume GUID deduplication if available.
  Unmounted volumes, optical, network, inaccessible/no-media and unsupported volumes not
  silently treated as zero-size storage. No elevation, volume raw reads, or NTFS journal.
* Deep scanner traverses allowed directories recursively to depth 96, includes ordinary
  hidden entries, checks cancellation and time/entry budgets, uses streaming scandir,
  bounded top children and largest-folder heap. Counts top-level files too.
  Limits are operational targets; a blocked filesystem I/O call can delay cancellation.
  Errors, exclusions, partial coverage and depth limits are shown. All deep results read-only.
* Private/system boundaries: do not traverse whole user profiles, personal Desktop/Documents/
  Downloads, ProgramData, registry/security stores, recovery/system-volume data, credentials,
  named confidential folders, backups, cloud placeholders, reparse points, system-marked
  entries, etc. Program Files normal metadata is allowed, with inner exclusions. Known
  cache roots and explicit Windows component store/installer-cache size hints are separate.
  Known pagefile/hiberfil/swapfile and Docker virtual-disk paths receive metadata only.
  No file contents, document text, credential material, browser cookies, history, personal
  chats, cloud contents or databases are opened. The named My CV & GD safeguard remains
  non-overridable. Unknown private folder names cannot be reliably inferred; enter explicit
  exclusions before deep scanning. Optional custom inspection is only for a specific
  non-sensitive path, never the entire volume/profile, other profile, AppData or protected area.
* Logical size sums file lengths by path (can double count hard links). OS volume totals
  report used/free space at measurement time. Optional Windows allocated-size measurement
  opens a read-attributes-only handle, shares read/write/delete and does not follow final
  reparse links. FILE_STANDARD_INFO returns measured allocation; observed repeated
  hard-link identities are deduplicated (allocated attribution goes to first observed path).
  Unavailable files are counted separately. Sparse/compressed files, alternate streams,
  filesystem metadata, directories, excluded data, shadow copies, quotas and live changes
  mean that measured totals are not a full physical-volume reconciliation or exact freeable
  bytes. Managed-area figures and nested folders overlap in some logical accounting; do not
  add parent/child totals or add managed areas to OS used space.
* All scanning is metadata-only, no automatic background work, no automatic/recursive
  deletion. The manual Windows Storage UI does not execute changes automatically.
* Local logs remain under %USERPROFILE%\AppData\Local\StorageSentry\logs. Cache folder
  addresses, aggregates, timestamps and outcomes are recorded; V1.2 deep history stores
  aggregate drive summaries only, no hierarchy folder names or individual file names.
  The explicit export contains local folder paths and should be reviewed before sharing.
  History is capped and has no telemetry. Local session URL is private; don't share it.
* The native cleanup QA marker is tied to the exact code fingerprint. Never reuse a
  marker from a different version. Cleanup is permanent, not an undoable transaction.
  Some selected files may be removed before cancellation. No zero-risk guarantee or
  guarantee of nonzero cleanup candidates is possible.

## Architecture

START.cmd -> Python loopback server -> vanilla HTML/CSS/JS -> curated cache rules and
privacy-scoped deep traversal -> immutable cache candidate manifests -> user selection
and one-use preview token -> exact typed confirmation -> native exclusive-handle checks
-> selected file deletion only -> aggregate log + new scan. Deep records cannot enter
cleanup manifest. Native Windows operations are local and no network requests are made.
No external pip/npm packages needed.

## Verification

Linux isolated fixture test suite: 31 cases, 26 passed, 5 Windows-native checks skipped.
JavaScript syntax and mock DOM/API test passed (selection, confirmation, reason labels,
tree drill-down, QA lock). Performance report covers an isolated 20,000-file synthetic
tree; not a claim about speed on your Windows machine. Chromium executable unavailable
on build host; real-browser and actual Windows acceptance remain pending. Run RUN_TESTS.cmd
on your Windows PC. The gate stays locked on any failed mandatory check. See QA_REPORT.txt
and PERFORMANCE_REPORT.txt. No personal files or real user cache were deleted/test-cleaned.

## Official implementation references

- Python Windows DirEntry.stat identity fields: https://docs.python.org/3/library/os.html#os.DirEntry.stat
- Windows FILE_STANDARD_INFO allocation: https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-file_standard_info
- Windows GetDriveTypeW: https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getdrivetypew
- Windows volume information: https://learn.microsoft.com/en-us/windows/win32/fileio/obtaining-volume-information

Source: core.py (policy/cache cleanup), deep_audit.py (hierarchy/allocation),
app.py (local API/history), index.html/style.css/ui.js (UI), test_core.py/test_deep.py/
test_ui.js (isolated QA), validate_windows.py and RUN_TESTS.cmd (native gate), START.cmd.
