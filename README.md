# StorageSentry v1.4 — Windows storage auditor
Offline, metadata-only audit; controlled permanent deletion limited to explicitly selected, native-verified cache files.

## Start
1. Exit any older version through its Exit button. Extract the whole v1.4 ZIP into a new normal local folder, not a protected or synced folder. Keep all files together. Do not run as Administrator.
2. Double-click START.cmd. Python 3.10+ is required. The offline bootstrap checks the release payload SHA-256, repairs missing/corrupted allowlisted app-owned files from those exact bytes, and saves changed originals under repair_backups. It runs the isolated Windows fixture test suite on every launch. If the payload or QA fails, startup stops. No cache cleaning occurs at startup.
3. After tests pass, the local browser UI opens. If not, copy the local session URL from the terminal into your browser. Keep the terminal open. RUN_TESTS.cmd is optional separate QA, not a prerequisite for START.cmd.

## Routine audit and cleanup
1. Click Scan safe caches. Wait until Ready. Measured = logical bytes of all scanned regular files. Policy matches = files matching the allowlisted root, extension, age, attributes, identity and link rules. Eligible = policy matches that also passed a non-deleting exclusive Windows handle check. A file's modification and creation/change timestamps are NOT proof of lack of activity. No file content is read.
2. Filter Matching cleanup candidates. Select only desired categories and click Preview selected cleanup. The preview does a fresh handle check and displays up to 200 attempted file entries per batch, exact paths and timestamps. All individual file checkboxes start unchecked. Review each; select individual files or explicitly select all displayed. Unchecked files cannot be deleted. Close relevant builds/installers/apps first.
3. If confident, type CLEAN SELECTED and click Clean selected files. The preview token expires in five minutes. Immediately before deletion, the backend checks exact snapshot identity, paths, attributes, link count, size and timestamps under an exclusive handle. Changed/locked/denied files are skipped. Accepted requests are logged. The receipt distinguishes confirmed deletion, changed files, access denial, protected/blocked files, recreation, unconfirmed removal, cancellation, and errors; native failure stage and Windows error code are displayed when available. This is permanent deletion, NOT Recycle Bin. Redownloading archives may be necessary later.
4. The Results panel appears after cleanup. If zero files were removed, the receipt explicitly says so. A rejected/expired preview keeps the error visible; close it, rescan/re-preview and select again. Never force or bypass safety. Compare confirmed logically removed bytes with actual net free-space change (other processes can change the latter). Rescan for remaining batches. A probe can only check present access/sharing conflicts; it cannot guarantee a file is never required by a future process.

## Deep audit: diagnosis, not automatic cleanup
1. Click Deep local-drive audit. Standard scans allowed fixed-drive metadata within a three-minute/two-million-entry per drive budget. Extended increases to 15 minutes/10 million entries. Optional removable drive and allocation measurement (slower). Ordinary hidden files in allowed areas are measured; protected/system attributes, private stores, links/junctions and offline placeholders are excluded. Partial results explicitly report limits and errors.
2. Expand drive and folder nodes (biggest children). Parent totals include children; never add overlapping parent+child totals. Inspect largest folders and file type totals to narrow down where space is occupied. Use Set as selected-folder inspection and run Scan safe caches again to drill deeper into that exact permitted folder. No discovery folder is directly eligible, even when large/old.
3. Use Windows Storage button for OS-managed temporary files. Do not manually delete Windows Installer, WinSxS, pagefile, virtual disks or unknown app folders. For clearly recognized personal media, independently verify backups before moving files. Never treat a large folder as junk solely based on size.
4. Use local Storage history to compare usage between scans. Growth is not causation. Export JSON is explicit; review paths before sharing. No remote upload or telemetry. Logs contain aggregate paths and results, not individual candidate filenames.

## Safety limitations
This is deterministic rules, not a trained AI. It does not infer unknown application dependencies or scan every confidential location. Root protection permanently excludes the user-designated folder. No cloud, admin escalation, task scheduler, forced access, force-closing apps or arbitrary cleanup. Known manual package-manager/browser actions are instructions only. The bootstrap repairs exact shipped source bytes, not novel logical defects; damaged bootstrap, launcher, bundle or unknown defects require a fresh verified release. Local same-user tampering is outside the trust boundary; checksum is not a vendor digital signature. App integrity checks do not certify all storage data. A native QA failure stops before app launch. Caution: fixtures create/delete only dummy files in a temporary test directory. 


## Git repository and release maintenance
This archive contains the full initialized Git repository including hidden .git directory. No remote is configured. v1.0–v1.3 tags are reconstructed from the exact original saved release ZIPs (not invented original Git commits); historical commit time is each verified Library publication timestamp, truncated to seconds, in Asia/Karachi. Actual changes for v1.4 are separate new commits. See RELEASE_HISTORY.md.

After extraction, use commands inside the StorageSentry folder:

    git log --all --date=iso-strict --decorate --oneline
    git tag --list
    git status
    git fsck --full

To push later, create an empty GitHub repo, then run:

    git remote add origin YOUR_REPOSITORY_URL
    git push -u origin main
    git push origin --tags

Nothing has been published by this release.

Developer workflow: after editing application source, run the unit tests, optional real-browser test, then py -3 -B build_release.py and py -3 -B build_release.py --check. Otherwise START.cmd will restore edited shipped files from the verified previous payload. Commit source and generated payload/checksum together; do not commit local QA stamps, logs, or repair backups. The bootstrap checksum checks internal consistency, not third-party signature or automatic bug repair.
