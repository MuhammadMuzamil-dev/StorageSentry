# Release history and reconstruction provenance

Original Git history was not recorded when v1.0–v1.3 were delivered. These commits reproduce the exact contents of the four saved ZIP releases. Dates are verified publication timestamps in Pakistan time, not claimed original source-edit timestamps. Fractional seconds truncated for Git. All source versions remain available through Git tags.

| Tag | Publication (PKT) | Release scope | SHA-256 of original ZIP |
|---|---|---|---|
| v1.0 | 2026-12-31 09:07:45 +05:00 | Initial bounded cache audit, controlled cleanup and local UI | 83b7054237d6cde328b56e9f6b4cfed8b36e70d5f613d0497824724fcf895798 |
| v1.1 | 2026-12-31 09:28:49 +05:00 | Eligibility explanations and Windows identity handling | 646e351081dc2d0da0433e00889292b1ffd6b9830cbc5946c35a6122385bc60f |
| v1.2 | 2026-12-31 09:52:50 +05:00 | Deep drive hierarchy, allocated bytes and growth history | 81fda3e51e33e1f9fe0f2bf9021bec651c4c96aeb0c0b2992b30a021eda623c3 |
| v1.3 | 2026-12-31 11:14:46 +05:00 | Native probe, exact per-file preview, startup tests and controlled repair | f113a572825a2d5211d5fbbfc77a5086fed3e56336c4f322ced17a19948f021f |

## v1.4 current release

Actual incremental commits record the native cleanup ABI fix, outcome reporting, safety regression, UI improvements, real-browser fixture harness and packaging. No fabricated intermediate historical commits. See git log --all --date=iso-strict --decorate for timestamps, IDs and descriptions.
