Helper scripts for the scheduled Mobile Vulnerability Watch (analysis only; fetched data is parsed, never executed).
Run all with `python3 -I`. Work files go in a scratch dir, not the repo.

| Script | Source | Cursor in state.json |
|---|---|---|
| nvd_fetch.py START END OUT | NVD 2.0, lastModified window, mobile CPE/keyword filter | cursors.nvd_lastModified |
| ghsa_git.py WORKDIR CURSOR_TIME OUT [CURSOR_COMMIT] | GitHub reviewed advisories via git clone of github/advisory-database (the REST API is blocked here) | cursors.github_advisories_commit / _updated (set to output head / head_time) |
| osv_fetch.py ECO CURSOR OUT [--new-only] | OSV modified_id.csv delta for Android (use --new-only), Maven, npm, Pub, SwiftURL | cursors.osv_modified[ECO] (set to output newest) |
| aosp_refs.py REPO_ROOT OUT | Gitiles heads/tags snapshot of watchlist AOSP projects → state/aosp_refs/, diff vs previous | aosp.<project>.tracked |
| mobile_filter.py | Shared mobile relevance filter (package prefixes + text) used by osv_fetch and ghsa_git | — |

Not scripted yet: Android bulletin, Apple releases, KEV, Gerrit (done inline with curl). For tracked AOSP
branches whose SHA changed, fetch `+log/<old>..<new>?format=JSON` and triage.

Added 2026-12-22:
| aosp_log.py STATE_JSON AOSP_REFS_JSON OUT | Gitiles +log old..new (name-status) for tracked branches whose SHA moved | aosp.<project>.tracked (update after triage) |
aosp_refs.py now also tracks the latest `android<N>-qpr<M>-release` branch (baseline on first sight, history not triaged).
Apple: parse support.apple.com/en-us/100100 table rows, then each advisory page (component / Impact / CVE blocks).
Android 17 QPR bulletins live at source.android.com/docs/security/bulletin/android-<N>-qpr<M>; NVD references them.
