Helper scripts for the scheduled Mobile Vulnerability Watch (analysis only; fetched data is parsed, never executed).
Run all with `python3 -I`. Work files go in a scratch dir, not the repo.

| Script | Source | Cursor in state.json |
|---|---|---|
| nvd_fetch.py START END OUT | NVD 2.0, lastModified window, mobile CPE/keyword filter | cursors.nvd_lastModified |
| ghsa_git.py WORKDIR CURSOR_TIME OUT [CURSOR_COMMIT] | GitHub reviewed advisories via git clone of github/advisory-database (the REST API is blocked here) | cursors.github_advisories_commit / _updated (set to output head / head_time) |
| osv_fetch.py ECO CURSOR OUT [--new-only] | OSV modified_id.csv delta for Android (use --new-only), Maven, npm, Pub, SwiftURL | cursors.osv_modified[ECO] (set to output newest) |
| aosp_refs.py REPO_ROOT OUT | Gitiles heads/tags snapshot of watchlist AOSP projects → state/aosp_refs/, diff vs previous | aosp.<project>.tracked |
| aosp_log.py STATE AOSP_OUT OUT | +log/<old>..<new> for tracked branches that moved (triage input) | — |
| android_bulletin.py PAGE.html | Parse saved ASB / release-notes page into CVE rows | cursors.android_bulletin_month, android_release_notes_seen |
| apple_release.py PAGE.html | Text dump of a saved Apple security release page | cursors.apple_last_seen_release |
| mobile_filter.py | Shared mobile relevance filter (package prefixes + text) used by osv_fetch and ghsa_git | — |

Not scripted yet: KEV, Gerrit, page downloads (done inline with curl). 2026+ bulletins live at
bulletin/YYYY/YYYY-MM-01 (flat bulletin/YYYY-MM-01 is 404); also check bulletin/android-NN-qprN release notes.
aosp_refs.py tracks android-latest-release, the newest androidNN-release, its -qprN-release branches, and the last 4 security-release branches. For tracked AOSP
branches whose SHA changed, fetch `+log/<old>..<new>?format=JSON` and triage.
