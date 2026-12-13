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
| android_bulletin.py BULLETIN_HTML OUT | Parse a downloaded ASB or Android release-notes page (2026+: /bulletin/YYYY/YYYY-MM-01, /bulletin/android-17-qpr2) into CVE rows + commit links | cursors.android_bulletin_month, android_release_notes_seen |
| aosp_log.py OLD_STATE NEW_AOSP_JSON BULLETIN_JSON[,..] OUT | New commits on tracked branches whose SHA changed, with files + Bug: ids, pre-matched to bulletin CVEs | (uses aosp.<project>.tracked) |

Notes: aosp_refs.py also tracks `android<N>-qpr<M>-release` heads for the newest N (added 2026-12-14).
KEV, Apple and Gerrit are still done inline with curl. The ghsa_git.py blob fetch is sequential (~1s/file); 600 files ≈ 10 min.
