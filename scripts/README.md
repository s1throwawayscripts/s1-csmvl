Helper scripts for the scheduled Mobile Vulnerability Watch (analysis only; fetched data is parsed, never executed).
Run all with `python3 -I`. Work files go in a scratch dir, not the repo.

| Script | Source | Cursor in state.json |
|---|---|---|
| nvd_fetch.py START END OUT | NVD 2.0, lastModified window, mobile CPE/keyword filter | cursors.nvd_lastModified |
| ghsa_git.py WORKDIR CURSOR_TIME OUT [CURSOR_COMMIT] | GitHub reviewed advisories via git clone of github/advisory-database (the REST API is blocked here) | cursors.github_advisories_commit / _updated (set to output head / head_time) |
| osv_fetch.py ECO CURSOR OUT [--new-only] | OSV modified_id.csv delta for Android (use --new-only), Maven, npm, Pub, SwiftURL | cursors.osv_modified[ECO] (set to output newest) |
| aosp_refs.py REPO_ROOT OUT | Gitiles heads/tags snapshot of watchlist AOSP projects → state/aosp_refs/, diff vs previous | aosp.<project>.tracked |
| aosp_log.py REPO_ROOT AOSP_REFS_JSON OUT | Gitiles +log/<old>..<new> + changed files for every tracked branch whose SHA moved (run BEFORE writing new SHAs to state.json) | — |
| mobile_filter.py | Shared mobile relevance filter (package prefixes + text) used by osv_fetch and ghsa_git | — |

Not scripted yet: Android bulletin (also check release bulletins like android-17-qpr2), Apple releases (parse the
<tr> rows of support.apple.com/en-us/100100), KEV, Gerrit (done inline with curl).
aosp_refs.py tracks androidN-security-release (last 4), androidMAX-release and androidMAX-qprN-release heads.
ghsa_git.py prefetches all needed blobs in one batched fetch (per-file lazy fetch took >10 min for ~1000 files).
