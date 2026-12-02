Helper scripts for the scheduled Mobile Vulnerability Watch (analysis only; fetched data is parsed, never executed).
Run all with `python3 -I`. Work files go in a scratch dir, not the repo.

| Script | Source | Cursor in state.json |
|---|---|---|
| nvd_fetch.py START END OUT | NVD 2.0, lastModified window, mobile CPE/keyword filter | cursors.nvd_lastModified |
| ghsa_git.py WORKDIR CURSOR_TIME OUT [CURSOR_COMMIT] | GitHub reviewed advisories via git clone of github/advisory-database (the REST API is blocked here) | cursors.github_advisories_commit / _updated (set to output head / head_time) |
| osv_fetch.py ECO CURSOR OUT [--new-only] | OSV modified_id.csv delta for Android (use --new-only), Maven, npm, Pub, SwiftURL | cursors.osv_modified[ECO] (set to output newest) |
| aosp_refs.py REPO_ROOT OUT | Gitiles heads/tags snapshot of watchlist AOSP projects → state/aosp_refs/, diff vs previous | aosp.<project>.tracked |
| aosp_log.py STATE_JSON AOSP_REFS_JSON OUT | Gitiles +log old..new (name-status) for tracked branches that moved, grouped by Change-Id | (uses aosp.<project>.tracked; run before updating it) |
| mobile_filter.py | Shared mobile relevance filter (package prefixes + text) used by osv_fetch and ghsa_git | — |

Not scripted yet: Android bulletin, Apple releases, KEV, Gerrit (done inline with curl). Diffs for triage: `+/<sha>%5E%21/?format=TEXT` (base64).
Android bulletin index has no month links; probe `bulletin/YYYY/YYYY-MM-01` directly (404 = not out).

aosp_refs.py also tracks `android<latest>-qpr<N>-release` branches (added 2026-12-02 when android17-qpr2-release appeared).
When a new release branch appears, triage `+log/android<N>-release..<new-branch>` by commit-message security signals,
cross-check subjects/Change-Ids against the *-security-release branches, and put the full list in a report appendix.
