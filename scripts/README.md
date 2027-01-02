Helper scripts for the scheduled Mobile Vulnerability Watch (analysis only; fetched data is parsed, never executed).
Run all with `python3 -I`. Work files go in a scratch dir, not the repo.

| Script | Source | Cursor in state.json |
|---|---|---|
| nvd_fetch.py START END OUT | NVD 2.0, lastModified window, mobile CPE/keyword filter | cursors.nvd_lastModified |
| ghsa_git.py WORKDIR CURSOR_TIME OUT [CURSOR_COMMIT] | GitHub reviewed advisories via git clone of github/advisory-database (the REST API is blocked here) | cursors.github_advisories_commit / _updated (set to output head / head_time) |
| osv_fetch.py ECO CURSOR OUT [--new-only] | OSV modified_id.csv delta for Android (use --new-only), Maven, npm, Pub, SwiftURL | cursors.osv_modified[ECO] (set to output newest) |
| aosp_refs.py REPO_ROOT OUT | Gitiles heads/tags snapshot of watchlist AOSP projects → state/aosp_refs/, diff vs previous | aosp.<project>.tracked |
| apple_release.py HTML [OUT] | Parse a saved Apple 'About the security content' page into component/impact/CVE/exploited entries | cursors.apple_last_seen_release |
| asb_parse.py HTML [OUT] | Parse a saved Android bulletin or release-notes page into CVE rows (section, refs/commit links, type, severity, versions). Bulletin URLs: /docs/security/bulletin/<YYYY>/<YYYY-MM-01>; index via asb-overview | cursors.android_bulletin_month |
| aosp_log.py STATE AOSP_REFS_OUT BULLETIN_JSONS OUT | Commits on tracked branches whose SHA moved (+log old..new), files changed, Bug: lines, bulletin SHA match | aosp.<project>.tracked |
| mobile_filter.py | Shared mobile relevance filter (package prefixes + text) used by osv_fetch and ghsa_git | — |

Not scripted yet: KEV, Gerrit (done inline with curl). aosp_refs.py also tracks android<N>-qprX-release. For tracked AOSP
branches whose SHA changed, fetch `+log/<old>..<new>?format=JSON` and triage.
