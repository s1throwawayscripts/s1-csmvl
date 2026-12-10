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
| aosp_log.py STATE_JSON AOSP_REFS_JSON OUT | New commits (old..new) + changed files on tracked AOSP branches whose SHA moved | uses aosp.<project>.tracked (old) vs aosp_refs.py output (new) |

Tips: OSV `Android` ASB-A records carry the AOSP fix-commit links (the bulletin HTML may not). NVD Android CVEs that
reference `bulletin/android-NN-qprN` come from release notes, not the monthly ASB. state.json `kev_flagged` lists
already-seen CVEs that were later added to KEV (re-flag once).
