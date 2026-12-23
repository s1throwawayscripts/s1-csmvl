Helper scripts for the scheduled Mobile Vulnerability Watch (analysis only; fetched data is parsed, never executed).
Run all with `python3 -I`. Work files go in a scratch dir, not the repo.

| Script | Source | Cursor in state.json |
|---|---|---|
| nvd_fetch.py START END OUT | NVD 2.0, lastModified window, mobile CPE/keyword filter | cursors.nvd_lastModified |
| ghsa_git.py WORKDIR CURSOR_TIME OUT [CURSOR_COMMIT] | GitHub reviewed advisories via git clone of github/advisory-database (the REST API is blocked here) | cursors.github_advisories_commit / _updated (set to output head / head_time) |
| osv_fetch.py ECO CURSOR OUT [--new-only] | OSV modified_id.csv delta for Android (use --new-only), Maven, npm, Pub, SwiftURL | cursors.osv_modified[ECO] (set to output newest) |
| aosp_refs.py REPO_ROOT OUT | Gitiles heads/tags snapshot of watchlist AOSP projects → state/aosp_refs/, diff vs previous | aosp.<project>.tracked |
| aosp_log.py STATE_JSON AOSP_REFS_JSON OUT | Gitiles +log/<old>..<new> with file lists for every tracked branch whose SHA moved (run after aosp_refs.py, before updating state) | — |
| mobile_filter.py | Shared mobile relevance filter (package prefixes + text) used by osv_fetch and ghsa_git | — |

Not scripted yet: Android bulletin, Apple releases, KEV, Gerrit (done inline with curl). For tracked AOSP
branches whose SHA changed, fetch `+log/<old>..<new>?format=JSON` and triage.

Notes (2026-12-23 run): Android also publishes per-release "security release notes" (e.g. bulletin/android-17-qpr2),
which NVD lists with google:android CPEs. Group NVD records by their source.android.com reference URL to spot them.
aosp_refs.py now also tracks the newest android<N>-qpr<M>-release branch (android17-qpr2-release baselined 2026-12-23 11:50 PHT).

**Before anything else on each run:** every scheduled session starts on its own new branch, which may be cut
from an old commit. Run `git fetch origin 'refs/heads/claude/*:refs/remotes/origin/claude/*'` and find
the newest `watch:` commit across those branches (`git log -1 --format=%cI` on each). If the current HEAD is
an ancestor of it, fast-forward to it (`git checkout -B <session-branch> <that commit>`) before reading state.json.
Otherwise you will re-triage windows that earlier runs already reported (this happened on 2026-12-23 11:50).
ghsa_git.py batch-prefetches blobs via `git checkout` (a large window takes about 3 minutes instead of more than 10).
