Helper scripts for the scheduled Mobile Vulnerability Watch (analysis only; fetched data is parsed, never executed).
Run all with `python3 -I`. Work files go in a scratch dir, not the repo.

| Script | Source | Cursor in state.json |
|---|---|---|
| nvd_fetch.py START END OUT | NVD 2.0, lastModified window, mobile CPE/keyword filter | cursors.nvd_lastModified |
| ghsa_git.py WORKDIR CURSOR_TIME OUT [CURSOR_COMMIT] | GitHub reviewed advisories via git clone of github/advisory-database (the REST API is blocked here) | cursors.github_advisories_commit / _updated (set to output head / head_time) |
| osv_fetch.py ECO CURSOR OUT [--new-only] | OSV modified_id.csv delta for Android (use --new-only), Maven, npm, Pub, SwiftURL | cursors.osv_modified[ECO] (set to output newest) |
| aosp_refs.py REPO_ROOT OUT | Gitiles heads/tags snapshot of watchlist AOSP projects → state/aosp_refs/, diff vs previous | aosp.<project>.tracked |
| aosp_log.py STATE_JSON AOSP_REFS_JSON OUT_JSON | Gitiles +log old..new (with name-status) for every tracked branch whose SHA changed; run after aosp_refs.py, before updating state | — |
| mobile_filter.py | Shared mobile relevance filter (package prefixes + text) used by osv_fetch and ghsa_git | — |

Not scripted yet: Android bulletin (URL form: bulletin/YYYY/YYYY-MM-01; the index page has no month links), Apple releases (support.apple.com/en-us/100100), KEV, Gerrit (done inline with curl). Diffs for triage: `+/<sha>%5E%21/?format=TEXT` (base64).
New release branches (e.g. android17-qpr2-release) are added to `tracked` as a baseline without triaging history (aosp_refs.py now tracks android<latest>-qpr*-release itself). When writing state, merge `tracked` dicts; never replace them wholesale.

**State lineage:** each scheduled run gets a fresh `claude/admiring-lamport-*` branch cut from an old commit, so the
checked-out state.json can be weeks stale. At the start of a run, `git fetch origin` and fast-forward/merge from the
remote branch with the newest `watch:` commit (`git for-each-ref --sort=-committerdate refs/remotes`) before
reading cursors, otherwise the run re-backfills and re-reports old findings.
