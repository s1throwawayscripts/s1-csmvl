Helper scripts for the scheduled Mobile Vulnerability Watch (analysis only; fetched data is parsed, never executed).
Run all with `python3 -I`. Work files go in a scratch dir, not the repo.

| Script | Source | Cursor in state.json |
|---|---|---|
| nvd_fetch.py START END OUT | NVD 2.0, lastModified window, mobile CPE/keyword filter | cursors.nvd_lastModified |
| ghsa_git.py WORKDIR CURSOR_TIME OUT [CURSOR_COMMIT] | GitHub reviewed advisories via git clone of github/advisory-database (the REST API is blocked here) | cursors.github_advisories_commit / _updated (set to output head / head_time) |
| osv_fetch.py ECO CURSOR OUT [--new-only] | OSV modified_id.csv delta for Android (use --new-only), Maven, npm, Pub, SwiftURL | cursors.osv_modified[ECO] (set to output newest) |
| aosp_refs.py REPO_ROOT OUT | Gitiles heads/tags snapshot of watchlist AOSP projects → state/aosp_refs/, diff vs previous | aosp.<project>.tracked |
| aosp_log.py STATE_JSON AOSP_REFS_OUT OUT | Gitiles +log/<old>..<new> (name-status) for tracked branches whose SHA changed | — (state.json aosp.*.tracked is updated from aosp_refs output) |
| run_feeds.sh WORKDIR | Runs nvd/ghsa/osv/aosp fetchers in parallel with cursors read from state.json (writes WORKDIR/now) | — |
| mobile_filter.py | Shared mobile relevance filter (package prefixes + text) used by osv_fetch and ghsa_git | — |

aosp_refs.py tracks androidNN-release, the newest androidNN-qprX-release, and the last 4 security-release branches.
Android "security release notes" for QPR releases (bulletin/android-NN-qprX) are separate from monthly bulletins; seen ones go in cursors.android_release_notes_seen.

If cursors.android_bulletin_pending_aosp_links is set, re-read that bulletin for AOSP links and clear it once they appear.
Not scripted yet: Android bulletin, Apple releases, KEV, Gerrit (done inline with curl). Use aosp_log.py for
tracked branches whose SHA changed; for diffs, `+/<sha>%5E%21/?format=TEXT` (base64).
Pixel Update Bulletin: `bulletin/pixel/<YYYY>/<YYYY-MM>-01` (cursor `pixel_bulletin_month`).
Monthly ASB URL: `bulletin/<YYYY>/<YYYY-MM>-01` (the un-yeared path 404s).
