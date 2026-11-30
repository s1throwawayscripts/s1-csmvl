Helper scripts for the scheduled Mobile Vulnerability Watch (analysis only).
- nvd_fetch.py START END OUT — NVD 2.0 lastModified window, mobile CPE/keyword filter.
- osv_fetch.py ECO CURSOR OUT [--new-only] — OSV modified_id.csv delta + mobile filter (use --new-only for Android: bulk rewrites).
- aosp_refs.py REPO_ROOT OUT — snapshot heads/tags of watchlist AOSP projects into state/aosp_refs/, diff vs previous.
Next runs: for each tracked branch whose SHA changed in state.json, fetch +log/<old>..<new>?format=JSON and triage.
