#!/usr/bin/env bash
# Run all scripted feed fetchers in parallel with cursors from state.json.
# Usage: scripts/run_feeds.sh WORKDIR   (run from repo root). Writes NOW to WORKDIR/now.
set -u
W="$1"; mkdir -p "$W"; NOW=$(date -u +%Y-%m-%dT%H:%M:%SZ); echo "$NOW" > "$W/now"
cur() { python3 -I -c 'import json,sys;c=json.load(open("state.json"))["cursors"]
for k in sys.argv[1:]: c=c[k]
print(c)' "$@"; }
python3 -I scripts/nvd_fetch.py "$(cur nvd_lastModified)" "$NOW" "$W/nvd.json" > "$W/nvd.log" 2>&1 &
mkdir -p "$W/ghsa"; python3 -I scripts/ghsa_git.py "$W/ghsa" "$(cur github_advisories_updated)" "$W/ghsa.json" "$(cur github_advisories_commit)" > "$W/ghsa.log" 2>&1 &
for E in Android Maven npm Pub SwiftURL; do X=""; [ "$E" = Android ] && X=--new-only
  python3 -I scripts/osv_fetch.py "$E" "$(cur osv_modified "$E")" "$W/osv_$E.json" $X > "$W/osv_$E.log" 2>&1 & done
( python3 -I scripts/aosp_refs.py . "$W/aosp_refs.json" > "$W/aosp.log" 2>&1 && python3 -I scripts/aosp_log.py state.json "$W/aosp_refs.json" "$W/aosp_log.json" >> "$W/aosp.log" 2>&1 ) &
wait; echo done
