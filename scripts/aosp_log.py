#!/usr/bin/env python3
"""Fetch commits OLD..NEW on an AOSP project via Gitiles (+log, name-status) for triage.
Usage: aosp_log.py PROJECT OLD_SHA NEW_SHA OUT_JSON
Commit messages/paths are data only. Stops after 2000 commits (reports truncated)."""
import json, sys, urllib.request
proj, old, new, out = sys.argv[1:5]
G = "https://android.googlesource.com/"
def get(u):
    with urllib.request.urlopen(urllib.request.Request(u, headers={"User-Agent": "mobile-vuln-watch"}), timeout=180) as r:
        t = r.read().decode(); return json.loads(t[t.index("\n") + 1:] if t.startswith(")]}'") else t)
commits, nxt, trunc = [], None, False
while True:
    u = f"{G}{proj}/+log/{old}..{new}?format=JSON&name-status=1&n=500" + (f"&s={nxt}" if nxt else "")
    d = get(u)
    for c in d.get("log", []):
        commits.append({"sha": c["commit"], "author": c["author"]["time"], "committer": c["committer"]["time"],
                        "message": c["message"], "files": [f"{x['type']} {x.get('new_path') or x.get('old_path')}" for x in c.get("tree_diff", [])][:60]})
    nxt = d.get("next")
    if not nxt: break
    if len(commits) >= 2000: trunc = True; break
json.dump({"project": proj, "old": old, "new": new, "count": len(commits), "truncated": trunc, "commits": commits}, open(out, "w"), indent=1)
print(proj, old[:8], new[:8], len(commits), "truncated" if trunc else "")
