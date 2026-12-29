#!/usr/bin/env python3
"""Fetch AOSP commits between previously tracked and current SHAs of tracked branches.
Usage: aosp_log.py STATE_JSON AOSP_REFS_JSON OUT_JSON
Uses Gitiles +log/<old>..<new>?format=JSON&name-status=1 (paginated via 'next').
Commit metadata is parsed as data only."""
import json, sys, urllib.request, urllib.parse
st, refs, out = sys.argv[1:4]
G = "https://android.googlesource.com/"
def get(u):
    with urllib.request.urlopen(urllib.request.Request(u, headers={"User-Agent": "mobile-vuln-watch"}), timeout=180) as r:
        t = r.read().decode(); return json.loads(t[t.index("\n") + 1:] if t.startswith(")]}'") else t)
s = json.load(open(st))["aosp"]; a = json.load(open(refs)); res = {}
for p, r in a.items():
    for b, new in r.get("tracked", {}).items():
        old = s.get(p, {}).get("tracked", {}).get(b)
        if not old or old == new: continue
        key = f"{p} {b}"; commits = []; err = None; nxt = None
        try:
            while True:
                u = f"{G}{p}/+log/{old}..{new}?format=JSON&name-status=1&n=200" + (f"&s={nxt}" if nxt else "")
                d = get(u)
                for c in d.get("log", []):
                    commits.append({"sha": c["commit"], "author": c["author"]["email"], "time": c["committer"]["time"],
                                    "message": c["message"][:3000],
                                    "files": [f"{x['type']} {x.get('new_path') or x.get('old_path')}" for x in c.get("tree_diff", [])][:60]})
                nxt = d.get("next")
                if not nxt or len(commits) > 3000: break
        except Exception as e: err = str(e)
        res[key] = {"old": old, "new": new, "count": len(commits), "error": err, "commits": commits}
        print(key, len(commits), err)
json.dump(res, open(out, "w"), indent=1)
