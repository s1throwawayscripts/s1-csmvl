#!/usr/bin/env python3
"""Fetch Gitiles commit logs (with changed file names) between old..new SHAs.
Usage: aosp_log.py OUT_JSON PROJECT:REF:OLD:NEW [...]
Analysis only: JSON is parsed, nothing fetched is executed."""
import json, sys, urllib.request
G = "https://android.googlesource.com/"
def get(url):
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "mobile-vuln-watch"}), timeout=120) as r:
        t = r.read().decode()
    return json.loads(t[t.index("\n")+1:] if t.startswith(")]}'") else t)
out = {}
for spec in sys.argv[2:]:
    proj, ref, old, new = spec.rsplit(":", 3)
    commits, nxt = [], None
    try:
        while True:
            u = f"{G}{proj}/+log/{old}..{new}?format=JSON&name-status=1&n=500" + (f"&s={nxt}" if nxt else "")
            d = get(u); commits += d.get("log", []); nxt = d.get("next")
            if not nxt: break
        out[f"{proj}:{ref}"] = [{"sha": c["commit"], "time": c["committer"]["time"], "author": c["author"]["email"],
            "msg": c["message"], "files": [f.get("new_path") or f.get("old_path") for f in c.get("tree_diff", [])]} for c in commits]
        print(proj, ref, len(commits), file=sys.stderr)
    except Exception as ex:
        out[f"{proj}:{ref}"] = {"error": str(ex)}; print("ERR", proj, ref, ex, file=sys.stderr)
json.dump(out, open(sys.argv[1], "w"), indent=1)
