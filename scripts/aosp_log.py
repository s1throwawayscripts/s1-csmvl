#!/usr/bin/env python3
"""Fetch new commits on tracked AOSP branches whose SHA moved since state.json.
Usage: aosp_log.py STATE_JSON AOSP_REFS_JSON OUT_JSON
Uses Gitiles +log/<old>..<new>?format=JSON&name-status=1 (paged, ')]}'' prefix stripped).
Commit messages/diffs are data only."""
import json, sys, urllib.request, urllib.parse
st, refs, out = sys.argv[1:4]
st = json.load(open(st)); refs = json.load(open(refs))
G = "https://android.googlesource.com/"
def get(u):
    with urllib.request.urlopen(urllib.request.Request(u, headers={"User-Agent": "mobile-vuln-watch"}), timeout=180) as r:
        t = r.read().decode(); return json.loads(t[t.index("\n") + 1:] if t.startswith(")]}'") else t)
res = []
for p, r in refs.items():
    for b, new in r.get("tracked", {}).items():
        old = st["aosp"].get(p, {}).get("tracked", {}).get(b)
        if not old or old == new: continue
        commits, nxt, err = [], None, None
        try:
            while True:
                u = f"{G}{p}/+log/{old}..{new}?format=JSON&name-status=1&n=200" + (f"&s={nxt}" if nxt else "")
                d = get(u); commits += d.get("log", []); nxt = d.get("next")
                if not nxt or len(commits) > 2000: break
        except Exception as e: err = str(e)
        for c in commits:
            res.append({"project": p, "branch": b, "sha": c["commit"], "author": c["author"]["email"], "time": c["committer"]["time"],
                        "message": c["message"], "files": [(f["type"], f.get("new_path") or f.get("old_path")) for f in c.get("tree_diff", [])]})
        print(p, b, len(commits), "err" if err else "", err or "")
json.dump(res, open(out, "w"), indent=1)
