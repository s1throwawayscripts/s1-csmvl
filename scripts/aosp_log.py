#!/usr/bin/env python3
"""Fetch new commits on tracked AOSP branches whose SHA moved since the last run.
Usage: aosp_log.py STATE_JSON AOSP_REFS_JSON OUT_JSON
Reads old SHAs from state.json aosp.<project>.tracked and new ones from aosp_refs.py output.
Uses Gitiles +log/old..new?format=JSON&name-status=1 (paged). Data only; nothing is executed."""
import json, sys, urllib.request, urllib.parse
st, refs, out = sys.argv[1:4]
G = "https://android.googlesource.com/"
def get(u):
    with urllib.request.urlopen(urllib.request.Request(u, headers={"User-Agent": "mobile-vuln-watch"}), timeout=180) as r:
        t = r.read().decode(); return json.loads(t[t.index("\n") + 1:] if t.startswith(")]}'") else t)
old = json.load(open(st))["aosp"]; new = json.load(open(refs)); res = []
for p, r in new.items():
    for b, sha in r.get("tracked", {}).items():
        o = old.get(p, {}).get("tracked", {}).get(b)
        if not o or o == sha: continue
        url = f"{G}{p}/+log/{o}..{sha}?format=JSON&name-status=1&n=200"; nxt = None; commits = []; err = None
        try:
            while True:
                d = get(url + (f"&s={nxt}" if nxt else ""))
                for c in d.get("log", []):
                    commits.append({"sha": c["commit"], "author": c["author"]["email"], "time": c["committer"]["time"],
                                    "msg": c["message"], "files": [f"{x['type']} {x.get('new_path') or x.get('old_path')}" for x in c.get("tree_diff", [])]})
                nxt = d.get("next")
                if not nxt or len(commits) > 2000: break
        except Exception as e: err = str(e)
        res.append({"project": p, "branch": b, "old": o, "new": sha, "count": len(commits), "error": err, "commits": commits})
        print(p, b, len(commits), err or "")
json.dump(res, open(out, "w"), indent=1)
