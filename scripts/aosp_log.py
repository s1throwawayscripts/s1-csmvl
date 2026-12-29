#!/usr/bin/env python3
"""Fetch new commits on tracked AOSP branches whose SHA changed since state.json.
Usage: aosp_log.py STATE_JSON AOSP_REFS_JSON OUT_JSON
For each project/branch where aosp_refs.py's tracked SHA differs from state.json,
fetch Gitiles +log/<old>..<new>?format=JSON&name-status=1 (paged). Commit data is
parsed as text only; nothing fetched is executed."""
import json, sys, urllib.request, urllib.parse
st, refs, out = sys.argv[1:4]
G = "https://android.googlesource.com/"
def get(u):
    with urllib.request.urlopen(urllib.request.Request(u, headers={"User-Agent": "mobile-vuln-watch"}), timeout=180) as r:
        t = r.read().decode(); return json.loads(t[t.index("\n") + 1:] if t.startswith(")]}'") else t)
old = json.load(open(st))["aosp"]; new = json.load(open(refs)); res = {}
for p, r in new.items():
    for b, sha in r.get("tracked", {}).items():
        o = old.get(p, {}).get("tracked", {}).get(b)
        if not o or o == sha: continue
        commits, nxt, err = [], None, None
        try:
            while True:
                u = f"{G}{p}/+log/{o}..{sha}?format=JSON&name-status=1&n=200" + (f"&s={nxt}" if nxt else "")
                d = get(u); commits += d.get("log", []); nxt = d.get("next")
                if not nxt: break
        except Exception as e: err = str(e)
        res[f"{p}@{b}"] = {"old": o, "new": sha, "error": err, "commits": [
            {"sha": c["commit"], "time": c["committer"]["time"], "msg": c["message"],
             "files": [f"{x['type']} {x.get('new_path') or x.get('old_path')}" for x in c.get("tree_diff", [])]} for c in commits]}
        print(p, b, len(commits), err)
json.dump(res, open(out, "w"), indent=1)
