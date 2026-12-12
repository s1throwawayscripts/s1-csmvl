#!/usr/bin/env python3
"""Fetch new commits on tracked AOSP branches whose SHA changed (old..new) via Gitiles.
Usage: aosp_log.py STATE_JSON AOSP_REFS_JSON OUT_JSON
Writes per-commit: project, branch, sha, subject, message, files (from +/<sha>?format=JSON tree_diff)."""
import json, sys, urllib.request, urllib.parse
st, refs, out = sys.argv[1:4]
G = "https://android.googlesource.com/"
def get(u):
    with urllib.request.urlopen(urllib.request.Request(u, headers={"User-Agent": "mobile-vuln-watch"}), timeout=180) as r:
        t = r.read().decode(); return json.loads(t[t.index("\n") + 1:] if t.startswith(")]}'") else t)
old = json.load(open(st))["aosp"]; new = json.load(open(refs))
res, seen = [], {}
for p, r in new.items():
    for b, s in r.get("tracked", {}).items():
        o = old.get(p, {}).get("tracked", {}).get(b)
        if not o or o == s: continue
        try:
            d = get(f"{G}{p}/+log/{o}..{s}?format=JSON&n=500")
            for c in d.get("log", []):
                if c["commit"] in seen: seen[c["commit"]]["branches"].append(b); continue
                det = get(f"{G}{p}/+/{c['commit']}?format=JSON")
                e = {"project": p, "branches": [b], "sha": c["commit"], "author_time": c["author"]["time"],
                     "message": c["message"], "files": [(x["type"], x.get("new_path") or x.get("old_path")) for x in det.get("tree_diff", [])]}
                seen[c["commit"]] = e; res.append(e)
        except Exception as ex:
            res.append({"project": p, "branches": [b], "error": str(ex)})
json.dump(res, open(out, "w"), indent=1)
print("commits", len([x for x in res if "sha" in x]), "errors", len([x for x in res if "error" in x]))
