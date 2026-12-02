#!/usr/bin/env python3
"""Fetch new commits on tracked AOSP branches whose SHA changed.
Usage: aosp_log.py STATE_JSON AOSP_JSON OUT_JSON
Writes per project/branch the commit list (sha, subject, message, files) from old..new.
Gitiles data is parsed only; nothing is executed."""
import json, sys, urllib.request
st, a, out = json.load(open(sys.argv[1])), json.load(open(sys.argv[2])), sys.argv[3]
G = "https://android.googlesource.com/"
def get(u):
    with urllib.request.urlopen(urllib.request.Request(u, headers={"User-Agent": "mobile-vuln-watch"}), timeout=180) as r:
        t = r.read().decode(); return json.loads(t[t.index("\n") + 1:] if t.startswith(")]}'") else t)
res = {}
for p, r in a.items():
    for h, new in r.get("tracked", {}).items():
        old = st["aosp"].get(p, {}).get("tracked", {}).get(h)
        if not old or old == new: continue
        key = f"{p}@{h.split('/')[-1]}"
        try:
            d = get(f"{G}{p}/+log/{old}..{new}?format=JSON&name-status=1&n=500")
            res[key] = [{"sha": c["commit"], "msg": c["message"], "files": [f.get("new_path") or f.get("old_path") for f in c.get("tree_diff", [])]} for c in d.get("log", [])]
        except Exception as e:
            res[key] = {"error": str(e)}
        print(key, len(res[key]) if isinstance(res[key], list) else res[key])
json.dump(res, open(out, "w"), indent=1)
