#!/usr/bin/env python3
"""Fetch new commits on tracked AOSP branches whose SHA changed.
Usage: aosp_log.py STATE_JSON AOSP_REFS_JSON OUT_JSON
Uses Gitiles +log/<old>..<new>?format=JSON (strips )]}' prefix). Analysis only."""
import json, sys, urllib.request, time
st, new, out = sys.argv[1:4]
st = json.load(open(st))["aosp"]; new = json.load(open(new))
def get(url):
    for a in range(4):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "mobile-vuln-watch"}), timeout=120) as r:
                t = r.read().decode()
            return json.loads(t[t.index("\n") + 1:] if t.startswith(")]}'") else t)
        except Exception as e:
            err = e; time.sleep(5 * (a + 1))
    raise err
res = {}
for p, r in new.items():
    for ref, sha in r.get("tracked", {}).items():
        old = st.get(p, {}).get("tracked", {}).get(ref)
        if not old or old == sha: continue
        commits, url, errs = [], f"https://android.googlesource.com/{p}/+log/{old}..{sha}?format=JSON&n=500", []
        try:
            while url:
                d = get(url); commits += d.get("log", [])
                url = f"https://android.googlesource.com/{p}/+log/{old}..{sha}?format=JSON&n=500&s={d['next']}" if d.get("next") else None
        except Exception as e: errs.append(str(e))
        res[f"{p}@{ref}"] = {"old": old, "new": sha, "errors": errs,
            "commits": [{"sha": c["commit"], "msg": c["message"], "time": c["committer"]["time"], "author": c["author"]["email"]} for c in commits]}
        print(p, ref, len(commits), errs)
json.dump(res, open(out, "w"), indent=1)
