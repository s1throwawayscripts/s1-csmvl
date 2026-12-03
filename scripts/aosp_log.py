#!/usr/bin/env python3
"""Fetch new commits on tracked AOSP branches whose SHA changed.
Usage: aosp_log.py STATE_JSON AOSP_REFS_JSON OUT_JSON
STATE_JSON: previous state.json (aosp.<project>.tracked); AOSP_REFS_JSON: output of aosp_refs.py.
Writes per project/branch the commit list (sha, subject, message, files changed) for old..new.
Commit text is data only; nothing fetched is executed."""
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
        key = f"{p}@{b}"; commits, nxt, err = [], None, None
        try:
            while True:
                u = f"{G}{p}/+log/{o}..{sha}?format=JSON&name-status=1&n=200" + (f"&s={nxt}" if nxt else "")
                d = get(u)
                for c in d.get("log", []):
                    commits.append({"sha": c["commit"], "author": c.get("author", {}).get("name"), "time": c.get("committer", {}).get("time"),
                                    "message": c.get("message", ""), "parents": len(c.get("parents", [])),
                                    "files": [f"{x.get('type')} {x.get('new_path') or x.get('old_path')}" for x in c.get("tree_diff", [])]})
                nxt = d.get("next")
                if not nxt: break
        except Exception as e: err = str(e)
        res[key] = {"old": o, "new": sha, "count": len(commits), "error": err, "commits": commits}
        print(key, len(commits), err or "")
json.dump(res, open(out, "w"), indent=1)
