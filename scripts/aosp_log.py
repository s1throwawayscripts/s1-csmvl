#!/usr/bin/env python3
"""Fetch commits on tracked AOSP branches between old and new SHAs (Gitiles JSON).
Usage: aosp_log.py OLD_STATE_JSON NEW_AOSP_JSON OUT_JSON
OLD_STATE_JSON: state.json (aosp.<project>.tracked); NEW_AOSP_JSON: aosp_refs.py output.
For each changed ref, lists commits old..new with message and changed files
(+log with name-status). Data only: nothing fetched is executed."""
import json, sys, urllib.request, urllib.parse
old_state, new_aosp, out = sys.argv[1:4]
G = "https://android.googlesource.com/"
def get(u):
    with urllib.request.urlopen(urllib.request.Request(u, headers={"User-Agent": "mobile-vuln-watch"}), timeout=180) as r:
        t = r.read().decode(); return json.loads(t[t.index("\n") + 1:] if t.startswith(")]}'") else t)
old = json.load(open(old_state))["aosp"]; new = json.load(open(new_aosp))
res = {}
for p, v in new.items():
    if not isinstance(v, dict): continue
    for ref, sha in v.get("tracked", {}).items():
        o = old.get(p, {}).get("tracked", {}).get(ref)
        if not o or o == sha: continue
        key = f"{p} {ref}"; commits, nxt, err = [], None, None
        try:
            while True:
                u = f"{G}{p}/+log/{o}..{sha}?format=JSON&name-status=1&n=200" + (f"&s={nxt}" if nxt else "")
                d = get(u)
                for c in d.get("log", []):
                    commits.append({"commit": c["commit"], "author": c["author"]["time"], "committer": c["committer"]["time"],
                                    "message": c["message"][:3000],
                                    "files": [f"{x.get('type','')[:1].upper()} {x.get('new_path') or x.get('old_path')}" for x in c.get("tree_diff", [])][:80]})
                nxt = d.get("next")
                if not nxt or len(commits) > 2000: break
        except Exception as e: err = str(e)
        res[key] = {"old": o, "new": sha, "count": len(commits), "error": err, "commits": commits}
        print(key, len(commits), err or "")
json.dump(res, open(out, "w"), indent=1)
