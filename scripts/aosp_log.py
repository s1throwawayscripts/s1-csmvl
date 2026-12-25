#!/usr/bin/env python3
"""Fetch commits on AOSP branches between the state.json SHA and the new tracked SHA.
Usage: aosp_log.py REPO_ROOT AOSP_REFS_JSON OUT_JSON
AOSP_REFS_JSON is the output of aosp_refs.py. For each tracked ref whose SHA changed,
fetches Gitiles +log/<old>..<new>?format=JSON (paged) and, per commit, the changed file
list (+/<sha>?format=JSON tree_diff). Commit text is stored as data only."""
import json, sys, os, urllib.request, urllib.parse, concurrent.futures as cf
root, refs_json, out = sys.argv[1:4]
G = "https://android.googlesource.com/"
def get(u):
    with urllib.request.urlopen(urllib.request.Request(u, headers={"User-Agent": "mobile-vuln-watch"}), timeout=180) as r:
        t = r.read().decode(); return json.loads(t[t.index("\n") + 1:] if t.startswith(")]}'") else t)
state = json.load(open(os.path.join(root, "state.json")))["aosp"]
new = json.load(open(refs_json))
res = {}
for p, r in new.items():
    old = state.get(p, {}).get("tracked", {})
    for ref, sha in r.get("tracked", {}).items():
        o = old.get(ref)
        if not o or o == sha: continue
        key = f"{p} {ref}"; commits, err, nxt = [], None, None
        try:
            while True:
                u = f"{G}{p}/+log/{o}..{sha}?format=JSON&n=500" + (f"&s={urllib.parse.quote(nxt)}" if nxt else "")
                d = get(u); commits += d.get("log", []); nxt = d.get("next")
                if not nxt or len(commits) > 3000: break
        except Exception as e: err = str(e)
        def files(c):
            try: return [x.get("new_path") if x.get("new_path") != "/dev/null" else x.get("old_path") for x in get(f"{G}{p}/+/{c['commit']}?format=JSON").get("tree_diff", [])]
            except Exception as e: return ["ERROR: " + str(e)]
        with cf.ThreadPoolExecutor(8) as ex: fl = list(ex.map(files, commits))
        res[key] = {"old": o, "new": sha, "error": err, "commits": [
            {"sha": c["commit"], "parents": len(c.get("parents", [])), "author": c.get("author", {}).get("time"),
             "committer": c.get("committer", {}).get("time"), "message": c.get("message", ""), "files": f}
            for c, f in zip(commits, fl)]}
        print(key, len(commits), "commits", err or "")
json.dump(res, open(out, "w"), indent=1)
