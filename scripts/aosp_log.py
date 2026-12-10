#!/usr/bin/env python3
"""Fetch new commits on tracked AOSP branches whose SHA changed (old..new) via Gitiles.
Usage: aosp_log.py STATE_JSON AOSP_REFS_JSON OUT_JSON
STATE_JSON: previous state.json (old SHAs). AOSP_REFS_JSON: output of aosp_refs.py (new SHAs).
Writes, per project/branch, each commit's message and changed file paths (+ per-file diff stats via
+/<sha>^!/?format=JSON tree_diff). Commit text is data only; nothing fetched is executed."""
import json, sys, urllib.request, urllib.parse, time
st, refs, out = sys.argv[1:4]
G = "https://android.googlesource.com/"
def get(u):
    for a in range(4):
        try:
            with urllib.request.urlopen(urllib.request.Request(u, headers={"User-Agent": "mobile-vuln-watch"}), timeout=120) as r:
                t = r.read().decode(); return json.loads(t[t.index("\n") + 1:] if t.startswith(")]}'") else t)
        except Exception as e:
            err = e; time.sleep(5 * (a + 1))
    raise err
old = json.load(open(st))["aosp"]; new = json.load(open(refs)); res = {}
for p, r in new.items():
    for b, sha in r.get("tracked", {}).items():
        o = old.get(p, {}).get("tracked", {}).get(b)
        if not o or o == sha: continue
        key = f"{p}@{b}"; commits = []; err = None
        try:
            nxt = None
            while True:
                d = get(f"{G}{p}/+log/{o}..{sha}?format=JSON&n=500" + (f"&s={nxt}" if nxt else ""))
                commits += d.get("log", []); nxt = d.get("next")
                if not nxt: break
            for c in commits:
                try:
                    cd = get(f"{G}{p}/+/{c['commit']}?format=JSON")
                    c["files"] = [(x.get("type"), x.get("new_path") if x.get("new_path") != "/dev/null" else x.get("old_path")) for x in cd.get("tree_diff", [])]
                except Exception as e: c["files_error"] = str(e)
        except Exception as e: err = str(e)
        res[key] = {"old": o, "new": sha, "error": err,
                    "commits": [{"sha": c["commit"], "author": c.get("author", {}).get("email"), "time": c.get("committer", {}).get("time"),
                                 "message": c.get("message", ""), "files": c.get("files"), "files_error": c.get("files_error")} for c in commits]}
        print(key, len(commits), err, file=sys.stderr)
json.dump(res, open(out, "w"), indent=1)
