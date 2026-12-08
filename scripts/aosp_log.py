#!/usr/bin/env python3
"""Fetch new commits on tracked AOSP branches whose SHA changed.
Usage: aosp_log.py STATE_JSON AOSP_REFS_OUT_JSON OUT_JSON
For each project/branch where aosp_refs.py's tracked SHA differs from state.json,
fetch Gitiles +log/<old>..<new>?format=JSON&name-status=1 (paged) and record
commit sha, subject, message (truncated), Bug:/CVE refs and changed files.
Commit messages are stored as data only."""
import json, sys, re, urllib.request, urllib.parse
st, refs_out, out = sys.argv[1:4]
G = "https://android.googlesource.com/"
def get(u):
    with urllib.request.urlopen(urllib.request.Request(u, headers={"User-Agent": "mobile-vuln-watch"}), timeout=180) as r:
        t = r.read().decode(); return json.loads(t[t.index("\n") + 1:] if t.startswith(")]}'") else t)
old = json.load(open(st))["aosp"]; new = json.load(open(refs_out))
res = {}
for p, r in new.items():
    for b, sha in r.get("tracked", {}).items():
        o = old.get(p, {}).get("tracked", {}).get(b)
        if not o or o == sha: continue
        key = f"{p} {b}"; commits = []; nxt = None; err = None
        try:
            while True:
                u = f"{G}{p}/+log/{o}..{sha}?format=JSON&name-status=1&n=200" + (f"&s={nxt}" if nxt else "")
                d = get(u)
                for c in d.get("log", []):
                    msg = c.get("message", "")
                    commits.append({"sha": c["commit"], "subject": msg.splitlines()[0] if msg else "",
                                    "author_time": c.get("author", {}).get("time"),
                                    "bugs": re.findall(r"^Bug:\s*(.+)$", msg, re.M),
                                    "cves": sorted(set(re.findall(r"CVE-\d{4}-\d+", msg))),
                                    "message": msg[:1200],
                                    "files": [f"{x.get('type','')[:1]} {x.get('new_path') or x.get('old_path')}" for x in c.get("tree_diff", [])][:40]})
                nxt = d.get("next")
                if not nxt or len(commits) > 2000: break
        except Exception as e:
            err = str(e)
        res[key] = {"old": o, "new": sha, "count": len(commits), "error": err, "commits": commits}
        print(key, len(commits), err or "")
json.dump(res, open(out, "w"), indent=1)
