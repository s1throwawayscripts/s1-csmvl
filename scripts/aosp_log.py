#!/usr/bin/env python3
"""Fetch new commits on tracked AOSP branches whose SHA changed.
Usage: aosp_log.py STATE_JSON REFS_OUT_JSON (from aosp_refs.py) OUT_JSON
For each project/tracked ref where old != new SHA, fetches Gitiles
+log/<old>..<new>?format=JSON&name-status=1 (paginated) and records
commit, subject, message, files, Bug:/CVE lines. Analysis only."""
import json, sys, re, time, urllib.request, urllib.parse

state, refs, out = sys.argv[1:4]
BASE = "https://android.googlesource.com/"
st = json.load(open(state))["aosp"]; new = json.load(open(refs))

def get(url):
    for a in range(4):
        try:
            with urllib.request.urlopen(url, timeout=120) as r:
                t = r.read().decode()
            return json.loads(t[t.find("\n") + 1:] if t.startswith(")]}'") else t)
        except Exception as ex:
            print("retry", a, url, ex, file=sys.stderr); time.sleep(5 * (a + 1))
    raise RuntimeError("fetch failed " + url)

res, errs = [], []
for proj, v in new.items():
    old = st.get(proj, {}).get("tracked", {})
    for ref, sha in v.get("tracked", {}).items():
        o = old.get(ref)
        if not o or o == sha:
            continue
        url = f"{BASE}{proj}/+log/{o}..{sha}?format=JSON&name-status=1&n=500"
        try:
            commits, nxt = [], None
            while True:
                d = get(url + (f"&s={nxt}" if nxt else ""))
                commits += d.get("log", []); nxt = d.get("next")
                if not nxt: break
        except Exception as ex:
            errs.append(f"{proj} {ref}: {ex}"); continue
        for c in commits:
            msg = c.get("message", "")
            res.append({"project": proj, "ref": ref, "commit": c["commit"],
                        "subject": msg.split("\n")[0], "message": msg[:3000],
                        "time": c.get("committer", {}).get("time"),
                        "bugs": re.findall(r"^(?:Bug|Fixes):\s*(.+)$", msg, re.M),
                        "cves": sorted(set(re.findall(r"CVE-\d{4}-\d+", msg))),
                        "files": [f"{f.get('type')} {f.get('new_path') or f.get('old_path')}" for f in c.get("tree_diff", [])]})
        print(proj, ref, len(commits))
json.dump({"commits": res, "errors": errs}, open(out, "w"), indent=1)
print("total", len(res), "errors", errs)
