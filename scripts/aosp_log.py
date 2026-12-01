#!/usr/bin/env python3
"""Fetch new commits on tracked AOSP branches whose SHA moved.
Usage: aosp_log.py STATE_JSON AOSP_REFS_JSON OUT_JSON
For each tracked branch with old != new, pulls Gitiles +log/old..new (with
name-status) and groups commits across branches by Change-Id/subject so a
cherry-pick to several security branches is triaged once. Data only."""
import json, sys, re, urllib.request
st, ar, out = sys.argv[1:4]
G = "https://android.googlesource.com/"
def get(u):
    with urllib.request.urlopen(urllib.request.Request(u, headers={"User-Agent": "mobile-vuln-watch"}), timeout=180) as r:
        t = r.read().decode(); return json.loads(t[t.index("\n") + 1:] if t.startswith(")]}'") else t)
s = json.load(open(st))["aosp"]; a = json.load(open(ar))
groups, errs = {}, []
for p, r in a.items():
    for b, new in r.get("tracked", {}).items():
        old = s.get(p, {}).get("tracked", {}).get(b)
        if not old or old == new: continue
        url = f"{G}{p}/+log/{old}..{new}?format=JSON&name-status=1&n=500"
        try:
            while url:
                d = get(url)
                for c in d.get("log", []):
                    msg = c["message"]; cid = re.search(r"^Change-Id: (\S+)", msg, re.M)
                    key = (p, cid.group(1) if cid else msg.splitlines()[0])
                    g = groups.setdefault(key, {"project": p, "subject": msg.splitlines()[0], "message": msg,
                        "bugs": sorted(set(re.findall(r"^Bug: ?([\d, ]+)", msg, re.M))), "branches": [], "commits": [],
                        "files": sorted({(f.get("type"), f.get("new_path") or f.get("old_path")) for f in c.get("tree_diff", [])}),
                        "author": c["author"]["email"].split("@")[-1], "time": c["committer"]["time"]})
                    g["branches"].append(b.split("/")[-1]); g["commits"].append(c["commit"])
                url = f"{G}{p}/+log/{old}..{new}?format=JSON&name-status=1&n=500&s={d['next']}" if d.get("next") else None
        except Exception as e: errs.append(f"{p} {b}: {e}")
res = [dict(g, files=[list(f) for f in g["files"]]) for g in groups.values()]
json.dump({"errors": errs, "groups": res}, open(out, "w"), indent=1)
print("groups", len(res), "commits", sum(len(g["commits"]) for g in res), "errors", errs)
