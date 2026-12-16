#!/usr/bin/env python3
"""Fetch new commits on tracked AOSP branches whose SHA moved.
Usage: aosp_log.py OLD_STATE_JSON NEW_REFS_JSON OUT_JSON
OLD_STATE_JSON: state.json (aosp.<project>.tracked = old SHAs)
NEW_REFS_JSON:  output of aosp_refs.py (tracked = new SHAs)
For each moved branch: Gitiles +log/<old>..<new>?format=JSON (paged), then per-commit
+/<sha>?format=JSON for tree_diff (changed paths). Commit text is data only.
Commits already seen on another branch of the same project (same Change-Id) are
grouped so a fix cherry-picked to several security branches is triaged once."""
import json, sys, re, urllib.request, concurrent.futures as cf
old_state, new_refs, out = sys.argv[1:4]
G = "https://android.googlesource.com/"
def get(u):
    with urllib.request.urlopen(urllib.request.Request(u, headers={"User-Agent": "mobile-vuln-watch"}), timeout=180) as r:
        t = r.read().decode(); return json.loads(t[t.index("\n") + 1:] if t.startswith(")]}'") else t)
old = json.load(open(old_state))["aosp"]; new = json.load(open(new_refs))
res = {"branches": [], "commits": {}, "errors": []}
for p, r in new.items():
    for b, sha in r.get("tracked", {}).items():
        o = old.get(p, {}).get("tracked", {}).get(b)
        if not o or o == sha: continue
        br = {"project": p, "branch": b, "old": o, "new": sha, "shas": []}
        try:
            url = f"{G}{p}/+log/{o}..{sha}?format=JSON&n=500"
            while url:
                d = get(url); br["shas"] += [c["commit"] for c in d.get("log", [])]
                url = f"{G}{p}/+log/{o}..{sha}?format=JSON&n=500&s={d['next']}" if d.get("next") else None
        except Exception as e:
            res["errors"].append(f"{p} {b}: {e}")
        res["branches"].append(br)
jobs = {(br["project"], s) for br in res["branches"] for s in br["shas"]}
def one(js):
    p, s = js
    try:
        d = get(f"{G}{p}/+/{s}?format=JSON")
        msg = d.get("message", "")
        return p, s, {"subject": msg.split("\n")[0], "message": msg[:3000],
                      "bugs": re.findall(r"(?im)^\s*(?:Bug|Fixes|Test-Bug)\s*:\s*(.+)$", msg),
                      "change_id": (re.findall(r"(?m)^Change-Id:\s*(\S+)", msg) or [None])[-1],
                      "author_time": d.get("author", {}).get("time"),
                      "files": [(t.get("type"), t.get("new_path") or t.get("old_path")) for t in d.get("tree_diff", [])]}
    except Exception as e:
        return p, s, {"_error": str(e)}
with cf.ThreadPoolExecutor(12) as ex:
    for p, s, c in ex.map(one, sorted(jobs)):
        res["commits"][f"{p}@{s}"] = c
json.dump(res, open(out, "w"), indent=1)
for br in res["branches"]: print(br["project"], br["branch"], len(br["shas"]))
print("commits", len(res["commits"]), "errors", len(res["errors"]) + sum("_error" in c for c in res["commits"].values()))
