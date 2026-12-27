#!/usr/bin/env python3
"""List new commits on tracked AOSP branches whose SHA moved.
Usage: aosp_log.py STATE_JSON AOSP_REFS_OUT_JSON OUT_JSON
For each project/branch whose tracked SHA differs from state.json, fetches
Gitiles +log/<old>..<new>?format=JSON&name-status=1 (paged) and writes
commit sha, subject, Bug:/CVE lines and changed files. Data only; nothing executed."""
import json, sys, re, urllib.request, urllib.parse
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
        key = f"{p}@{b}"; res[key] = {"old": o, "new": sha, "commits": [], "errors": []}
        u = f"{G}{p}/+log/{o}..{sha}?format=JSON&name-status=1&n=200"
        try:
            while u:
                d = get(u)
                for c in d.get("log", []):
                    msg = c.get("message", "")
                    res[key]["commits"].append({
                        "sha": c["commit"], "subject": msg.split("\n")[0][:200],
                        "date": c.get("committer", {}).get("time"),
                        "bugs": re.findall(r"^(?:Bug|Fixes):\s*(.+)$", msg, re.M),
                        "cves": sorted(set(re.findall(r"CVE-\d{4}-\d+", msg))),
                        "is_merge": len(c.get("parents", [])) > 1,
                        "files": [f.get("new_path") or f.get("old_path") for f in c.get("tree_diff", [])][:50]})
                nx = d.get("next"); u = f"{G}{p}/+log/{nx}?format=JSON&name-status=1&n=200" if nx else None
                if nx and o in [c["commit"] for c in d.get("log", [])]: u = None
        except Exception as ex:
            res[key]["errors"].append(str(ex))
json.dump(res, open(out, "w"), indent=1)
for k, v in res.items(): print(k, len(v["commits"]), "commits", "errors" if v["errors"] else "")
