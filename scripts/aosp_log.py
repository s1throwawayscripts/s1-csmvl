#!/usr/bin/env python3
"""Fetch new commits on tracked AOSP branches (old..new) via Gitiles, plus single commits.
Usage:
  aosp_log.py range PREV_STATE_JSON NEW_AOSP_JSON OUT_JSON   # all tracked branches whose SHA moved
  aosp_log.py commits OUT_JSON URL [URL...]                  # gitiles commit URLs (e.g. bulletin links)
Commit metadata/diffs are parsed as data only; nothing fetched is executed."""
import json, sys, time, urllib.request
G = "https://android.googlesource.com/"
def get(u):
    for a in range(4):
        try:
            with urllib.request.urlopen(urllib.request.Request(u, headers={"User-Agent": "mobile-vuln-watch"}), timeout=180) as r:
                t = r.read().decode(); return json.loads(t[t.index("\n") + 1:] if t.startswith(")]}'") else t)
        except Exception as e:
            err = e; time.sleep(5 * (a + 1))
    raise err
def slim(c):
    return {"commit": c["commit"], "author": c.get("author", {}).get("email", ""), "time": c.get("committer", {}).get("time", ""),
            "message": c.get("message", ""), "files": [(d.get("type"), d.get("new_path") if d.get("new_path") != "/dev/null" else d.get("old_path")) for d in c.get("tree_diff", [])]}
mode = sys.argv[1]
if mode == "range":
    old = json.load(open(sys.argv[2]))["aosp"]; new = json.load(open(sys.argv[3])); out = sys.argv[4]; res = {}
    for p, r in new.items():
        for b, sha in r.get("tracked", {}).items():
            o = old.get(p, {}).get("tracked", {}).get(b)
            if not o or o == sha: continue
            key = f"{p} {b}"; commits, nxt, errs = [], None, []
            try:
                while True:
                    u = f"{G}{p}/+log/{o}..{sha}?format=JSON&name-status=1&n=200" + (f"&s={nxt}" if nxt else "")
                    d = get(u); commits += [slim(c) for c in d.get("log", [])]; nxt = d.get("next")
                    if not nxt or len(commits) > 2000: break
            except Exception as e: errs.append(str(e))
            res[key] = {"old": o, "new": sha, "count": len(commits), "commits": commits, "errors": errs}
            print(key, len(commits), errs[:1])
    json.dump(res, open(out, "w"), indent=1)
else:
    out = sys.argv[2]; res = {}
    for u in sys.argv[3:]:
        try: res[u] = slim(get(u.rstrip("/") + "?format=JSON&name-status=1"))
        except Exception as e: res[u] = {"error": str(e)}
    json.dump(res, open(out, "w"), indent=1); print("fetched", len(res))
