#!/usr/bin/env python3
"""Fetch new commits on tracked AOSP branches whose SHA changed since last run.
Usage: aosp_log.py STATE_JSON AOSP_REFS_OUT_JSON OUT_JSON
STATE_JSON: repo state.json (old tracked SHAs). AOSP_REFS_OUT_JSON: output of aosp_refs.py (new SHAs).
For each changed branch: Gitiles +log/<old>..<new>?format=JSON (paged), then per-commit
?format=JSON for the file list (tree_diff). Commit text is data only; nothing is executed."""
import json, sys, urllib.request, urllib.parse, time
G = "https://android.googlesource.com/"
def get(u):
    for a in range(4):
        try:
            with urllib.request.urlopen(urllib.request.Request(u, headers={"User-Agent": "mobile-vuln-watch"}), timeout=120) as r:
                t = r.read().decode()
            return json.loads(t[t.index("\n") + 1:] if t.startswith(")]}'") else t)
        except Exception as e:
            err = e; time.sleep(3 * (a + 1))
    raise err
old = json.load(open(sys.argv[1]))["aosp"]; new = json.load(open(sys.argv[2])); out = {}
for p, d in new.items():
    for ref, sha in d.get("tracked", {}).items():
        o = old.get(p, {}).get("tracked", {}).get(ref)
        if not o or o == sha: continue
        key = f"{p} {ref}"; commits, nxt, errs = [], None, []
        try:
            while True:
                u = f"{G}{p}/+log/{o}..{sha}?format=JSON&n=200" + (f"&s={nxt}" if nxt else "")
                j = get(u); commits += j.get("log", []); nxt = j.get("next")
                if not nxt or len(commits) > 2000: break
        except Exception as e:
            errs.append(f"log: {e}")
        res = []
        for c in commits:
            item = {"sha": c["commit"], "subject": c["message"].split("\n")[0], "message": c["message"],
                    "author": c["author"]["name"], "time": c["committer"]["time"]}
            try:
                det = get(f"{G}{p}/+/{c['commit']}?format=JSON")
                item["files"] = [f"{t['type'][0].upper()} {t.get('new_path') if t['type'] != 'delete' else t.get('old_path')}" for t in det.get("tree_diff", [])]
            except Exception as e:
                item["files_error"] = str(e)
            res.append(item)
        out[key] = {"old": o, "new": sha, "count": len(commits), "errors": errs, "commits": res}
        print(key, len(commits), "commits", errs)
json.dump(out, open(sys.argv[3], "w"), indent=1)
