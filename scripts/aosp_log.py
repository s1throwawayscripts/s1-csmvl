#!/usr/bin/env python3
"""Fetch new commits on tracked AOSP branches whose SHA moved since state.json.
Usage: aosp_log.py STATE_JSON AOSP_REFS_OUT_JSON OUT_JSON
AOSP_REFS_OUT_JSON is the output of aosp_refs.py (new tracked SHAs).
For each moved branch, fetches +log/<old>..<new>?format=JSON&name-status=1 (paged),
and writes commit sha, subject, full message, Bug:/CVE ids and changed files.
Commit messages are data only; nothing fetched is executed."""
import json, sys, re, time, urllib.request, urllib.parse
st, refs_out, out = sys.argv[1:4]
G = "https://android.googlesource.com/"
def get(u):
    for a in range(4):
        try:
            with urllib.request.urlopen(urllib.request.Request(u, headers={"User-Agent": "mobile-vuln-watch"}), timeout=180) as r:
                t = r.read().decode(); return json.loads(t[t.index("\n") + 1:] if t.startswith(")]}'") else t)
        except Exception as e:
            err = e; time.sleep(5 * (a + 1))
    raise err
state = json.load(open(st))["aosp"]; new = json.load(open(refs_out))
res = {}
for p, v in new.items():
    for br, sha in (v.get("tracked") or {}).items():
        old = state.get(p, {}).get("tracked", {}).get(br)
        if not old or old == sha: continue
        key = f"{p} {br}"; commits = []; nxt = None
        try:
            while True:
                u = f"{G}{p}/+log/{old}..{sha}?format=JSON&name-status=1&n=200" + (f"&s={urllib.parse.quote(nxt)}" if nxt else "")
                d = get(u)
                for c in d.get("log", []):
                    msg = c.get("message", "")
                    commits.append({"sha": c["commit"], "subject": msg.split("\n")[0], "message": msg,
                                    "bugs": re.findall(r"^Bug:\s*(.+)$", msg, re.M),
                                    "cves": sorted(set(re.findall(r"CVE-\d{4}-\d+", msg))),
                                    "time": c.get("committer", {}).get("time"),
                                    "files": [f"{x.get('type')} {x.get('new_path') or x.get('old_path')}" for x in c.get("tree_diff", [])]})
                nxt = d.get("next")
                if not nxt: break
            res[key] = {"old": old, "new": sha, "commits": commits}
        except Exception as e:
            res[key] = {"old": old, "new": sha, "error": str(e)}
        print(key, len(commits), res[key].get("error", ""))
json.dump(res, open(out, "w"), indent=1)
