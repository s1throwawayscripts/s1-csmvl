#!/usr/bin/env python3
"""Fetch new commits on tracked AOSP branches whose SHA changed since state.json.
Usage: aosp_log.py REPO_ROOT AOSP_REFS_JSON OUT_JSON   (AOSP_REFS_JSON = aosp_refs.py output)
Run BEFORE updating state.json. Commit messages are stored as data only."""
import json, sys, urllib.request
G = "https://android.googlesource.com/"
root, refs_json, out_path = sys.argv[1:4]
st = json.load(open(root + "/state.json"))["aosp"]; new = json.load(open(refs_json))
def get(u):
    t = urllib.request.urlopen(urllib.request.Request(u, headers={"User-Agent": "mobile-vuln-watch"}), timeout=180).read().decode()
    return json.loads(t[t.index("\n") + 1:])
out = {}
for p, r in new.items():
    for b, sha in r.get("tracked", {}).items():
        old = st.get(p, {}).get("tracked", {}).get(b)
        if old and old != sha:
            try: logs = get(f"{G}{p}/+log/{old}..{sha}?format=JSON&n=500")["log"]
            except Exception as e: logs = [{"error": str(e)}]
            out[f"{p}|{b}"] = [{"commit": c.get("commit"), "time": c.get("committer", {}).get("time"), "msg": c.get("message")} for c in logs]
            print(p, b, len(logs))
json.dump(out, open(out_path, "w"), indent=1)
