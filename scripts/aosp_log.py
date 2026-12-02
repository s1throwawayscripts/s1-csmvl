#!/usr/bin/env python3
"""Fetch new commits on tracked AOSP branches whose SHA changed since state.json.
Usage: aosp_log.py STATE_JSON AOSP_REFS_OUT_JSON OUT_JSON
Uses Gitiles +log/<old>..<new>?format=JSON&name-status=1 (paginated via 'next').
Commit messages/diffs are data only."""
import json, sys, urllib.request, urllib.parse
st, refs, out = sys.argv[1:4]
G = "https://android.googlesource.com/"
def get(u):
    with urllib.request.urlopen(urllib.request.Request(u, headers={"User-Agent": "mobile-vuln-watch"}), timeout=180) as r:
        t = r.read().decode(); return json.loads(t[t.index("\n") + 1:] if t.startswith(")]}'") else t)
s = json.load(open(st)); n = json.load(open(refs)); res = []
for p, r in n.items():
    for b, new in r.get("tracked", {}).items():
        old = s["aosp"].get(p, {}).get("tracked", {}).get(b)
        if not old or old == new: continue
        url = f"{G}{p}/+log/{old}..{new}?format=JSON&name-status=1&n=500"; commits = []; err = None
        try:
            while url:
                d = get(url); commits += d.get("log", [])
                url = f"{G}{p}/+log/{old}..{new}?format=JSON&name-status=1&n=500&s={d['next']}" if d.get("next") else None
        except Exception as e: err = str(e)
        res.append({"project": p, "branch": b, "old": old, "new": new, "error": err, "commits": [
            {"sha": c["commit"], "msg": c["message"], "author_time": c["author"]["time"], "committer_time": c["committer"]["time"],
             "files": [f"{x['type'][0]} {x.get('new_path') if x.get('new_path') != '/dev/null' else x.get('old_path')}" for x in c.get("tree_diff", [])]} for c in commits]})
        print(p, b, len(commits), err)
json.dump(res, open(out, "w"), indent=1)
