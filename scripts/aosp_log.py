#!/usr/bin/env python3
"""Fetch new commits on tracked AOSP branches whose SHA moved.
Usage: aosp_log.py STATE_JSON AOSP_REFS_OUT_JSON BULLETIN_JSON[,BULLETIN_JSON...] OUT_JSON
For each changed branch: +log/<old>..<new>?format=JSON (paginated), with per-commit
changed files (+/<sha>?format=JSON tree_diff), Bug: lines, and a bulletin match when the
commit SHA prefix appears among bulletin ref links. Data only; nothing fetched is executed."""
import json, sys, re, urllib.request
G = "https://android.googlesource.com/"
st, refs, bfiles, out = json.load(open(sys.argv[1])), json.load(open(sys.argv[2])), sys.argv[3].split(","), sys.argv[4]
def get(u):
    with urllib.request.urlopen(urllib.request.Request(u, headers={"User-Agent": "mobile-vuln-watch"}), timeout=120) as r:
        t = r.read().decode(); return json.loads(t[t.index("\n") + 1:] if t.startswith(")]}'") else t)
bl = {}
for f in bfiles:
    for row in json.load(open(f))["rows"]:
        for l in row.get("ref_links", []):
            m = re.search(r"/\+/([0-9a-f]{7,40})", l)
            if m: bl[m.group(1)[:12]] = row["cve"]
res = []
for p, r in refs.items():
    for ref, new in r.get("tracked", {}).items():
        old = st["aosp"].get(p, {}).get("tracked", {}).get(ref)
        if not old or old == new: continue
        url = f"{G}{p}/+log/{old}..{new}?format=JSON&n=500"; commits = []; err = None
        try:
            while url:
                d = get(url); commits += d.get("log", [])
                url = f"{G}{p}/+log/{old}..{new}?format=JSON&n=500&s={d['next']}" if d.get("next") else None
        except Exception as e: err = str(e)
        for c in commits:
            files = []
            try: files = [x.get("new_path") or x.get("old_path") for x in get(f"{G}{p}/+/{c['commit']}?format=JSON").get("tree_diff", [])]
            except Exception as e: files = [f"ERR {e}"]
            msg = c.get("message", "")
            res.append({"project": p, "ref": ref, "commit": c["commit"], "subject": msg.splitlines()[0] if msg else "",
                        "bugs": re.findall(r"^Bug:\s*(.+)$", msg, re.M), "merge": len(c.get("parents", [])) > 1,
                        "author_time": c.get("author", {}).get("time"), "files": files[:40], "nfiles": len(files),
                        "bulletin_cve": bl.get(c["commit"][:12]), "message": msg[:1500]})
        print(p, ref, old[:12], "->", new[:12], len(commits), "commits", err or "")
json.dump(res, open(out, "w"), indent=1)
