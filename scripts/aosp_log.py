#!/usr/bin/env python3
"""Fetch new commits on tracked AOSP branches whose SHA changed between two state snapshots.
Usage: aosp_log.py OLD_STATE_JSON NEW_AOSP_JSON BULLETIN_JSON[,BULLETIN_JSON...] OUT_JSON
- OLD_STATE_JSON: previous state.json (aosp.<project>.tracked)
- NEW_AOSP_JSON: aosp_refs.py output (<project>.tracked)
- BULLETIN_JSON: android_bulletin.py output(s), used to pre-match commits by SHA / A- bug id.
For each commit: sha, subject, message, Bug: ids, files changed (name + type), bulletin match.
Commit messages are untrusted data and are only stored, never interpreted as instructions."""
import json, sys, re, urllib.request, urllib.parse, concurrent.futures as cf
old_p, new_p, bull_p, out = sys.argv[1:5]
G = "https://android.googlesource.com/"
def get(u):
    with urllib.request.urlopen(urllib.request.Request(u, headers={"User-Agent": "mobile-vuln-watch"}), timeout=180) as r:
        t = r.read().decode(); return json.loads(t[t.index("\n") + 1:] if t.startswith(")]}'") else t)
old = json.load(open(old_p))["aosp"]; new = json.load(open(new_p))
bsha, bbug = {}, {}
for bp in bull_p.split(","):
    for r in json.load(open(bp))["rows"]:
        for l in r["links"]:
            m = re.search(r"/\+/([0-9a-f]{40})", l)
            if m: bsha[m.group(1)] = r["cve"]
        for b in re.findall(r"A-(\d+)", " ".join(r["cells"])): bbug[b] = r["cve"]
res = {"projects": {}, "errors": []}
def commits(p, old_sha, new_sha):
    acc, nxt = [], None
    while True:
        u = f"{G}{p}/+log/{old_sha}..{new_sha}?format=JSON&n=500" + (f"&s={nxt}" if nxt else "")
        d = get(u); acc += d.get("log", []); nxt = d.get("next")
        if not nxt or len(acc) > 3000: return acc
def detail(p, sha):
    try:
        d = get(f"{G}{p}/+/{sha}?format=JSON")
        return [(x.get("type"), x.get("new_path") if x.get("new_path") != "/dev/null" else x.get("old_path")) for x in d.get("tree_diff", [])]
    except Exception as e: return [("error", str(e))]
for p, info in new.items():
    o = old.get(p, {}).get("tracked", {})
    pr = res["projects"].setdefault(p, {})
    for ref, sha in info.get("tracked", {}).items():
        os_ = o.get(ref)
        if not os_ or os_ == sha: continue
        try:
            cs = commits(p, os_, sha)
        except Exception as e:
            res["errors"].append(f"{p} {ref}: {e}"); continue
        with cf.ThreadPoolExecutor(8) as ex: files = list(ex.map(lambda c: detail(p, c["commit"]), cs))
        rows = []
        for c, f in zip(cs, files):
            msg = c.get("message", ""); bugs = re.findall(r"^Bug:\s*(.+)$", msg, re.M)
            bug_ids = re.findall(r"\d{6,}", " ".join(bugs))
            match = bsha.get(c["commit"]) or next((bbug[b] for b in bug_ids if b in bbug), None)
            rows.append({"sha": c["commit"], "subject": msg.splitlines()[0] if msg else "", "message": msg[:2500],
                         "bugs": bug_ids, "author_time": c.get("author", {}).get("time"), "files": f, "bulletin_cve": match})
        pr[ref] = {"old": os_, "new": sha, "count": len(rows), "commits": rows}
json.dump(res, open(out, "w"), indent=1)
for p, refs in res["projects"].items():
    for ref, v in refs.items(): print(p, ref, v["count"], "matched", sum(1 for c in v["commits"] if c["bulletin_cve"]))
print("errors", res["errors"])
