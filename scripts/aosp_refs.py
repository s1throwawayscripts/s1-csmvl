#!/usr/bin/env python3
"""Snapshot AOSP heads/tags for watched projects and tracked branch SHAs.
Usage: aosp_refs.py REPO_ROOT OUT_JSON
Writes REPO_ROOT/state/aosp_refs/<project>.txt (sorted 'ref sha' lines) and
prints new/removed refs vs the previous snapshot into OUT_JSON."""
import json, sys, os, re, urllib.request
root, out = sys.argv[1:3]
G = "https://android.googlesource.com/"
def get(u):
    with urllib.request.urlopen(urllib.request.Request(u, headers={"User-Agent": "mobile-vuln-watch"}), timeout=180) as r:
        t = r.read().decode(); return json.loads(t[t.index("\n") + 1:] if t.startswith(")]}'") else t)
projects = [l.strip().lstrip("- ").strip() for l in open(os.path.join(root, "watchlist.yaml")).read().split("aosp_projects:")[1].split("\n\n")[0].splitlines() if l.strip().startswith("-")]
res = {}
for p in projects:
    r = {"errors": []}
    try:
        refs = {}
        for kind in ("heads", "tags"):
            d = get(f"{G}{p}/+refs/{kind}?format=JSON")
            for k, v in d.items(): refs[f"refs/{kind}/{k}"] = v.get("value", "")
        heads = [k for k in refs if k.startswith("refs/heads/")]
        def rel(n): return int(re.match(r"refs/heads/android(\d+)-", n).group(1)) if re.match(r"refs/heads/android(\d+)-", n) else 0
        maxv = max(map(rel, heads), default=0)
        tracked = [h for h in heads if h == "refs/heads/android-latest-release"
                   or re.fullmatch(r"refs/heads/android(\d+)-security-release", h) and rel(h) >= maxv - 3
                   or h == f"refs/heads/android{maxv}-release"]
        qpr = sorted((h for h in heads if re.fullmatch(rf"refs/heads/android{maxv}-qpr(\d+)-release", h)),
                     key=lambda h: int(re.search(r"qpr(\d+)", h).group(1)))
        if qpr: tracked.append(qpr[-1])  # newest quarterly platform release for the latest version
        r["tracked"] = {h: refs[h] for h in sorted(tracked)}
        f = os.path.join(root, "state", "aosp_refs", p.replace("/", "__") + ".txt")
        prev = {}
        if os.path.exists(f):
            prev = dict(l.split(" ", 1) for l in open(f).read().splitlines() if l)
            prev = {k: v.strip() for k, v in prev.items()}
            r["new_refs"] = sorted(set(refs) - set(prev)); r["removed_refs"] = sorted(set(prev) - set(refs))
        else:
            r["baseline"] = True
        os.makedirs(os.path.dirname(f), exist_ok=True)
        open(f, "w").write("".join(f"{k} {refs[k]}\n" for k in sorted(refs)))
        r["ref_count"] = len(refs)
    except Exception as e:
        r["errors"].append(str(e))
    res[p] = r; print(p, r.get("ref_count"), list(r.get("tracked", {}).keys()), r["errors"])
json.dump(res, open(out, "w"), indent=1)
