#!/usr/bin/env python3
"""Fetch OSV entries modified after CURSOR for an ecosystem; write mobile candidates.
Usage: osv_fetch.py ECOSYSTEM CURSOR_ISO OUT_JSON [--new-only]
--new-only: keep only entries whose 'published' >= CURSOR (used for bulk-rewritten ecosystems)."""
import json, sys, os, csv, io, urllib.request, concurrent.futures as cf
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # our own scripts dir only
from mobile_filter import is_mobile, summarize
eco, cursor, out = sys.argv[1:4]; new_only = "--new-only" in sys.argv
B = "https://osv-vulnerabilities.storage.googleapis.com/"
def get(u):
    with urllib.request.urlopen(urllib.request.Request(u, headers={"User-Agent": "mobile-vuln-watch"}), timeout=120) as r: return r.read()
rows = [r for r in csv.reader(io.StringIO(get(B + eco + "/modified_id.csv").decode())) if r and r[0] > cursor]
newest = max((r[0] for r in rows), default=None)
def one(r):
    try: return json.loads(get(B + eco + "/" + r[1] + ".json"))
    except Exception as e: return {"id": r[1], "_error": str(e)}
with cf.ThreadPoolExecutor(16) as ex: docs = list(ex.map(one, rows))
keep, errs = [], []
for d in docs:
    if "_error" in d: errs.append(d); continue
    if new_only and d.get("published", "") < cursor: continue
    if is_mobile(d, eco): keep.append(summarize(d))
json.dump({"eco": eco, "cursor": cursor, "newest": newest, "scanned": len(rows), "errors": [e["id"] for e in errs], "candidates": keep}, open(out, "w"), indent=1)
print(eco, "scanned", len(rows), "kept", len(keep), "errors", len(errs), "newest", newest)
