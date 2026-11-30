#!/usr/bin/env python3
"""Fetch OSV entries modified after CURSOR for an ecosystem; write mobile candidates.
Usage: osv_fetch.py ECOSYSTEM CURSOR_ISO OUT_JSON [--new-only]
--new-only: keep only entries whose 'published' >= CURSOR (used for bulk-rewritten ecosystems)."""
import json, sys, re, csv, io, urllib.request, concurrent.futures as cf
eco, cursor, out = sys.argv[1:4]; new_only = "--new-only" in sys.argv
B = "https://osv-vulnerabilities.storage.googleapis.com/"
MAVEN = ("androidx.", "com.android.", "com.google.android.", "com.google.firebase.", "com.facebook.android.", "com.squareup.okhttp3", "io.reactivex.")
NPM = ("react-native", "@react-native", "@capacitor/", "cordova-", "expo-")
TXT = re.compile(r"\b(android|ios|iphone|ipad|webview|react native|flutter|xamarin|mobile app)\b", re.I)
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
    pk = [a.get("package", {}).get("name", "") for a in d.get("affected", [])]
    text = (d.get("summary", "") + " " + d.get("details", ""))
    if eco in ("Android", "Pub", "SwiftURL"): m = True
    elif eco == "Maven": m = any(p.startswith(MAVEN) for p in pk) or bool(TXT.search(text))
    elif eco == "npm": m = any(p.startswith(NPM) or p == "expo" for p in pk) or (not d["id"].startswith("MAL-") and bool(TXT.search(text)))
    else: m = False
    if m:
        keep.append({"id": d["id"], "aliases": d.get("aliases", []), "published": d.get("published"), "modified": d.get("modified"),
                     "packages": pk, "summary": d.get("summary", ""), "details": d.get("details", "")[:1500],
                     "severity": d.get("severity", []), "db": d.get("database_specific", {}),
                     "affected": [{"pkg": a.get("package"), "ranges": a.get("ranges"), "versions": (a.get("versions") or [])[:10]} for a in d.get("affected", [])],
                     "refs": [x["url"] for x in d.get("references", [])][:8]})
json.dump({"eco": eco, "cursor": cursor, "newest": newest, "scanned": len(rows), "errors": [e["id"] for e in errs], "candidates": keep}, open(out, "w"), indent=1)
print(eco, "scanned", len(rows), "kept", len(keep), "errors", len(errs), "newest", newest)
