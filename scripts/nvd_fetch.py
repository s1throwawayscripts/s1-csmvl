#!/usr/bin/env python3
"""Fetch NVD CVEs modified in [start, end] and write mobile-relevant candidates.
Usage: nvd_fetch.py START_ISO END_ISO OUT_JSON
Analysis only: filters CVEs by CPE target_sw / product and mobile keywords."""
import json, sys, time, re, urllib.request, urllib.parse, datetime as dt

START, END, OUT = sys.argv[1:4]
BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
MOBILE_SW = {"android", "iphone_os", "ipados", "ios"}
KW = re.compile(r"\b(android|ios|iphone|ipad|ipados|mobile app|android app|ios app|webview|react native|react-native|flutter|xamarin|apk|mobile sdk)\b", re.I)
MOBILE_CTX = re.compile(r"(for (android|ios|iphone|ipad)|smartphone (app|application)|(android|ios|iphone|ipad|mobile)\s+(app|application|sdk|client|version)|\bapk\b|webview|react[ -]native|flutter|xamarin|com\.[a-z0-9_]+\.[a-z0-9_.]+ (app|application))", re.I)

def windows(s, e):
    s = dt.datetime.fromisoformat(s.replace("Z", "+00:00")); e = dt.datetime.fromisoformat(e.replace("Z", "+00:00"))
    while s < e:
        n = min(s + dt.timedelta(days=100), e); yield s, n; s = n

def fmt(t): return t.strftime("%Y-%m-%dT%H:%M:%S.000Z")

def get(params):
    url = BASE + "?" + urllib.parse.urlencode(params)
    for attempt in range(5):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "mobile-vuln-watch"}), timeout=180) as r:
                return json.load(r)
        except Exception as ex:
            print("retry", attempt, ex, file=sys.stderr); time.sleep(15 * (attempt + 1))
    raise RuntimeError("NVD fetch failed: " + url)

def cpes(cve):
    for cfg in cve.get("configurations", []):
        for node in cfg.get("nodes", []):
            for m in node.get("cpeMatch", []):
                yield m

def classify(cve):
    reasons = []
    for m in cpes(cve):
        p = m["criteria"].split(":")
        vendor, prod, tsw = p[3], p[4], p[10] if len(p) > 10 else "*"
        if tsw in MOBILE_SW: reasons.append(f"cpe target_sw={tsw} ({vendor}:{prod})")
        if (vendor, prod) in {("google", "android"), ("apple", "iphone_os"), ("apple", "ipados"), ("apple", "ios")}:
            reasons.append(f"platform cpe {vendor}:{prod}")
    desc = next((d["value"] for d in cve.get("descriptions", []) if d["lang"] == "en"), "")
    if MOBILE_CTX.search(desc): reasons.append("description mobile context: " + MOBILE_CTX.search(desc).group(0))
    elif KW.search(desc): reasons.append("keyword-only: " + KW.search(desc).group(0))
    return sorted(set(reasons)), desc

total = 0; out = []
for s, e in windows(START, END):
    idx = 0
    while True:
        d = get({"lastModStartDate": fmt(s), "lastModEndDate": fmt(e), "resultsPerPage": 2000, "startIndex": idx})
        vulns = d.get("vulnerabilities", []); total += len(vulns)
        for v in vulns:
            c = v["cve"]; r, desc = classify(c)
            if r:
                m = c.get("metrics", {}); score = None
                for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                    if m.get(k):
                        cd = m[k][0]["cvssData"]; score = f"{k[10:]} {cd.get('baseScore')} {cd.get('baseSeverity', m[k][0].get('baseSeverity',''))}"; break
                out.append({"id": c["id"], "published": c.get("published"), "lastModified": c.get("lastModified"),
                            "status": c.get("vulnStatus"), "reasons": r, "desc": desc, "cvss": score,
                            "cwe": [x["value"] for w in c.get("weaknesses", []) for x in w["description"]],
                            "refs": [x["url"] for x in c.get("references", [])][:8],
                            "kev": bool(c.get("cisaExploitAdd"))})
        print(f"window {fmt(s)} idx {idx} got {len(vulns)} / {d.get('totalResults')}", file=sys.stderr)
        idx += len(vulns)
        if not vulns or idx >= d.get("totalResults", 0): break
        time.sleep(7)
    time.sleep(7)
json.dump({"total_scanned": total, "start": START, "end": END, "candidates": out}, open(OUT, "w"), indent=1)
print(f"scanned {total}, candidates {len(out)}")
