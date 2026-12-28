#!/usr/bin/env python3
"""Parse an Apple security-content page (support.apple.com/en-us/<id>) into entries.
Usage: apple_parse.py HTML_FILE [HTML_FILE...] > out.json
Each entry: page, component (h3), impact, description, cves, exploited (Apple 'aware of a report')."""
import re, html, json, sys
res = []
for f in sys.argv[1:]:
    t = open(f, encoding="utf-8", errors="replace").read()
    title = re.search(r"<h1[^>]*>(.*?)</h1>", t, re.S)
    parts = re.split(r"<h3[^>]*>(.*?)</h3>", t)
    for i in range(1, len(parts) - 1, 2):
        comp = html.unescape(re.sub(r"<[^>]+>", "", parts[i])).strip()
        body = re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", parts[i + 1])))
        body = body.split("Published Date")[0].split("Information about products not manufactured")[0]
        imp = re.search(r"Impact: (.*?)(?= Description:|$)", body)
        desc = re.search(r"Description: (.*?)(?= (?:WebKit Bugzilla|CVE-\d)|$)", body)
        cves = sorted(set(re.findall(r"CVE-\d{4}-\d+", body)))
        if not cves: continue
        imptxt = imp.group(1).strip() if imp else ""
        res.append({"page": f.rsplit("/", 1)[-1], "title": html.unescape(re.sub(r"<[^>]+>", "", title.group(1))).strip() if title else "",
                    "component": comp, "impact": imptxt, "description": desc.group(1).strip() if desc else "", "cves": cves,
                    "exploited": bool(re.search(r"aware of a report|may have been exploited", body, re.I))})
json.dump(res, sys.stdout, indent=1, ensure_ascii=False)
