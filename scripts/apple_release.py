#!/usr/bin/env python3
"""Parse an Apple 'About the security content of ...' page (saved HTML) into entries.
Usage: apple_release.py HTML_FILE [OUT_JSON]
Each entry: component, impact, description, cves, exploited (Apple 'aware of a report' text).
Analysis only: HTML is parsed as text."""
import json, re, sys, html
s = open(sys.argv[1], encoding="utf-8", errors="replace").read()
s = re.sub(r"<script.*?</script>|<style.*?</style>", " ", s, flags=re.S)
t = html.unescape(re.sub(r"<[^>]+>", "\n", s))
lines = [l.strip() for l in t.splitlines() if l.strip()]
try: start = next(i for i, l in enumerate(lines) if l.startswith("Released "))
except StopIteration: start = 0
entries, i = [], start + 1
while i < len(lines):
    if i + 1 < len(lines) and lines[i + 1].startswith("Available for:"):
        comp = lines[i]; j = i + 2; block = []
        while j < len(lines) and not (j + 1 < len(lines) and lines[j + 1].startswith("Available for:")) and not lines[j].startswith("Published Date"):
            block.append(lines[j]); j += 1
        b = " ".join(block)
        imp = re.search(r"Impact:\s*(.*?)(?:Description:|$)", b); desc = re.search(r"Description:\s*(.*?)(?:CVE-|WebKit Bugzilla|$)", b)
        entries.append({"component": comp, "impact": imp.group(1).strip() if imp else "", "description": desc.group(1).strip() if desc else "",
                        "cves": sorted(set(re.findall(r"CVE-\d{4}-\d+", b))), "exploited": "aware of a report" in b})
        i = j
    else:
        if lines[i].startswith("Published Date"): break
        i += 1
out = {"released": lines[start] if lines else "", "entries": entries}
if len(sys.argv) > 2: json.dump(out, open(sys.argv[2], "w"), indent=1)
print(out["released"], len(entries), "entries", sum(len(e["cves"]) for e in entries), "CVEs", sum(e["exploited"] for e in entries), "exploited")
