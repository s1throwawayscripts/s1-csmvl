#!/usr/bin/env python3
"""Parse a saved Android Security Bulletin HTML page into CVE rows per section.
Usage: asb_parse.py HTML_FILE [OUT_JSON]
Row: section (h3 text), cve, references (AOSP commit links / bug ids), type, severity, updated_versions.
Analysis only: HTML parsed as text."""
import json, re, sys, html
s = open(sys.argv[1], encoding="utf-8", errors="replace").read()
s = re.sub(r"<script.*?</script>|<style.*?</style>", " ", s, flags=re.S)
pub = re.search(r"Published\s+([A-Z][a-z]+ \d+, \d{4})", re.sub(r"<[^>]+>", " ", s))
rows, section = [], ""
for m in re.finditer(r"<h[23][^>]*>(.*?)</h[23]>|<tr[^>]*>(.*?)</tr>", s, flags=re.S):
    if m.group(1) is not None:
        section = html.unescape(re.sub(r"<[^>]+>", "", m.group(1))).strip(); continue
    tr = m.group(2)
    cells = re.findall(r"<t[dh][^>]*>(.*?)</t[dh]>", tr, flags=re.S)
    if not cells: continue
    txt = [html.unescape(re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", c))).strip() for c in cells]
    if not re.match(r"CVE-\d{4}-\d+", txt[0]): continue
    links = re.findall(r'href="([^"]+)"', cells[1]) if len(cells) > 1 else []
    rows.append({"section": section, "cve": txt[0], "refs_text": txt[1] if len(txt) > 1 else "", "ref_links": links,
                 "type": txt[2] if len(txt) > 2 else "", "severity": txt[3] if len(txt) > 3 else "",
                 "extra": txt[4:]})
out = {"published": pub.group(1) if pub else None, "rows": rows}
if len(sys.argv) > 2: json.dump(out, open(sys.argv[2], "w"), indent=1)
print("published", out["published"], "rows", len(rows))
for r in rows: print(f'{r["section"][:28]:28} {r["cve"]:18} {r["type"]:5} {r["severity"]:9} {r["refs_text"][:40]:40} {" ".join(r["extra"])[:40]}')
