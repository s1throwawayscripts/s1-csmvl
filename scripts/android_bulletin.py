#!/usr/bin/env python3
"""Parse an Android Security Bulletin HTML page (already downloaded) into JSON rows.
Usage: android_bulletin.py BULLETIN_HTML OUT_JSON
Bulletin URL pattern (2026+): https://source.android.com/docs/security/bulletin/YYYY/YYYY-MM-01
Rows: section (h2/h3 component heading), patch level, cve, refs (A-/bug ids), links (AOSP/other
commit URLs), type, severity, versions/component. HTML is parsed as data only."""
import json, re, sys, html
from html.parser import HTMLParser

src, out = sys.argv[1:3]

class P(HTMLParser):
    def __init__(s):
        super().__init__(); s.rows = []; s.sec = None; s.level = None; s.inh = False; s.htxt = ""
        s.row = None; s.cell = None; s.links = []; s.skip = 0
    def handle_starttag(s, t, a):
        a = dict(a)
        if t in ("script", "style"): s.skip += 1
        if t in ("h2", "h3", "h4"): s.inh = True; s.htxt = ""
        if t == "tr": s.row = []; s.links = []
        if t in ("td", "th") and s.row is not None: s.cell = ""
        if t == "a" and s.row is not None and a.get("href"): s.links.append(a["href"])
    def handle_endtag(s, t):
        if t in ("script", "style"): s.skip -= 1
        if t in ("h2", "h3", "h4") and s.inh:
            s.inh = False; h = re.sub(r"\s+", " ", s.htxt).strip()
            m = re.search(r"(\d{4}-\d{2}-\d{2}) security patch level", h)
            if m: s.level = m.group(1)
            elif h: s.sec = h
        if t in ("td", "th") and s.cell is not None: s.row.append(re.sub(r"\s+", " ", s.cell).strip()); s.cell = None
        if t == "tr" and s.row is not None:
            if s.row and re.match(r"CVE-\d{4}-\d+", s.row[0]):
                s.rows.append({"section": s.sec, "patch_level": s.level, "cve": s.row[0], "cells": s.row[1:],
                               "links": [l for l in s.links if "googlesource" in l or "git" in l or "commit" in l]})
            s.row = None
    def handle_data(s, d):
        if s.skip: return
        if s.inh: s.htxt += d
        if s.cell is not None: s.cell += d

p = P(); p.feed(open(src, encoding="utf-8", errors="replace").read())
t = html.unescape(open(src, encoding="utf-8", errors="replace").read())
pub = re.search(r"Published ([A-Z][a-z]+ \d+, \d{4})(?:\s*\|\s*Updated ([A-Z][a-z]+ \d+, \d{4}))?", re.sub(r"<[^>]+>", " ", t))
json.dump({"published": pub.group(1) if pub else None, "updated": pub.group(2) if pub else None, "rows": p.rows},
          open(out, "w"), indent=1)
print("rows", len(p.rows), "published", pub.group(0) if pub else None)
