#!/usr/bin/env python3
"""Parse an Android Security Bulletin / Release Notes HTML page (saved locally) into CVE rows.
Usage: android_bulletin.py PAGE.html  (URL: source.android.com/docs/security/bulletin/YYYY/YYYY-MM-01, or bulletin/android-NN-qprN)"""
import re,html,sys,json
t=open(sys.argv[1]).read()
def clean(x): return re.sub(r'\s+',' ',html.unescape(re.sub('<[^>]+>',' ',x))).strip()
pub=re.search(r'Published[^<]*',t); print(pub.group(0) if pub else '')
# summary text
m=re.search(r'<h2[^>]*>.*?Announcements|<p>The most severe(.*?)</p>',t,re.S)
for p in re.findall(r'<p>(.*?)</p>',t,re.S)[:8]: print('P:',clean(p)[:400])
parts=re.split(r'(<h3[^>]*>.*?</h3>|<h2[^>]*>.*?</h2>)',t)
sec='';out=[]
for p in parts:
  if p.startswith('<h2') or p.startswith('<h3'): sec=clean(p); continue
  for tb in re.findall(r'<table.*?</table>',p,re.S):
    for r in re.findall(r'<tr>(.*?)</tr>',tb,re.S):
      c=[clean(x) for x in re.findall(r'<td[^>]*>(.*?)</td>',r,re.S)]
      links=re.findall(r'href="([^"]+)"',r)
      if c and c[0].startswith('CVE'): out.append({'sec':sec,'cells':c,'links':links})
for o in out: print(o['sec'],'|',' | '.join(o['cells']),'|',' '.join(l for l in o['links'] if 'googlesource' in l)[:300])
