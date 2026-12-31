#!/usr/bin/env python3
"""Fetch Gitiles commit logs for tracked AOSP branches whose SHA moved.
Usage: aosp_log.py STATE_JSON AOSP_REFS_OUT_JSON OUT_JSON  (run before state.json is updated)"""
import json,sys,urllib.request,re
st=json.load(open(sys.argv[1]))['aosp']; a=json.load(open(sys.argv[2])); out={}
G="https://android.googlesource.com/"
def get(u):
  t=urllib.request.urlopen(urllib.request.Request(u,headers={"User-Agent":"mobile-vuln-watch"}),timeout=120).read().decode()
  return json.loads(t[t.index("\n")+1:])
for p,r in a.items():
  for b,new in r['tracked'].items():
    old=st[p]['tracked'].get(b)
    if old and old!=new:
      commits=[];u=f"{G}{p}/+log/{old}..{new}?format=JSON&n=500"
      try:
        while u:
          d=get(u); commits+=d['log']; u=f"{G}{p}/+log/{old}..{new}?format=JSON&n=500&s={d['next']}" if d.get('next') else None
      except Exception as e: commits.append({'error':str(e)})
      out[f"{p} {b}"]=[{'sha':c.get('commit'),'msg':c.get('message',''),'error':c.get('error')} for c in commits]
      print(p,b,len(commits))
json.dump(out,open(sys.argv[3],'w'),indent=1)
