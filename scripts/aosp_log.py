import json,sys,urllib.request
G="https://android.googlesource.com/"
def get(u):
    t=urllib.request.urlopen(urllib.request.Request(u,headers={"User-Agent":"mobile-vuln-watch"}),timeout=180).read().decode()
    return json.loads(t[t.index("\n")+1:])
a=json.load(open(sys.argv[1])); s=json.load(open(sys.argv[2]))['aosp']; out={}
for p,r in a.items():
    for h,v in r.get('tracked',{}).items():
        o=s.get(p,{}).get('tracked',{}).get(h)
        if o and o!=v:
            commits=[]; u=f"{G}{p}/+log/{o}..{v}?format=JSON&n=500&name-status=1"
            d=get(u); commits=d.get('log',[])
            out[f"{p}@{h}"]=[{"sha":c['commit'],"subject":c['message'].splitlines()[0],"msg":c['message'],"files":[f.get('new_path') or f.get('old_path') for f in c.get('tree_diff',[])],"author_time":c['author']['time'],"parents":len(c.get('parents',[]))} for c in commits]
            print(p,h,len(commits),'next' in d)
json.dump(out,open(sys.argv[3],'w'),indent=1)
