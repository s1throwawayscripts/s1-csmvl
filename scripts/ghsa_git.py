#!/usr/bin/env python3
"""GitHub reviewed advisories via the public github/advisory-database git repo
(replaces api.github.com/advisories, which is blocked in this environment).
Usage: ghsa_git.py WORKDIR CURSOR_TIME_ISO OUT_JSON [CURSOR_COMMIT]
- Shallow, blobless clone into WORKDIR/advisory-database (fresh each run is fine: ~6s).
- Changed files = commits after CURSOR_COMMIT if it's in the fetched history, else
  commits with committer date > CURSOR_TIME.
- Keeps Maven/npm/Pub/SwiftURL advisories passing the mobile filter.
Advisory JSON is parsed as data only; nothing from the clone is executed."""
import json, os, sys, subprocess, datetime as dt
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # our own scripts dir only
from mobile_filter import is_mobile, summarize

work, ctime, out = sys.argv[1:4]; ccommit = sys.argv[4] if len(sys.argv) > 4 else None
repo = os.path.join(work, "advisory-database")
ECOS = {"Maven", "npm", "Pub", "SwiftURL"}
def git(*a): return subprocess.run(["git", "-C", repo, *a], check=True, capture_output=True, text=True).stdout
since = (dt.datetime.fromisoformat(ctime.replace("Z", "+00:00")) - dt.timedelta(days=2)).strftime("%Y-%m-%d")
if not os.path.isdir(repo):
    os.makedirs(work, exist_ok=True)
    subprocess.run(["git", "clone", "-q", "--filter=blob:none", "--no-checkout", "--single-branch",
                    f"--shallow-since={since}", "https://github.com/github/advisory-database.git", repo], check=True)
head = git("rev-parse", "HEAD").strip()
in_hist = False
if ccommit:
    in_hist = subprocess.run(["git", "-C", repo, "cat-file", "-e", ccommit + "^{commit}"], capture_output=True).returncode == 0
rng = [f"{ccommit}..HEAD"] if in_hist else ["HEAD", f"--since={ctime}"]
commits = git("rev-list", *rng).split()
files = sorted({f for f in git("log", "--name-only", "--format=", *rng, "--", "advisories/github-reviewed/").splitlines() if f.endswith(".json")})
keep, errs, scanned = [], [], 0
# Prefetch all needed blobs in one request (a blobless clone otherwise fetches each file separately: very slow).
oids = []
for i in range(0, len(files), 500):
    oids += [l.split()[2] for l in git("ls-tree", "HEAD", "--", *files[i:i + 500]).splitlines() if l.split()[1] == "blob"]
if oids:
    subprocess.run(["git", "-C", repo, "-c", "fetch.negotiationAlgorithm=noop", "fetch", "-q", "origin", "--no-tags",
                    "--no-write-fetch-head", "--recurse-submodules=no", "--filter=blob:none", "--stdin"],
                   input="\n".join(oids) + "\n", text=True, capture_output=True)
for f in files:
    try: d = json.loads(git("show", f"HEAD:{f}"))
    except subprocess.CalledProcessError: continue  # deleted/moved
    except Exception as e: errs.append(f"{f}: {e}"); continue
    ecos = {a.get("package", {}).get("ecosystem") for a in d.get("affected", [])} & ECOS
    if not ecos: continue
    scanned += 1
    if any(is_mobile(d, e) for e in ecos): keep.append(summarize(d))
json.dump({"source": "github/advisory-database", "head": head, "head_time": git("log", "-1", "--format=%cI").strip(),
           "range": " ".join(rng), "cursor_commit_found": in_hist, "commits": len(commits), "files_changed": len(files),
           "scanned_in_scope": scanned, "errors": errs, "candidates": keep}, open(out, "w"), indent=1)
print(f"commits {len(commits)} files {len(files)} in-scope {scanned} kept {len(keep)} errors {len(errs)} head {head[:12]}")
