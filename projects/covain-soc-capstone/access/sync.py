"""Run with python3 -m access.sync. Defaults to a read-only preview on consumers."""
import argparse
import fcntl
import json
import os
from pathlib import Path
import subprocess
import sys
from urllib.parse import urlsplit

from .registry import ROOT, STATE, LIVE, TEAMS, LOGIN, Hold, require, save, read, select, validate

def authentik(mode,login=None,team=None):
    if mode in ("assign","remove"):
        require(LOGIN.fullmatch(login or "") and team in TEAMS,"student and team required")
    script=Path(__file__).with_name("authentik_source.py").read_text()
    cmd=["docker","compose","exec","-T","server","ak","shell","-c",script]
    result=subprocess.run(cmd,input=json.dumps(dict(mode=mode,login=login,team=team)),
                          capture_output=True,text=True,cwd="/opt/authentik",timeout=65)
    rows=[line.split("=",1)[1] for line in result.stdout.splitlines() if line.startswith("COVAIN_RESULT=")]
    require(result.returncode==0 and len(rows)==1,"identity operation refused")
    return json.loads(rows[0])

def pull(cfg):
    import requests
    origin=cfg["roster_url"]
    u=urlsplit(origin)
    require(u.scheme=="https" and u.hostname and u.path=="/roster" and not u.username and
            not u.query and not u.fragment,"bad roster URL")
    with requests.Session() as s:
        s.trust_env=False
        r=s.get(origin,cert=(str(ROOT/"reader.crt"),str(ROOT/"reader.key")),
                verify=str(ROOT/"roster-ca.crt"),timeout=12,allow_redirects=False)
        require(r.status_code==200 and len(r.content)<2_000_000,"roster unavailable")
        return r.json()

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("mode",choices=["bootstrap","assign","remove","publish","iris","greenbone"])
    parser.add_argument("--login")
    parser.add_argument("--team",choices=sorted(TEAMS))
    parser.add_argument("--commit",action="store_true",help="explicitly allow changes")
    args=parser.parse_args()
    os.umask(0o077)
    with (STATE/"sync.lock").open("a") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        cfg=read(ROOT/"site.local.json")
        mode=args.mode
        require(cfg["mode"]==mode or (mode in ("assign","remove","bootstrap") and cfg["mode"]=="publish"),
                "wrong host")
        if mode in ("bootstrap","assign","remove"):
            require(args.commit,"change requires --commit")
            authentik(mode,args.login,args.team)
            print("Identity operation completed")
            return
        if mode=="publish":
            doc=select(authentik("publish"),cfg["reviewer_uids"])
            if args.commit:
                save(LIVE/"roster.json",doc,"www-data")
            print("Eligible identities:",len(doc["users"]))
            return
        doc=pull(cfg)
        roster=validate(doc)
        if mode=="iris":
            from .iris import reconcile
        else:
            from .greenbone import reconcile
        registry=STATE/(mode+".json")
        managed=read(registry) if registry.exists() else {}
        if not args.commit:
            print("Desired:",len(roster),"Managed:",len(managed),
                  "New:",len(roster.keys()-managed.keys()),"Absent:",len(managed.keys()-roster.keys()))
            return
        require(doc["ts"] >= (read(STATE/"watermark.json") if (STATE/"watermark.json").exists() else 0),
                "older roster rejected")
        save(STATE/"watermark.json",doc["ts"])
        def persist():
            save(registry,managed)
        active=reconcile(cfg,roster,managed,persist)
        validate(doc)
        save(LIVE/"active.json",{"ts":doc["ts"],"active":active},"covain-web")
        print("Eligible:",len(roster),"Active:",len(active),"Held:",len(roster)-len(active))

if __name__=="__main__":
    try:
        main()
    except Exception as exc:
        print("Sync stopped:",str(exc) if isinstance(exc,Hold) else type(exc).__name__,file=sys.stderr)
        sys.exit(1)
