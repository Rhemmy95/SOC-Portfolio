"""Create a fixed local Git repository for Semaphore. Provision templates only with --provision."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import requests

ROOT=Path("/opt/covain/runner/jobs")

def script(zone,team,mode):
    if not re.fullmatch(r"[a-z0-9][a-z0-9.-]*\.[a-z]{2,}",zone) or team not in ("G1","G2","G3") or mode not in ("check","apply"):
        raise ValueError("bad fixed template")
    return f"""#!/bin/sh
set -eu
cd /opt/covain/runner/tls
exec curl --silent --show-error --fail-with-body --noproxy '*' --max-time 145 --cacert server-ca.crt \\
  --cert runner.crt --key runner.key -X POST -H 'Content-Length: 0' https://job-{team.lower()}.{zone}:9448/{mode}
"""

def create(zone):
    ROOT.mkdir(parents=True,exist_ok=False)
    for i in range(1,4):
        for mode in ("check","apply"):
            f=ROOT/f"g{i}-{mode}.sh"
            f.write_text(script(zone,"G"+str(i),mode))
            f.chmod(0o755)
    for args in (["init","-b","main"],["add","--","."],
                 ["-c","user.email=operator@lab.invalid","-c","user.name=Covain","commit","-m","Approved fixed lab jobs"]):
        subprocess.run(["git",*args],cwd=ROOT,check=True)

def provision(api):
    mapping={}
    for num in range(1,4):
        name="Covain G"+str(num)
        projects=[x for x in api("/projects") if x["name"]==name]
        if len(projects)>1:
            raise ValueError("ambiguous project")
        project=projects[0] if projects else api("/projects",{"name":name,"max_parallel_tasks":1})
        pid=int(project["id"])
        base=f"/project/{pid}/"
        def ensure(path,label,**attributes):
            matches=[x for x in api(base+path) if x["name"]==label]
            if len(matches)>1:
                raise ValueError("ambiguous item")
            if matches:
                obj=matches[0]
                for k in ("git_url","git_branch","playbook","app","repository_id","environment_id","allow_override_args_in_task"):
                    if k in attributes and obj.get(k)!=attributes[k]:
                        raise ValueError("template drift, review manually")
            else:
                obj=api(base+path,dict(project_id=pid,name=label,**attributes))
            return int(obj["id"])
        key=ensure("keys","Local",type="none")
        env=ensure("environment","Fixed",json="{}",env="{}")
        repo=ensure("repositories","Approved",git_url=str(ROOT),git_branch="main",ssh_key_id=key)
        ids={"project":pid,"case":num+4}
        for mode in ("check","apply"):
            ids[mode]=ensure("templates",f"G{num} | {mode}",app="bash",playbook=f"g{num}-{mode}.sh",
                     repository_id=repo,environment_id=env,allow_override_args_in_task=False,type="")
        mapping[f"G{num}"]=ids
    return mapping

if __name__=="__main__":
    p=argparse.ArgumentParser()
    group=p.add_mutually_exclusive_group(required=True)
    group.add_argument("--create",metavar="DNS_SUFFIX")
    group.add_argument("--provision",action="store_true")
    args=p.parse_args()
    if args.create:
        create(args.create)
    else:
        s=requests.Session()
        s.trust_env=False
        token=Path("/etc/covain/access/provision.token").read_text().strip()
        s.headers["Authorization"]="Bearer "+token
        def call(path,data=None):
            r=s.request("POST" if data else "GET","http://127.0.0.1:3000/api"+path,
                        json=data,timeout=10,allow_redirects=False)
            if r.status_code not in (200,201):
                raise RuntimeError("Semaphore returned "+str(r.status_code))
            return r.json()
        print(json.dumps(provision(call),indent=2))
