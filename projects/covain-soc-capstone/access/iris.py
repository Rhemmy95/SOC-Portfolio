"""IRIS 3.0.0 account adapter. Enable identities only after the local authorization check."""
from pathlib import Path
import json
import secrets
import subprocess
from urllib.parse import urlsplit

import requests
from .registry import ROOT, STAFF, TEAMS, ROLES, require, same_assignment

class Users:
    def __init__(self,cfg):
        origin=urlsplit(cfg["iris"])
        require(origin.scheme=="https" and origin.hostname and not origin.username and
                not origin.query and not origin.fragment and origin.path in ("","/"),"invalid IRIS origin")
        self.url=cfg["iris"].rstrip("/")+"/api/v2/manage/users"
        self.s=requests.Session()
        self.s.trust_env=False
        self.s.verify=str(ROOT/"iris-ca.crt")
        self.s.headers["Authorization"]="Bearer "+(ROOT/"iris.token").read_text().strip()

    def call(self,method,path="",**data):
        r=self.s.request(method,self.url+path,json=data or None,timeout=15,allow_redirects=False)
        require(r.status_code in (200,201,204),"IRIS management request failed")
        return r.json() if r.content else {}

    def list(self):
        result={}
        for page in range(1,1001):
            data=self.call("GET","?page="+str(page))
            for user in data["data"]:
                require(user["user_login"] not in result,"duplicate IRIS identity")
                result[user["user_login"]]=user
            if page>=data["last_page"]:
                return result
        raise RuntimeError("IRIS user list truncated")

def validate_scopes(cfg):
    scopes=cfg["scopes"]
    require(set(scopes)==ROLES, "missing IRIS scopes")
    cases,customers=set(),set()
    for role in sorted(TEAMS)+[STAFF]:
        s=scopes[role]
        for key in ("groups","customers","cases"):
            ids=s[key]
            require(ids and len(ids)==len(set(ids)) and all(type(x) is int and x>0 for x in ids),
                    "invalid IRIS identifiers")
        require(1 not in s["groups"],"IRIS administrator group is not eligible")
        if role in TEAMS:
            require(len(s["customers"])==1 and not customers.intersection(s["customers"]) and
                    not cases.intersection(s["cases"]) and not set(cfg["demo_cases"]).intersection(s["cases"]),
                    "unsafe case or customer overlap")
            customers.update(s["customers"])
            cases.update(s["cases"])
        else:
            require(set(s["cases"])==cases and customers.issubset(s["customers"]),"review scope mismatch")

def verify_local(cfg,jobs):
    code=Path(__file__).with_name("iris_check.py").read_text()
    r=subprocess.run(["docker","exec","-i",cfg["container"],"python","-c",code],
                     input=json.dumps({"jobs":jobs,"demo":cfg["demo_cases"]}),text=True,
                     capture_output=True,timeout=55)
    require(r.returncode==0,"IRIS effective permission check unavailable")
    return {int(s.split("=")[1]) for s in r.stdout.splitlines() if s.startswith("CV_READY=")}

def sync(cfg,roster,managed,persist,api,check):
    validate_scopes(cfg)
    people=api.list()
    jobs=[]
    held=set()
    # Never adopt an existing account by matching a name alone.
    for alias,owned in managed.items():
        user=people.get(alias)
        if not user or user["user_id"]!=owned["id"]:
            held.add(alias)
            continue
        desired=roster.get(alias)
        if desired is None or not same_assignment(owned,desired):
            if user["user_active"]:
                api.call("POST",f'/{owned["id"]}/deactivate')
            held.add(alias)
    for alias,row in roster.items():
        if alias in held:
            continue
        user=people.get(alias)
        scope=cfg["scopes"][row["role"]]
        if user is None:
            user=api.call("POST",user_login=alias,user_name=row["login"][:60],
                          user_email=alias+"@covain.example",user_password=secrets.token_urlsafe(36)+"!3aQ",
                          user_active=False,user_isadmin=False,user_is_service_account=False)
            require(user.get("user_active",False) is False,"API did not stage an inactive account")
            managed[alias]=dict(id=user["user_id"],uid=row["uid"],role=row["role"])
            persist()
        elif alias not in managed:
            continue
        uid=managed[alias]["id"]
        was_active=bool(user.get("user_active"))
        assigned={x["customer_id"] for x in user.get("user_customers",[])}
        groups={x["group_id"] for x in user.get("user_groups",[])}
        correct=assigned==set(scope["customers"]) and groups==set(scope["groups"])
        if was_active and not correct:
            api.call("POST",f"/{uid}/deactivate")
            continue
        if assigned and assigned!=set(scope["customers"]):
            continue
        if not assigned:
            api.call("PUT",f"/{uid}/customers",customers=scope["customers"])
        if groups!=set(scope["groups"]):
            api.call("PUT",f"/{uid}/groups",groups=scope["groups"])
        jobs.append(dict(id=uid,alias=alias,active=was_active,review=row["role"]==STAFF,scope=scope))
    ready=check(cfg,jobs) if jobs else set()
    active={}
    for job in jobs:
        uid=job["id"]
        if uid not in ready:
            if job["active"]:
                api.call("POST",f"/{uid}/deactivate")
            continue
        if not job["active"]:
            api.call("POST",f"/{uid}/activate")
        row=roster[job["alias"]]
        active[row["uid"]]=row
    return active

def reconcile(cfg,roster,managed,persist):
    return sync(cfg,roster,managed,persist,Users(cfg),verify_local)
