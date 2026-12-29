"""Offline tests. All names, sessions, IDs and credentials are disposable fixtures."""
from pathlib import Path
from types import SimpleNamespace
import json
import secrets
import sys
import tempfile
import unittest
from uuid import UUID
import xml.etree.ElementTree as ET
from urllib3._collections import HTTPHeaderDict

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from access import greenbone, iris
from access.registry import Hold, select, validate, bind
from access.render import render
from access.web import create_app
from access.greenbone_web import MARKER
from automation.job_http import decision
from automation.setup_jobs import provision, script

def load(file):
    return json.loads((ROOT/"access"/file).read_text())

def person(i,group):
    return dict(uid=f"{i:064x}",login=f"learner-{i}",alias=f"cv-{i:020x}",
                groups=[group],active=True,admin=False)

def roster():
    return select([person(1,"G1"),person(2,"G2"),person(3,"G3"),person(4,"Reviewers")],
                  [person(4,"Reviewers")["uid"]])

def snapshot():
    d=roster()
    return {"active":{u["uid"]:u for u in d["users"]},"ts":d["ts"]}

def headers(user,origin=None):
    h={"X-CV-UID":user["uid"],"X-CV-User":user["login"],"X-CV-Groups":user["role"]}
    if origin:
        h["Origin"]=origin
    return h

class Scope(unittest.TestCase):
    def test_exclusions(self):
        rows=[person(1,"G1"),dict(person(2,"G2"),active=False),dict(person(3,"G1"),admin=True),
              dict(person(4,"G2"),groups=["G2","G1"]),person(5,"Reviewers"),
              person(6,"Reviewers"),person(7,"NoAccess")]
        x=select(rows,[rows[5]["uid"]])
        self.assertEqual([v["login"] for v in x["users"]],["learner-1","learner-6"])

    def test_replay_and_collision(self):
        d=roster()
        with self.assertRaises(Hold):
            validate(d,d["ts"]+361)
        with self.assertRaises(Hold):
            validate(d,d["ts"]-31)
        d["users"].append(d["users"][0])
        with self.assertRaises(Hold):
            validate(d)

    def test_binding(self):
        doc=snapshot()
        for account in doc["active"].values():
            h=headers(account)
            self.assertEqual(bind(doc,h),account)
            for key in h:
                with self.assertRaises(Hold):
                    bind(doc,{**h,key:"different"})
        with self.assertRaises(Hold):
            bind(doc,h,doc["ts"]+361)

    def test_render(self):
        zone="training.example.org"
        for node in ("iris","wazuh","openvas"):
            body=render(node,zone)
            self.assertIn("ssl_verify_client on",body)
            self.assertIn("location = /check",body)
            self.assertEqual("alias /run/covain-access/roster.json" in body,node=="wazuh")
            if node!="wazuh":
                self.assertIn("proxy_set_header X-CV-UID $cv_id;",body)
                self.assertIn("auth_request /outpost",body)
        with self.assertRaises(ValueError):
            render("iris","wrong / host")

class FakeIris:
    def __init__(self):
        self.people={}
        self.actions=[]
    def list(self):
        return self.people
    def call(self,method,path="",**data):
        self.actions.append(path)
        if not path:
            assert data["user_active"] is False and not data["user_isadmin"]
            user=dict(user_login=data["user_login"],user_id=len(self.people)+10,user_active=False)
            self.people[data["user_login"]]=user
            return user
        _,uid,action=path.split("/")
        row=next(p for p in self.people.values() if p["user_id"]==int(uid))
        if action in ("activate","deactivate"):
            row["user_active"]=action=="activate"
        else:
            row["user_"+action]=[{action[:-1]+"_id":i} for i in data[action]]

class IrisTests(unittest.TestCase):
    def setUp(self):
        self.cfg=load("iris.example.json")
        self.api=FakeIris()
        self.rows=validate(roster())
        self.managed={}
    def run_sync(self,check=lambda cfg,jobs:{j["id"] for j in jobs}):
        return iris.sync(self.cfg,self.rows,self.managed,lambda:None,self.api,check)
    def test_hold_before_activation_and_replay(self):
        self.assertFalse(self.run_sync(lambda c,j:set()))
        self.assertTrue(all(not u["user_active"] for u in self.api.people.values()))
        self.assertEqual(len(self.run_sync()),4)
        before=list(self.api.actions)
        self.assertEqual(len(self.run_sync()),4)
        self.assertEqual(before,self.api.actions)
    def test_transfer_and_offboard(self):
        self.run_sync()
        first,second=list(self.rows)[:2]
        self.rows.pop(first)
        self.rows[second]["role"]="G1"
        self.assertEqual(len(self.run_sync()),2)
        self.assertFalse(self.api.people[first]["user_active"])
        self.assertFalse(self.api.people[second]["user_active"])
    def test_unmanaged_account_and_demo(self):
        self.api.people[next(iter(self.rows))]={"user_id":1,"user_active":True}
        self.assertEqual(len(self.run_sync()),3)
        self.assertNotIn("/1/deactivate",self.api.actions)
        self.cfg["scopes"]["G1"]["cases"].append(1)
        with self.assertRaises(Hold):
            self.run_sync()

def uuid(i):
    return str(UUID(int=i))

class FakeGvm:
    def __init__(self):
        self.rows={"user":[],"permission":[],"task":[ET.Element("task",id=uuid(i)) for i in (1,2,3)]}
        self.n=100
    def listing(self,k):
        return list(self.rows[k])
    def create(self,alias,password,role):
        self.n+=1
        u=ET.Element("user",id=uuid(self.n))
        ET.SubElement(u,"name").text=alias
        ET.SubElement(u,"role",id=role)
        self.rows["user"].append(u)
        return u.get("id")
    def grant(self,user,task):
        self.n+=1
        p=ET.Element("permission",id=uuid(self.n))
        ET.SubElement(p,"name").text="get_tasks"
        ET.SubElement(p,"comment").text=greenbone.MARK
        for tag,uid,kind in [("subject",user,"user"),("resource",task,"task")]:
            ET.SubElement(ET.SubElement(p,tag,id=uid),"type").text=kind
        self.rows["permission"].append(p)
        return p.get("id")
    def revoke(self,pid):
        self.rows["permission"]=[p for p in self.rows["permission"] if p.get("id")!=pid]

class GreenboneTests(unittest.TestCase):
    def setUp(self):
        self.cfg={"reader_role":uuid(99),"tasks":{f"G{i}":uuid(i) for i in (1,2,3)}}
        self.rows=validate(roster())
        self.managed={}
        self.api=FakeGvm()
    def sync(self):
        return greenbone.sync(self.cfg,self.rows,self.managed,lambda:None,self.api)
    def test_report_grants_and_revocation(self):
        self.assertEqual(len(self.sync()),4)
        self.sync()
        self.assertEqual(len(self.api.rows["permission"]),6)
        self.rows.pop(list(self.rows)[-1])
        self.assertEqual(len(self.sync()),3)
        self.assertEqual(len(self.api.rows["permission"]),3)
    def test_foreign_grant_blocks_access(self):
        self.sync()
        alias=next(iter(self.rows))
        self.api.grant(self.managed[alias]["id"],uuid(2))
        self.api.rows["permission"][-1].find("comment").text="Other system"
        self.assertNotIn(self.rows[alias]["uid"],self.sync())
        self.assertEqual(len(self.api.rows["permission"]),7)

class GSA:
    def __init__(self):
        self.sid=secrets.token_hex(24)
        self.calls=[]
    def fetch(self,method,target,headers,body):
        self.calls.append((method,target,headers,body))
        h=HTTPHeaderDict({"Content-Type":"text/plain"})
        if target=="/login":
            h.add("Set-Cookie","GSAD_SID="+self.sid+"; Secure; HttpOnly")
        return SimpleNamespace(status=200,headers=h,data=b"<head></head>")

class GatewayTests(unittest.TestCase):
    def setUp(self):
        self.cfg=load("gsad.example.json")
        self.doc=snapshot()
        self.u,self.v=list(self.doc["active"].values())[:2]
        self.u["password"]=secrets.token_urlsafe(30)
        self.backend=GSA()
        self.client=create_app(self.cfg,lambda:self.doc,self.backend).test_client()
    def req(self,path,user=None,data=None,origin=None):
        return self.client.open(path,headers=headers(user or self.u,origin or self.cfg["origin"]),
            base_url=self.cfg["origin"],method="POST" if data is not None else "GET",data=data)
    def test_isolated_sessions(self):
        self.assertIn(b"cv/launch.js",self.req("/").data)
        self.assertEqual(self.req("/gmp").status_code,401)
        res=self.req("/login",data=dict(login=self.u["alias"],password=MARKER))
        self.assertEqual(res.status_code,200)
        self.assertNotIn(self.backend.sid,str(res.headers))
        self.assertNotIn(self.u["password"],str(res.headers)+str(res.data))
        self.assertIn(self.u["password"].encode(),self.backend.calls[-1][3])
        self.assertTrue(self.req("/cv/who").json["active"])
        self.assertEqual(self.req("/gmp",self.v).status_code,401)
        self.assertEqual(self.req("/gmp").status_code,200)
        self.assertEqual(self.backend.calls[-1][2]["Cookie"],"GSAD_SID="+self.backend.sid)
        self.req("/logout")
        self.assertEqual(self.req("/gmp").status_code,401)
    def test_no_fallback(self):
        self.assertEqual(self.req("/login",data={"login":"admin","password":"x"}).status_code,403)
        self.assertEqual(self.req("/login",data={},origin="https://other.invalid").status_code,403)
        self.doc["ts"]-=361
        self.assertEqual(self.req("/cv/who").status_code,403)
        self.assertEqual(self.backend.calls,[])

class PortalTests(unittest.TestCase):
    def test_scope_and_job_ids(self):
        cfg=load("portal.example.json")
        log=[]
        doc=snapshot()
        class Fake:
            def call(self,path,data=None):
                log.append((path,data))
                return {"id":1,"status":"running"}
        with tempfile.TemporaryDirectory() as tmp:
            cfg["history"]=str(Path(tmp)/"test.db")
            client=create_app(cfg,lambda:doc,Fake()).test_client()
            for row in doc["active"].values():
                member=row["role"]
                for team in ("G1","G2","G3"):
                    opts=dict(base_url=cfg["origin"],headers=headers(row,cfg["origin"]))
                    allowed=member in (team,"Reviewers")
                    self.assertEqual(client.get(f"/{team}/",**opts).status_code,200 if allowed else 403)
                    self.assertEqual(client.post(f"/{team}/apply",**opts).status_code,403)
                    if member!="Reviewers":
                        self.assertEqual(client.post(f"/{team}/check",**opts).status_code,303 if allowed else 403)
            self.assertEqual([d["template_id"] for _,d in log if d],[1,3,5])
    def test_fixed_host_verbs(self):
        self.assertIsNone(decision("unmanaged","/check",True))
        self.assertIsNone(decision("covain-iris","/apply",False))
        self.assertIsNone(decision("covain-iris","/check?anything",True))
        self.assertEqual(decision("covain-openvas","/check",False)[1:],["G2","check"])
        with self.assertRaises(ValueError):
            script("bad string","G2","check")
    def test_project_create_and_replay(self):
        state={}
        def api(path,data=None):
            rows=state.setdefault(path,[])
            if data is None:
                return rows
            rows.append(dict(id=len(rows)+1,**data))
            return rows[-1]
        result=provision(api)
        self.assertEqual(result,provision(api))
        self.assertEqual(len(state["/projects"]),3)
        self.assertTrue(all(len(state[f"/project/{i}/templates"])==2 for i in (1,2,3)))
