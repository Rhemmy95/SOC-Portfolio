"""Provision per-person Greenbone readers and manage only explicitly owned task grants."""
import secrets
import socket
import xml.etree.ElementTree as ET
from uuid import UUID
from .registry import ROOT, STAFF, TEAMS, require, same_assignment

MARK="Covain managed read access v2"

def ident(value):
    return str(UUID(value))

class Manager:
    def __init__(self,cfg):
        self.sock=socket.socket(socket.AF_UNIX)
        self.sock.settimeout(25)
        self.sock.connect(cfg["socket"])
        auth=ET.Element("authenticate")
        creds=ET.SubElement(auth,"credentials")
        ET.SubElement(creds,"username").text=cfg["manager_user"]
        ET.SubElement(creds,"password").text=(ROOT/"gvmd.secret").read_text().strip()
        self.call(auth)

    def call(self,request):
        self.sock.sendall(ET.tostring(request,encoding="utf-8"))
        parser=ET.XMLPullParser(["end"])
        size=0
        while True:
            chunk=self.sock.recv(65536)
            size+=len(chunk)
            require(chunk and size<=16*1024**2,"incomplete or oversized manager response")
            parser.feed(chunk)
            for _,element in parser.read_events():
                if element.tag==request.tag+"_response":
                    require((element.get("status") or "").startswith("2"),"manager rejected operation")
                    return element

    def listing(self,kind):
        return self.call(ET.Element("get_"+kind+"s",filter="rows=-1")).findall(kind)

    def create(self,alias,password,role):
        req=ET.Element("create_user")
        ET.SubElement(req,"name").text=alias
        ET.SubElement(req,"password").text=password
        ET.SubElement(req,"role",id=role)
        return ident(self.call(req).get("id"))

    def grant(self,user,task):
        req=ET.Element("create_permission")
        ET.SubElement(req,"name").text="get_tasks"
        for tag,uid,kind in (("subject",user,"user"),("resource",task,"task")):
            node=ET.SubElement(req,tag,id=ident(uid))
            ET.SubElement(node,"type").text=kind
        ET.SubElement(req,"comment").text=MARK
        return ident(self.call(req).get("id"))

    def revoke(self,permission):
        self.call(ET.Element("delete_permission",permission_id=ident(permission),ultimate="1"))

def readers(api):
    return {u.findtext("name"):(ident(u.get("id")),[r.get("id") for r in u.findall("role")])
            for u in api.listing("user")}

def sync(cfg,roster,managed,persist,api):
    role=ident(cfg["reader_role"])
    tasks={k:ident(v) for k,v in cfg["tasks"].items()}
    require(set(tasks)==TEAMS and len(set(tasks.values()))==3,"invalid report scopes")
    available={t.get("id") for t in api.listing("task")}
    require(set(tasks.values())<=available,"missing report task")
    people=readers(api)
    created=False
    for alias,row in roster.items():
        if alias not in people and alias not in managed:
            pw=secrets.token_urlsafe(36)+"q4!A"
            uid=api.create(alias,pw,role)
            managed[alias]=dict(id=uid,password=pw,uid=row["uid"],role=row["role"])
            persist()
            created=True
    if created:
        people=readers(api)
    active,required={},set()
    owned={v["id"] for v in managed.values()}
    for alias,row in roster.items():
        info=managed.get(alias)
        if not info or not same_assignment(info,row) or people.get(alias)!=(info["id"],[role]):
            continue
        active[row["uid"]]=dict(row,password=info["password"])
        wanted=tasks.values() if row["role"]==STAFF else [tasks[row["role"]]]
        required.update((info["id"],task) for task in wanted)
    have=set()
    conflicts=set()
    for p in api.listing("permission"):
        if (p.findtext("name")!="get_tasks" or p.findtext("resource/type")!="task"
                or p.findtext("subject/type")!="user"):
            continue
        pair=(p.find("subject").get("id"),p.find("resource").get("id"))
        if pair[0] not in owned:
            continue
        if pair not in required:
            if p.findtext("comment")==MARK:
                api.revoke(p.get("id"))
            else:
                conflicts.add(pair[0])
        else:
            have.add(pair)
    added=[]
    try:
        for user,task in sorted(required-have):
            if user not in conflicts:
                added.append(api.grant(user,task))
    except Exception:
        for grant in reversed(added):
            api.revoke(grant)
        raise
    return {k:v for k,v in active.items() if managed[v["alias"]]["id"] not in conflicts}

def reconcile(cfg,roster,managed,persist):
    api=Manager(cfg)
    try:
        return sync(cfg,roster,managed,persist,api)
    finally:
        api.sock.close()
