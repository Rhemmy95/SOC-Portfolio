"""Exchange a verified identity for its own read-only GSAD session, never a shared admin."""
from http.cookies import SimpleCookie
from pathlib import Path
import re
import secrets
import threading
import time
import urllib3

from flask import request, Response, abort, jsonify
from .registry import ALIAS, require

COOKIE="__Host-cvgb"
MARKER="covain-managed-session"
TTL=900
MAX_AGE=3600

class LocalGSA:
    def __init__(self,config):
        fp=config["gsad_sha256"].replace(":","")
        require(re.fullmatch("[a-fA-F0-9]{64}",fp),"missing server pin")
        # Local Greenbone ships a private certificate. Pin the complete leaf certificate.
        self.pool=urllib3.HTTPSConnectionPool("127.0.0.1",443,maxsize=8,
            cert_reqs="CERT_NONE",assert_fingerprint=fp,timeout=25,retries=False)

    def fetch(self,method,target,headers,body):
        return self.pool.urlopen(method,target,headers=headers,body=body,
                                 redirect=False,decode_content=True)

def attach(app,config,transport):
    backend=transport or LocalGSA(config)
    origin=config["origin"]
    sessions={}
    last={}
    lock=threading.Lock()
    portal=Path(__file__).with_name("launch.js").read_bytes()

    @app.route("/",defaults={"route":""},methods=["GET","POST"])
    @app.route("/<path:route>",methods=["GET","POST"])
    def gateway(route):
        entry=request.member
        alias=entry["alias"]
        if not ALIAS.fullmatch(alias):
            abort(403)
        key=(entry["uid"],alias,entry["role"])
        handle=request.cookies.get(COOKIE,"")
        now=time.monotonic()
        with lock:
            for name,entry_state in list(sessions.items()):
                if entry_state[2]<=now or entry_state[3]<=now:
                    sessions.pop(name)
            current=sessions.get(handle)
            if current and current[0]!=key:
                current=None
        if route=="cv/who" and request.method=="GET":
            return jsonify(user=alias,active=bool(current))
        if route=="cv/launch.js" and request.method=="GET":
            return Response(portal,content_type="application/javascript")
        if not re.fullmatch(r"[a-zA-Z0-9_./@+-]*",route) or ".." in route.split("/") or "//" in route:
            abort(400)
        if request.method not in ("GET","POST"):
            abort(405)
        target="/"+route
        api=route.split("/")[0] in {"login","logout","gmp","system_report","refresh_token"}
        login=route=="login"
        headers={"Host":origin[8:],"Accept":request.headers.get("Accept","*/*"),
                 "User-Agent":request.headers.get("User-Agent","Covain"),"Accept-Encoding":"identity"}
        body=None
        if login:
            if request.method!="POST" or request.content_length is None or request.content_length>4096:
                abort(403)
            if request.form.get("login",request.form.get("username"))!=alias or request.form.get("password")!=MARKER:
                abort(403)
            with lock:
                if now-last.get(key,-10)<3:
                    abort(429)
                last[key]=now
            body,headers["Content-Type"]=urllib3.encode_multipart_formdata(
                {"login":alias,"password":entry["password"]})
        elif api:
            if not current:
                abort(401)
            headers["Cookie"]="GSAD_SID="+current[1]
            if request.method=="POST":
                body=request.get_data()
                headers["Content-Type"]=request.content_type or "application/octet-stream"
        elif request.method!="GET":
            abort(403)
        if not login and request.query_string:
            target+="?"+request.query_string.decode("ascii")
        reply=backend.fetch(request.method,target,headers,body)
        safe={k:v for k,v in reply.headers.items() if k.lower() in
              ("content-type","content-disposition","content-security-policy","x-frame-options")}
        data=reply.data
        if 300<=reply.status<400:
            location=reply.headers.get("Location","")
            if not location.startswith("/") or location.startswith("//") or "\\" in location:
                abort(502)
            safe["Location"]=location
        if route in ("","index.html") and reply.status==200:
            if b"<head>" not in data:
                abort(502)
            data=data.replace(b"<head>",b'<head><script defer src="/cv/launch.js"></script>',1)
        res=Response(data,status=reply.status,headers=safe)
        if login:
            jar=SimpleCookie()
            for line in reply.headers.getlist("Set-Cookie"):
                jar.load(line)
            if reply.status!=200 or "GSAD_SID" not in jar or not jar["GSAD_SID"].value:
                abort(502)
            fresh=secrets.token_urlsafe(32)
            with lock:
                if current:
                    sessions.pop(handle,None)
                sessions[fresh]=(key,jar["GSAD_SID"].value,now+TTL,now+MAX_AGE)
            res.set_cookie(COOKIE,fresh,secure=True,httponly=True,samesite="Strict",path="/",max_age=MAX_AGE)
            print("Greenbone login",alias,flush=True)
        elif route=="logout":
            with lock:
                sessions.pop(handle,None)
            res.delete_cookie(COOKIE,path="/",secure=True,httponly=True,samesite="Strict")
        elif api and current:
            with lock:
                if handle in sessions:
                    sessions[handle]=(key,current[1],min(now+TTL,current[3]),current[3])
        return res
