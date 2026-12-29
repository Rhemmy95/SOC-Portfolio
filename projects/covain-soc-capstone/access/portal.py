"""Authenticated launch and status view. Templates and project IDs are operator-controlled."""
import os
from pathlib import Path
from contextlib import closing
import sqlite3
import time
import requests
from flask import abort, request, redirect, render_template_string
from .registry import TEAMS, STAFF, require

class Semaphore:
    def __init__(self):
        token=(Path(os.environ["CREDENTIALS_DIRECTORY"])/"semaphore.token").read_text().strip()
        self.session=requests.Session()
        self.session.trust_env=False
        self.session.headers["Authorization"]="Bearer "+token
    def call(self,path,data=None):
        r=self.session.request("POST" if data else "GET","http://127.0.0.1:3000/api"+path,
                               json=data,allow_redirects=False,timeout=10)
        require(r.status_code in (200,201),"Semaphore unavailable")
        return r.json()

PAGE="""<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Covain Automation</title>
<style>body{max-width:780px;margin:7% auto;padding:24px;color:#f2f7ff;background:#071c30;font:17px/1.6 system-ui}
small,a{color:#81e4da}button{border:0;border-radius:6px;background:#79e2d9;padding:12px 18px;font:inherit}
form{display:inline-block;margin-right:10px}article{border-top:1px solid #476074;margin-top:22px}button.apply{background:#ffc98e}</style>
<small>COVAIN / AUTOMATION · {{login}}</small><h1>{{team}} · Case #{{case}}</h1>
{% if review %}<nav>{% for g in groups %}<a href="/{{g}}/">{{g}} history</a> &nbsp;{% endfor %}</nav>{% endif %}
<p>Run a check and record the job ID. A change requires a separate, time-limited approval on the assigned host.</p>
<form action="/{{team}}/check" method="post"><button>Run check mode</button></form>
{% if allow %}<form action="/{{team}}/apply" method="post"><button class="apply">Apply approved changes</button></form>{% endif %}
<h2>{{'Group history' if review else 'My runs'}}</h2><a href="/{{team}}/">Refresh results</a>
{% for j in jobs %}<article><p>#{{j.id}} · {{j.mode}} · {{j.status}} · {{j.actor}}</p></article>
{% else %}<p>No jobs recorded yet.</p>{% endfor %}</html>"""

def attach(app,config,transport):
    service=transport or Semaphore()
    projects=config["projects"]
    require(set(projects)==TEAMS and len({v["project"] for v in projects.values()})==3,"bad project mapping")
    for values in projects.values():
        require(all(type(values[k]) is int and values[k]>0 for k in ("project","check","apply","case"))
                and values["check"]!=values["apply"],"invalid template map")
    path=config.get("history","/var/lib/covain-web/jobs.db")
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS jobs (project INTEGER,task INTEGER,uid TEXT,actor TEXT,team TEXT,mode TEXT,stamp INTEGER,PRIMARY KEY(project,task))")

    @app.after_request
    def guard(resp):
        resp.headers["Content-Security-Policy"]="default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
        return resp

    @app.get("/")
    def home():
        role=request.member["role"]
        return redirect("/"+("G1" if role==STAFF else role)+"/",303)

    @app.get("/<team>/")
    @app.post("/<team>/<mode>")
    def jobs(team,mode=None):
        row=request.member
        review=row["role"]==STAFF
        if team not in TEAMS or not (review or team==row["role"]):
            abort(403)
        mapping=projects[team]
        pid=mapping["project"]
        base=f"/project/{pid}/tasks"
        allow=config.get("enable_apply") is True and not review
        with closing(sqlite3.connect(path,timeout=15)) as db, db:
            if request.method=="POST":
                if mode!="check" and not (mode=="apply" and allow):
                    abort(403)
                if request.content_length or request.query_string:
                    abort(400)
                db.execute("BEGIN IMMEDIATE")
                now=int(time.time())
                if db.execute("SELECT 1 FROM jobs WHERE team=? AND stamp>?",(team,now-20)).fetchone():
                    abort(429)
                req={"project_id":pid,"template_id":mapping[mode],"message":row["alias"]+" "+mode}
                job=service.call(base,req)
                db.execute("INSERT INTO jobs VALUES(?,?,?,?,?,?,?)",
                    (pid,int(job["id"]),row["uid"],row["login"],team,mode,now))
                print("Covain job",team,row["alias"],mode,int(job["id"]),flush=True)
                return redirect("/"+team+"/",303)
            rows=db.execute("SELECT task,mode,actor FROM jobs WHERE project=? AND team=? AND (uid=? OR ?) ORDER BY stamp DESC LIMIT 12",
                            (pid,team,row["uid"],review)).fetchall()
        jobs=[]
        for number,action,actor in rows:
            state=service.call(f"{base}/{number}")["status"]
            jobs.append(dict(id=number,mode=action,actor=actor,status=state))
        return render_template_string(PAGE,login=row["login"],team=team,case=mapping["case"],
                                      groups=sorted(TEAMS),review=review,allow=allow,jobs=jobs)
