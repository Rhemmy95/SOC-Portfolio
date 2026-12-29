import json, os, secrets, sqlite3, time
from pathlib import Path
from datetime import datetime, timezone
from flask import Flask, request, session, render_template_string, redirect, abort, flash


group = os.environ['GROUP']
name,accent,tagline,services,states={
 'G1':('Managed Detection','#88f0bb','Review suspicious activity and decide what needs investigation.',[
 ('Endpoint monitoring','Review a new privileged account against the change calendar.'),
 ('Web monitoring','Correlate unusual HTTP activity with process events.'),
 ('Threat intelligence','Compare recurring connections with partner indicators.')],['Queued','Triaged','Escalated']),
 'G2':('Incident Response','#ffbd89','Coordinate the response and keep the client informed.',[
 ('Incident coordination','Acknowledge a high-priority case and assign a response lead.'),
 ('Evidence preservation','Plan collection and record the chain of custody.'),
 ('Client communications','Prepare a status update and request a containment decision.')],['Received','In review','Brief prepared']),
 'G3':('Exposure Management','#bfbaff','Prioritise weaknesses and track remediation evidence.',[
 ('Managed web security','Review server patch levels and plan a maintenance window.'),
 ('Access assurance','Review privileged access and authentication settings.'),
 ('Network exposure','Assess database reachability and document residual risk.')],['Open','Plan ready','Ready for retest'])
}[group]
clients=['Aster Freight','Beacon Learning','Cedar Energy']
root = Path(os.getenv('DATA','/data'))
gate_file = Path(os.getenv('GATE_FILE','/gate'))
app = Flask(__name__)
app.config.update(SECRET_KEY=(root/'key').read_bytes(), SESSION_COOKIE_NAME='corvane_'+group,
                  SESSION_COOKIE_SECURE=True,SESSION_COOKIE_HTTPONLY=True,SESSION_COOKIE_SAMESITE='Strict',
                  PERMANENT_SESSION_LIFETIME=3600,MAX_CONTENT_LENGTH=8192)

from contextlib import contextmanager
@contextmanager
def db():
    c=sqlite3.connect(root/'covain.db',timeout=4)
    c.row_factory=sqlite3.Row
    try:
        with c: yield c
    finally: c.close()


with db() as c:
    c.execute('CREATE TABLE IF NOT EXISTS tickets(id INTEGER PRIMARY KEY,owner TEXT,client INTEGER,service INTEGER,phase INTEGER,stamp TEXT,ref TEXT)')
def audit(event,**fields):
    print(json.dumps(dict(timestamp=datetime.now(timezone.utc).isoformat(),application='corvane',brand='Covain',
        group=group,service=name,event=event,actor=session.get('user','anonymous'),
        source=request.headers.get('X-Retail-Source', request.remote_addr),**fields)),flush=True)

@app.before_request
def protect():
    if request.path=='/health':return
    principal=request.headers.get('X-Retail-Identity','')
    gate=gate_file.read_text().strip()
    if not principal or not gate or not secrets.compare_digest(request.headers.get('X-Retail-Gate',''),gate):abort(403)
    if session.get('user')!=principal:
        session.clear()
        if request.method!='GET':abort(403)
        session.permanent=True
        session.update(user=principal,csrf=secrets.token_hex(24))
        audit('login_success')
    if request.method=='POST' and (not session.get('csrf') or request.form.get('csrf')!=session['csrf']):
        audit('csrf_rejected')
        abort(403)

@app.after_request
def headers(r):
    r.headers.update({'Cache-Control':'no-store','X-Content-Type-Options':'nosniff',
        'Content-Security-Policy':"default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"})
    if request.path!='/health':audit('http',method=request.method,route=request.endpoint,status=r.status_code)
    return r

@app.get('/health')
def health():
    with db() as c:c.execute('SELECT COUNT(*) FROM tickets').fetchone()
    return {'group':group,'service':name,'status':'ok'}

@app.post('/logout')
def logout():
    audit('logout')
    session.clear()
    return redirect('/outpost.goauthentik.io/sign_out',303)

page="""<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>Covain · {{name}}</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#f2f5f6;color:#132539;font:16px/1.5 system-ui}header{background:#102435;color:white}main,nav,section{max-width:1110px;margin:auto;padding:24px}nav,.row{display:flex;gap:14px;align-items:center;justify-content:space-between;flex-wrap:wrap}nav{border-bottom:1px solid #ffffff24}strong{font-size:24px;letter-spacing:-1px}i{color:{{accent}}}small,label{font: bold 12px monospace;letter-spacing:1px;text-transform:uppercase}section{padding-block:46px;background:repeating-radial-gradient(circle at 97% 120%,transparent 0 17px,#ffffff0e 18px 19px)}h1{font-size:clamp(32px,5vw,54px);letter-spacing:-.045em;margin:6px 0}section small{color:{{accent}}}p{margin:4px 0 18px;color:#526575}section p{color:#cee0e8}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,260px),1fr));gap:16px}article,.row{border:1px solid #d7e0e4;border-radius:14px;padding:22px;background:white;margin:10px 0}article{display:flex;flex-direction:column;align-items:start}article p{flex:1}button,select{font:600 14px system-ui;padding:11px 16px;border-radius:7px;border:1px solid #cdd8df;background:white;color:#132539;cursor:pointer}button{background:#142d42;color:white;border:none}button:hover,nav button{background:#345369}h3{margin:14px 0 6px}b,mark{background:{{accent}};padding:5px 10px;border-radius:6px}summary{cursor:pointer}footer{margin-top:32px;color:#536779;font-size:14px}
</style><header><nav><strong><i>◇</i> Covain</strong><span>{{session.user}}</span><form method=post action=/logout><input type=hidden name=csrf value="{{session.csrf}}"><button>Sign out</button></form></nav>
<section><small>Managed security services / Desk 0{{group[1]}}</small><h1>{{name}}</h1><p>{{tagline}}</p></section></header>
<main>{% for msg in get_flashed_messages() %}<mark>{{msg}}</mark>{% endfor %}
<form action=/action method=post><input type=hidden name=csrf value="{{session.csrf}}">
<div class=row><label for=client>Client engagement</label><select id=client name=client>{% for client in clients %}<option value={{loop.index0}} {% if loop.index0==selected %}selected{% endif %}>{{client}} · CAP-IR-G{{loop.index}}</option>{% endfor %}</select></div>
<div class=grid>{% for title,desc in services %}<article><b>0{{loop.index}}</b><h3>{{title}}</h3><p>{{desc}}</p><button name=service value={{loop.index0}}>Open ticket +</button></article>{% endfor %}</div></form>
<h2>My service tickets</h2>
{% for t in rows %}<div class=row><div><small>{{group}}-{{t.id}} · CAP-IR-G{{t.client+1}} · {{t.stamp}} UTC</small><h3>{{clients[t.client]}} / {{services[t.service][0]}}</h3></div><b>{{states[t.phase]}}</b>
{% if t.phase<2 %}<form method=post action=/action><input type=hidden name=csrf value="{{session.csrf}}"><input type=hidden name=phase value={{t.phase}}><button name=ticket value={{t.id}}>Move to {{states[t.phase+1]}} →</button></form>{% endif %}</div>{% else %}<p>Choose a client and open a service ticket to start your shift.</p>{% endfor %}
<footer>Training workspace · Latest 30 personal tickets across all clients. Record evidence and decisions in DFIR-IRIS. Ticket changes do not send notifications or change client systems.</footer></main></html>"""

@app.get('/')
def home():
    with db() as c:
        rows=c.execute('SELECT * FROM tickets WHERE owner=? ORDER BY id DESC LIMIT 30',(session['user'],)).fetchall()
    return render_template_string(page,**dict(group=group,name=name,accent=accent,tagline=tagline,clients=clients,services=services,states=states,rows=rows,selected=session.get('client',0)))

@app.post('/action')
def action():
    f=request.form
    stamp=datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M')
    owner=session['user']
    with db() as c:
        if 'ticket' in f:
            row=f.get('ticket',type=int)
            phase=f.get('phase',type=int)
            if phase not in (0,1) or not row or not 0<row<2**63:abort(400)
            if c.execute('UPDATE tickets SET phase=phase+1,stamp=? WHERE id=? AND owner=? AND phase=?',(stamp,row,owner,phase)).rowcount!=1:abort(409)
        else:
            client=f.get('client',type=int)
            service=f.get('service',type=int)
            if client not in range(3) or service not in range(3):abort(400)
            session['client']=client
            row=c.execute('INSERT INTO tickets(owner,client,service,phase,stamp) VALUES(?,?,?,0,?)',(owner,client,service,stamp)).lastrowid
        t=c.execute('SELECT * FROM tickets WHERE id=?',(row,)).fetchone()
    audit('service_ticket',record_id=row,client=clients[t['client']],category=services[t['service']][0],state=states[t['phase']])
    flash(f'Ticket {group}-{row} saved')
    return redirect('/',303)
