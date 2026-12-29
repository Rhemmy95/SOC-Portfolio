#!/usr/bin/env python3
"""Forward selected Wazuh events and completed Greenbone XML reports into IRIS v3."""
from pathlib import Path
from hashlib import sha256
from decimal import Decimal, InvalidOperation
from urllib.parse import urlsplit
from uuid import UUID
import argparse
import http.client
import json
import os
import re
import sqlite3
import ssl
from defusedxml import ElementTree as ET

DESK = {'110501': 'csrf_rejected', '110503': 'login_success',
        '110504': 'service_ticket', '110505': 'logout'}
IDENTITY = {str(i) for i in range(110511, 110518)}
GROUPS = {'G1', 'G2', 'G3'}

def prepare(cfg, scope, source, ref, title, detail, fields, severity):
    if scope not in GROUPS | {'staff'}:
        raise ValueError("unmapped scope")
    ids = cfg['customers']
    if set(ids) != GROUPS | {'staff'} or len(set(ids.values())) != 4 or not all(
            type(v) is int and v > 0 for v in ids.values()):
        raise ValueError("require four distinct customer IDs")
    if scope in GROUPS:
        fields['lab_group'] = scope
    return dict(alert_source=source, alert_source_ref=ref, alert_title=title[:180],
                alert_description=detail, alert_source_content=fields,
                alert_customer_id=ids[scope], alert_status_id=cfg['new_status'],
                alert_severity_id=cfg['severities'][severity])

def wazuh(a, cfg):
    d, agent, rule = a['data'], a['agent']['id'], str(a['rule']['id'])
    if rule in DESK:
        scope = cfg['agents'][agent]
        if scope not in GROUPS or scope != d['lab_group'] or DESK[rule] != d['lab_event']:
            raise ValueError("agent, service or event mismatch")
        eid = d['lab_id']
        if not re.fullmatch('[a-f0-9]{64}', eid):
            raise ValueError("invalid event reference")
        fields = {k:d.get(k,'') for k in ('lab_event','lab_actor','lab_timestamp','lab_ticket','lab_id')}
        severity = {'110501':'medium','110503':'info','110504':'low','110505':'info'}[rule]
        label = d['lab_event']
    elif rule in IDENTITY and agent == '000':
        scope = 'staff'
        eid = str(UUID(d['ak_uuid']))
        fields = {k:d.get(k,'') for k in ('ak_action','ak_user','ak_time','ak_app','ak_uuid')}
        severity = 'high' if rule in {'110516','110517'} else 'medium' if rule in {'110512','110515'} else 'info'
        label = 'Repeated authentication failures' if rule == '110517' else d['ak_action']
    else:
        raise ValueError("unexpected Wazuh source")
    fields.update(wazuh_id=a['id'], rule_id=rule, agent_id=agent)
    return prepare(cfg,scope,'Wazuh',f'cv-{rule}-{eid}',f'[{scope}] {label}',
                   f"Wazuh {a['id']} | Rule {rule} | {a['timestamp']}",fields,severity)

def reports(xml, cfg):
    if len(xml) > 48*1024*1024:
        raise ValueError("oversized report")
    root = ET.fromstring(xml, forbid_dtd=True)
    outer = root if root.tag=='report' else root.find('report')
    if outer is None or (root is not outer and len(root.findall('report')) != 1):
        raise ValueError("expected one report per export")
    inner = outer.find('report')
    if inner is None:
        inner = outer
    rid = str(UUID(outer.attrib['id']))
    if inner.get('id') and str(UUID(inner.get('id'))) != rid:
        raise ValueError("report ID mismatch")
    if inner.findtext('scan_run_status')!='Done' or not inner.findtext('scan_end'):
        raise ValueError("incomplete report")
    task = outer.find('task')
    if task is None:
        task = inner.find('task')
    scope = cfg['tasks'][str(UUID(task.attrib['id']))]
    if scope not in GROUPS:
        raise ValueError("unknown report owner")
    rows = inner.findall('results/result')
    expected = inner.findtext('result_count/filtered')
    if inner.find('results') is None or (expected and int(expected)!=len(rows)):
        raise ValueError("missing or truncated result list")
    items = []
    for row in rows:
        result = str(UUID(row.attrib['id']))
        try:
            score = Decimal(row.findtext('severity') or 'NaN')
        except InvalidOperation as e:
            raise ValueError("invalid score") from e
        if not score.is_finite() or score > 10:
            raise ValueError("invalid score")
        if score <= 0:
            continue  # informational and special non-finding statuses
        sev = 'critical' if score>=9 else 'high' if score>=7 else 'medium' if score>=4 else 'low'
        ref = 'gb-'+sha256((rid+result).encode()).hexdigest()[:32]
        title = ' '.join((row.findtext('name') or row.findtext('nvt/name') or 'Reported finding').split())
        fields = dict(report_id=rid,result_id=result,score=str(score),
                      host=(row.findtext('host') or '').strip()[:200],
                      port=(row.findtext('port') or '').strip()[:100],validation='Requires Validation')
        items.append(prepare(cfg,scope,'OpenVAS',ref,f'[{scope}] Requires Validation | {title}',
                      f'Report {rid} | Result {result} | Score {score}. Confirm service attribution.',fields,sev))
    return items

class Iris:
    def __init__(self,cfg):
        endpoint = urlsplit(cfg['iris'])
        if endpoint.scheme!='https' or not endpoint.hostname or endpoint.username or endpoint.path not in ('','/'):
            raise ValueError("expected an HTTPS origin")
        self.ctx = ssl.create_default_context(cafile=cfg['ca_file'])
        self.endpoint = endpoint
        self.headers = {'Authorization':'Bearer '+Path(cfg['token_file']).read_text().strip(),
                        'Content-Type':'application/json'}

    def call(self,method,query='',body=None):
        conn = http.client.HTTPSConnection(self.endpoint.hostname, self.endpoint.port or 443,
                                           context=self.ctx,timeout=20)
        try:
            conn.request(method,'/api/v2/alerts'+query,
                         json.dumps(body).encode() if body else None,self.headers)
            res = conn.getresponse()
            if res.status not in (200,201):
                raise RuntimeError(f'IRIS HTTP {res.status}')
            return json.loads(res.read())
        finally:
            conn.close()

    def index(self):
        result = {}
        for page in range(1,1001):
            data = self.call('GET',f'?per_page=100&page={page}')
            for a in data['data']:
                key = a.get('alert_source_ref')
                if key and key.startswith(('cv-','gb-')):
                    result[key] = a['alert_customer_id']
            if not data['next_page']:
                return result
        raise RuntimeError('incomplete IRIS index')

def deliver(items, api, db):
    db.execute('CREATE TABLE IF NOT EXISTS delivered(ref TEXT PRIMARY KEY,customer INTEGER)')
    remote, count = None, 0
    for item in items:
        key, cid = item['alert_source_ref'], item['alert_customer_id']
        local = db.execute('SELECT customer FROM delivered WHERE ref=?',(key,)).fetchone()
        if local and local[0]!=cid:
            raise ValueError("changed customer mapping")
        if local:
            continue
        if remote is None:
            remote = api.index()
        if key in remote and remote[key]!=cid:
            raise ValueError("unexpected owner in IRIS")
        if key not in remote:
            api.call('POST',body=item)
            remote[key] = cid
            count+=1
        with db:
            db.execute('INSERT INTO delivered VALUES (?,?)',(key,cid))
    return count

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('mode',choices=['wazuh','reports'])
    parser.add_argument('--config',type=Path,default=Path('/etc/covain/bridge.local.json'))
    parser.add_argument('--send',action='store_true')
    args=parser.parse_args()
    cfg=json.loads(args.config.read_text())
    source=Path(cfg['inbox'])
    if not source.is_dir():
        raise ValueError("missing inbox")
    os.umask(0o077)
    api=db=None
    if args.send:
        import fcntl
        lock=open('/var/lib/covain/bridge.lock','a')
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        db=sqlite3.connect('/var/lib/covain/delivered.db')
        api=Iris(cfg)
    batches=[]
    bad=0
    for path in sorted(source.glob('*.json' if args.mode=='wazuh' else '*.xml')):
        try:
            if path.is_symlink() or not path.is_file() or path.stat().st_size>48*1024*1024:
                raise ValueError("invalid input")
            items=([wazuh(json.loads(path.read_bytes()),cfg)] if args.mode=='wazuh'
                   else reports(path.read_bytes(),cfg))
            batches.append((path,items))
        except Exception as exc:
            bad+=1
            print('Review input',sha256(path.name.encode()).hexdigest()[:12],type(exc).__name__)
    items=[row for _,rows in batches for row in rows]
    print('Files',len(batches),'eligible',len(items),'rejected',bad)
    if args.send:
        print('New deliveries',deliver(items,api,db))
        if args.mode=='wazuh':
            for path,_ in batches:
                path.unlink()  # reduced spool copies only. Reports and source logs are retained.
    if bad:
        raise SystemExit(1)

if __name__=='__main__':
    main()
