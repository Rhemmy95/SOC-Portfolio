"""Poll the Authentik event table under a read-only PostgreSQL transaction."""
import json
import os
import re
import sqlite3
import subprocess
import time

SQL = """
SELECT json_build_object(
 'ak_uuid',event_uuid,'ak_action',action,'ak_time',created,
 'ak_user',left(coalesce(nullif("user"->>'username','AnonymousUser'),context->>'username','unknown'),100),
 'ak_ip',coalesce(host(client_ip),'unknown'),
 'ak_app',left(coalesce(context->'authorized_application'->>'name','-'),100))
FROM authentik_events_event WHERE created>=to_timestamp(%f)
 AND action IN ('login','login_failed','logout','authorize_application','password_set',
 'authenticator_locked','authenticator_unlocked','impersonation_started','impersonation_ended',
 'suspicious_request','source_linked','user_offboarded') ORDER BY created
"""

def main():
    os.umask(0o027)
    db = sqlite3.connect('/var/lib/covain/identity.db')
    db.execute('CREATE TABLE IF NOT EXISTS seen(id TEXT PRIMARY KEY, seen REAL)')
    db.execute('CREATE TABLE IF NOT EXISTS cursor(stamp REAL)')
    while True:
        now = time.time()
        last = db.execute('SELECT stamp FROM cursor').fetchone()
        since = last[0]-120 if last else now-120
        cmd = ['docker','compose','-f','/opt/authentik/compose.yml','exec','-T',
               '-e','PGOPTIONS=-c default_transaction_read_only=on -c statement_timeout=8000',
               'postgresql','psql','-XAt','-U','authentik','-d','authentik',
               '-v','ON_ERROR_STOP=1','-c',SQL % since]
        rows = subprocess.check_output(cmd, timeout=20).splitlines()
        with db, open('/var/log/corvane/authentik.json', 'a') as f:
            for line in rows:
                row = json.loads(line)
                if db.execute('INSERT OR IGNORE INTO seen VALUES (?,?)',(row['ak_uuid'],now)).rowcount:
                    for key in ('ak_user','ak_app'):
                        row[key] = re.sub(r'[^a-zA-Z0-9@+_. -]', '_', row[key])
                    print(json.dumps(row), file=f, flush=True)
            db.execute('DELETE FROM cursor')
            db.execute('INSERT INTO cursor VALUES (?)',(now,))
            db.execute('DELETE FROM seen WHERE seen<?',(now-86400,))
        time.sleep(15)

if __name__=='__main__':
    main()
