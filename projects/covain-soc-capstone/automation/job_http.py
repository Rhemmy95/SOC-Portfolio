"""Local systemd socket handler for two fixed verbs only. No remote arguments or scripts."""
import os
from pathlib import Path
import socket
import subprocess
from http.server import BaseHTTPRequestHandler

HOSTS={"covain-iris":"G1","covain-openvas":"G2","covain-wazuh":"G3"}

def decision(host,path,apply_enabled):
    if host not in HOSTS:
        return None
    if path=="/check":
        return ["/usr/local/sbin/covain-job",HOSTS[host],"check"]
    if path=="/apply" and apply_enabled:
        return ["/usr/local/sbin/covain-job",HOSTS[host],"apply"]

class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args):
        pass
    def do_POST(self):
        cmd=decision(socket.gethostname().split(".")[0],self.path,
                     Path("/etc/covain/access/enable-apply").is_file())
        if not cmd or self.headers.get("Transfer-Encoding") or self.headers.get("Content-Length","0")!="0":
            self.send_error(403)
            return
        try:
            result=subprocess.run(cmd,capture_output=True,timeout=120,stdin=subprocess.DEVNULL,
                                  env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","HOME":"/root"})
            success=result.returncode==0
            lines=[x.strip() for x in result.stdout.splitlines() if b"ok=" in x and b"failed=" in x]
            summary=(lines[-1][:200] if lines else b"Review host checks and approval") + b"\n"
        except subprocess.TimeoutExpired:
            success=False
            summary=b"Job timed out. Review before retry.\n"
        self.send_response(200 if success else 409)
        self.send_header("Content-Type","text/plain")
        self.send_header("Content-Length",str(len(summary)))
        self.end_headers()
        self.wfile.write(summary)

if __name__=="__main__":
    with socket.fromfd(0,socket.AF_UNIX,socket.SOCK_STREAM) as conn:
        conn.settimeout(10)
        Handler(conn,("localhost",0),None)
