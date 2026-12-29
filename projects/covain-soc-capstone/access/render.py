"""Render site-specific Nginx config without reading credentials. Output goes to stdout."""
import argparse
import re
from string import Template

TLS = """
    ssl_certificate /etc/covain/access/server.crt;
    ssl_certificate_key /etc/covain/access/server.key;
    ssl_protocols TLSv1.2 TLSv1.3;
"""
def listener(host,port,body):
    return f"""server {{
    listen {port} ssl;
    server_name {host};
    if ($host != {host}) {{ return 421; }}
    {TLS}
    {body}
}}
"""

def private_site(host,port,ca,body):
    return listener(host,port,"""
    ssl_client_certificate /etc/covain/access/"""+ca+""".crt;
    ssl_verify_client on;
    if ($ssl_client_verify != SUCCESS) { return 403; }
    access_log off;
"""+body+"""
    location / { return 404; }
""")

def native(host,wazuh=False):
    home="location = / { return 302 /auth/saml/login?redirectHash=false; }" if wazuh else ""
    return listener(host,9447,Template("""
    client_max_body_size 20m;
    access_log off;
    $home
    location / {
        proxy_pass https://127.0.0.1:443;
        proxy_ssl_trusted_certificate /etc/covain/access/server-ca.crt;
        proxy_ssl_name $name;
        proxy_ssl_server_name on;
        proxy_ssl_verify on;
        proxy_set_header Host $name:9447;
        proxy_set_header X-Forwarded-Host $name:9447;
        proxy_set_header X-Forwarded-Port 9447;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Forwarded-For $$remote_addr;
        proxy_set_header X-Remote-User "";
        proxy_set_header Remote-User "";
        proxy_set_header X-Authentik-Username "";
        proxy_http_version 1.1;
        proxy_set_header Upgrade $$http_upgrade;
        proxy_set_header Connection $$cv_upgrade;
        proxy_buffers 8 32k;
        proxy_buffer_size 32k;
        proxy_redirect https://$name/ https://$name:9447/;
    }
""").substitute(name=host,home=home))

def portal(host,domain,gb):
    log="access_log /var/log/nginx/cv-openvas.log covain_safe;" if gb else "access_log off;"
    return listener(host,9447,Template("""
    $log
    client_max_body_size 20m;
    proxy_buffers 8 32k;
    proxy_buffer_size 32k;
    location / {
        auth_request /outpost.goauthentik.io/auth/nginx;
        error_page 401 = @cv_login;
        auth_request_set $$cv_name $$upstream_http_x_authentik_username;
        auth_request_set $$cv_id $$upstream_http_x_authentik_uid;
        auth_request_set $$cv_roles $$upstream_http_x_authentik_groups;
        auth_request_set $$cv_cookie $$upstream_http_set_cookie;
        add_header Set-Cookie $$cv_cookie always;
        proxy_set_header Host $name:9447;
        proxy_set_header X-CV-UID $$cv_id;
        proxy_set_header X-CV-User $$cv_name;
        proxy_set_header X-CV-Groups $$cv_roles;
        proxy_set_header Authorization "";
        proxy_set_header X-Forwarded-For $$remote_addr;
        proxy_set_header X-Forwarded-Proto https;
        proxy_pass http://unix:/run/covain-web/web.sock;
    }
    location /outpost.goauthentik.io/ {
        access_log off;
        proxy_ssl_verify on;
        proxy_ssl_trusted_certificate /etc/covain/access/server-ca.crt;
        proxy_ssl_server_name on;
        proxy_set_header Host $name:9447;
        proxy_set_header X-Original-URL https://$name:9447$$request_uri;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Forwarded-For $$remote_addr;
        proxy_set_header Content-Length "";
        proxy_pass_request_body off;
        # Keep the identity service's absolute redirect on the correct host.
        proxy_redirect off;
        proxy_pass https://identity.$zone:9445;
    }
    location @cv_login {
        internal;
        add_header Set-Cookie $$cv_cookie always;
        return 302 /outpost.goauthentik.io/start?rd=https://$name:9447$$request_uri;
    }
""").substitute(name=host,zone=domain,log=log))

def render(node,domain):
    if not re.fullmatch(r"[a-z0-9][a-z0-9.-]*\.[a-z]{2,}",domain):
        raise ValueError("invalid DNS suffix")
    parts=["map $http_upgrade $cv_upgrade { default upgrade; '' close; }\n"]
    if node=="wazuh":
        parts.append(private_site("roster."+domain,9446,"clients-ca","""
    location = /roster {
        limit_except GET { deny all; }
        alias /run/covain-access/roster.json;
        default_type application/json;
        add_header Cache-Control no-store always;
    }
"""))
        parts.append(native("wazuh."+domain,True))
    if node=="iris":
        parts.append(native("iris."+domain))
        parts.append(portal("automation."+domain,domain,False))
    if node=="openvas":
        parts.append("log_format covain_safe '$time_iso8601 $request_method $uri $status $cv_name';\n")
        parts.append(portal("greenbone."+domain,domain,True))
    group={"iris":"g1","openvas":"g2","wazuh":"g3"}[node]
    parts.append(private_site("job-"+group+"."+domain,9448,"jobs-ca","""
    location = /check {
        limit_except POST { deny all; }
        proxy_pass http://unix:/run/covain-job.sock;
        proxy_read_timeout 150s;
    }
    location = /apply {
        limit_except POST { deny all; }
        proxy_pass http://unix:/run/covain-job.sock;
        proxy_read_timeout 150s;
    }
"""))
    return "".join(parts)
if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("node",choices=["iris","openvas","wazuh"])
    p.add_argument("domain")
    args=p.parse_args()
    print(render(args.node,args.domain))
