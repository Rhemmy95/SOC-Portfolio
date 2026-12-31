"""Read-only dashboard. Only the local nginx worker can reach this socket."""

import json, os, re, socketserver, time
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import urlsplit, parse_qs

ROOT = Path("/opt/covain-endpoint")
DATA = Path("/var/lib/covain-endpoint")
SOCK = "/run/covain-endpoint/web.sock"
GROUPS = {"G1", "G2", "G3"}
ASSETS = {
    "": "index.html",
    "main.css": "main.css",
    "main.js": "main.js",
    "mark.svg": "mark.svg",
}
MIME = {
    "html": "text/html; charset=utf-8",
    "css": "text/css",
    "js": "application/javascript",
    "svg": "image/svg+xml",
}


def scope(user, header):
    if not re.fullmatch(r"[A-Za-z0-9_.@+-]{1,140}", user):
        return []
    groups = set(header.split("|"))
    teams = groups & GROUPS
    reviewer = "Endpoint Reviewers" in groups
    if len(teams) + int(reviewer) != 1:
        return []
    return sorted(GROUPS if reviewer else teams)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, code, data=b"", kind="text/plain"):
        self.send_response(code)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "private, no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; object-src 'none'; script-src 'self'; style-src 'self'",
        )
        self.end_headers()
        try:
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_GET(self):
        groups = scope(
            self.headers.get("X-Covain-User", ""),
            self.headers.get("X-Covain-Groups", ""),
        )
        if not groups:
            return self.reply(403, b"No endpoint workspace assigned.")
        path = urlsplit(self.path)
        if not path.path.startswith("/endpoint/"):
            return self.reply(404)
        name = path.path[len("/endpoint/") :]
        if name in ASSETS and not path.query:
            f = ROOT / ASSETS[name]
            return self.reply(200, f.read_bytes(), MIME[f.suffix[1:]])
        if name != "data":
            return self.reply(404)
        params = parse_qs(path.query, keep_blank_values=True)
        if set(params) - {"team"}:
            return self.reply(400)
        teams = params.get("team", groups)
        if any(g not in groups for g in teams) or (params and len(teams) != 1):
            return self.reply(403)
        try:
            items = []
            for g in teams:
                item = json.loads((DATA / (g + ".json")).read_bytes())
                if item.get("group") != g:
                    raise ValueError()
                items.append(item)
            out = {"scope": groups, "teams": items, "now": int(time.time())}
            return self.reply(
                200, json.dumps(out, separators=(",", ":")).encode(), "application/json"
            )
        except (OSError, ValueError):
            return self.reply(503, b"Endpoint snapshot unavailable.")


class Server(getattr(socketserver, "UnixStreamServer", socketserver.TCPServer)):
    request_queue_size = 64

    def get_request(self):
        conn, _ = super().get_request()
        conn.settimeout(5)
        return conn, ("localhost", 0)


if __name__ == "__main__":
    if not hasattr(socketserver, "UnixStreamServer"):
        raise SystemExit("Use a Linux host with a private Unix socket")
    Path(SOCK).unlink(missing_ok=True)
    os.umask(0o007)
    with Server(SOCK, Handler) as s:
        os.chmod(SOCK, 0o660)
        s.serve_forever()
