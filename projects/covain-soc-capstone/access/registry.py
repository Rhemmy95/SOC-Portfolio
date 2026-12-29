"""Shared contracts for the Authentik publisher, consumers and login gateways."""
import json
import os
from pathlib import Path
import re
import tempfile
import time

TEAMS = {"G1", "G2", "G3"}
STAFF = "Reviewers"
ROLES = TEAMS | {STAFF}
ROOT = Path("/etc/covain/access")
STATE = Path("/var/lib/covain-access")
LIVE = Path("/run/covain-access")
UID = re.compile(r"[a-f0-9]{64}")
ALIAS = re.compile(r"cv-[a-f0-9]{20}")
LOGIN = re.compile(r"[A-Za-z0-9_.@-]{1,100}")

class Hold(Exception):
    """A generic reason without usernames, API responses or secret material."""

def require(ok, reason):
    if not ok:
        raise Hold(reason)

def read(path):
    return json.loads(Path(path).read_text(encoding="utf8"))

def save(path, value, group=None):
    """Atomic replacement in an administrator-controlled directory."""
    import grp
    path = Path(path)
    fd, temp = tempfile.mkstemp(dir=path.parent, prefix=".pending-")
    try:
        with os.fdopen(fd, "w", encoding="utf8") as f:
            json.dump(value, f, separators=(",", ":"))
            f.flush()
            os.fsync(f.fileno())
            if group:
                os.fchown(f.fileno(), -1, grp.getgrnam(group).gr_gid)
                os.fchmod(f.fileno(), 0o640)
        os.replace(temp, path)
    finally:
        Path(temp).unlink(missing_ok=True)

def single_role(groups):
    found = set(groups) & ROLES
    return next(iter(found)) if len(found) == 1 else None

def validate(doc, now=None):
    now = time.time() if now is None else now
    require(doc.get("version")==1 and -30 <= now-doc["ts"] <= 360, "roster expired")
    require(isinstance(doc["users"], list), "invalid records")
    names, aliases, ids = set(), {}, set()
    for row in doc["users"]:
        uid, alias, login = row["uid"], row["alias"], row["login"]
        require(UID.fullmatch(uid) and ALIAS.fullmatch(alias) and LOGIN.fullmatch(login), "bad identity")
        require(row["role"] in ROLES and set(row)=={"uid","alias","login","role"}, "bad scope")
        require(uid not in ids and alias not in aliases and login.lower() not in names, "identity collision")
        ids.add(uid)
        names.add(login.lower())
        aliases[alias] = row
    return aliases

def select(rows, approved, now=None):
    """Group IDs are resolved by Authentik. Reviewer access also requires an explicit UID."""
    require(all(UID.fullmatch(k) for k in approved), "bad reviewer allowlist")
    users = []
    for row in rows:
        role = single_role(row["groups"])
        if not row["active"] or row["admin"] or not role:
            continue
        if (role==STAFF) != (row["uid"] in approved):
            continue
        users.append(dict(role=role, **{k:row[k] for k in ("alias","uid","login")}))
    doc = dict(version=1, ts=int(time.time() if now is None else now), users=users)
    validate(doc,now)
    return doc

def bind(doc, headers, now=None):
    """Trust only the web server's Unix socket and its overwritten auth_request headers."""
    now = time.time() if now is None else now
    require(-30 <= now-doc["ts"] <= 360, "sync required")
    uid = headers.get("X-CV-UID", "")
    entry = doc["active"].get(uid)
    require(UID.fullmatch(uid) and entry and entry["login"] == headers.get("X-CV-User"), "not enrolled")
    require(single_role(headers.get("X-CV-Groups","").split("|")) == entry["role"], "scope mismatch")
    return entry

def same_assignment(previous, row):
    return previous["uid"] == row["uid"] and previous["role"] == row["role"]
