"""Read a single local desk's Docker logs. Write selected fields for Wazuh JSON decoding."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

def decode(raw, group):
    stamp, _, line = raw.strip().partition(' ')
    if line.startswith(r'{\"'):
        line = json.loads('"' + line + '"')  # Apache CustomLog surrounds strings with escaped quotes
    row = json.loads(line)
    if not isinstance(row, dict) or not isinstance(row.get("event"),str) or row.get("brand") != "Covain" or row.get("group") != group:
        return
    if row.get("event") not in {"login_success", "service_ticket", "csrf_rejected", "logout"}:
        return
    return dict(lab_id=hashlib.sha256(raw.strip().encode()).hexdigest(),
                lab_timestamp=stamp, lab_group=group, lab_event=row["event"],
                lab_actor=str(row.get("actor", "unknown"))[:100],
                lab_ticket=str(row.get("record_id", ""))[:20])

def main(group):
    if group not in {"G1", "G2", "G3"}:
        raise SystemExit("Expected G1, G2 or G3")
    os.umask(0o027)
    checkpoint = Path("/var/lib/covain/cursor")
    since = checkpoint.read_text().strip() if checkpoint.exists() else "10m"
    args = ["docker", "logs", "--timestamps", "--since", since, "--follow", "web-"+group.lower()]
    with subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          text=True, errors="replace") as stream:
        for raw in stream.stdout:
            try:
                record = decode(raw, group)
            except (ValueError, TypeError):
                continue
            if record:
                with open("/var/log/covain/desk.json", "a") as f:
                    print(json.dumps(record), file=f, flush=True)
                tmp = checkpoint.with_suffix(".new")
                tmp.write_text(record["lab_timestamp"])
                tmp.replace(checkpoint)
    raise SystemExit("Docker log stream closed")

if __name__ == "__main__":
    main(sys.argv[1])
