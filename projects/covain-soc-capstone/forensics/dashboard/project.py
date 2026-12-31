"""Project reviewed IRIS JSON and a minimized inventory into one private team snapshot.

This offline adapter never contacts an endpoint or sends an IRIS update.
"""

from argparse import ArgumentParser
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit
import json
import os
import re
import tempfile
import time

SEVERITY = {
    1: "Medium",
    2: "Unspecified",
    3: "Info",
    4: "Low",
    5: "High",
    6: "Critical",
}


def checked(v, pattern, default=""):
    return str(v) if v is not None and re.fullmatch(pattern, str(v)) else default


def stamp(value):
    if not value:
        return 0
    dt = datetime.fromisoformat(value.replace("/", "-").replace("Z", "+00:00"))
    return int((dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).timestamp())


def events(cfg, rows):
    alerts, evidence = [], []
    for r in rows:
        if r.get("alert_customer_id") != cfg["customer"]:
            continue
        c = r.get("alert_source_content") or {}
        if not isinstance(c, dict) or c.get("lab_group") != cfg["group"]:
            continue
        ref = int(r["alert_id"])
        if r.get("alert_source") == "Velociraptor" and c.get("hostname") == cfg["host"]:
            flow = checked(c.get("flow_id"), r"F\.[a-zA-Z0-9_-]{5,70}")
            if not flow:
                continue
            arts = [
                x for x in c.get("artifacts", []) if checked(x, r"[A-Za-z0-9_.-]{2,90}")
            ]
            evidence.append(
                dict(
                    id=ref,
                    at=stamp(c.get("start_utc")),
                    flow=flow,
                    rows=int(c.get("rows") or 0),
                    artifacts=arts[:10],
                )
            )
        if r.get("alert_source") != "Wazuh" or c.get("wazuh_agent") != cfg["host"]:
            continue
        title = r.get("alert_title") or ""
        short = title.split(" | ")[1].strip().rstrip(".") if " | " in title else ""
        label = checked(short, r"[a-zA-Z0-9 #./_-]{2,85}", "Wazuh detection")
        rule = checked(c.get("wazuh_rule"), r"\d{1,8}")
        path = str(c.get("path") or "")
        file = (
            checked(path.rsplit("/", 1)[-1], r"[\w.-]{1,80}")
            if path.startswith(("/etc/", "/opt/", "/var/", "/usr/", "/tmp/"))
            else ""
        )
        fim = rule in ("550", "553", "554") or bool(path)
        cases = [v for v in r.get("cases", []) if v in [x["id"] for x in cfg["cases"]]]
        alerts.append(
            dict(
                id=ref,
                title=label,
                at=stamp(r.get("alert_source_event_time")),
                severity=SEVERITY.get(r.get("alert_severity_id"), "Unspecified"),
                rule=rule,
                level=checked(c.get("wazuh_level"), r"\d{1,2}"),
                event=checked(c.get("wazuh_id"), r"[0-9.]{2,40}"),
                status=checked(
                    (r.get("status") or {}).get("status_name"),
                    r"[A-Za-z -]{2,32}",
                    "Unknown",
                ),
                file=file,
                fim=fim,
                cases=cases,
                test=bool(re.search(r"\bTEST\b", title, re.I)),
            )
        )
    ordered = lambda seq: sorted(seq, key=lambda x: (x["at"], x["id"]), reverse=True)
    return ordered(alerts), ordered(evidence)


def build(team, inventory, export):
    """Copy only fields used by the dashboard. Require independent scope matches."""
    group = team["group"]
    if group not in ("G1", "G2", "G3") or not checked(
        team["host"], r"[A-Za-z0-9.-]{1,80}"
    ):
        raise ValueError("Invalid group or endpoint")
    if (inventory["group"], inventory["host"], inventory["agent"]) != (
        group,
        team["host"],
        team["agent"],
    ):
        raise ValueError("Inventory outside the selected scope")
    address = urlsplit(team["iris"])
    if (
        address.scheme != "https"
        or not address.hostname
        or address.username
        or address.password
        or address.query
        or address.fragment
    ):
        raise ValueError(
            "Use an HTTPS dashboard URL without embedded credentials or query parameters"
        )
    clean = {
        k: team[k] for k in ("group", "host", "agent", "client", "service", "iris")
    }
    cases = []
    for card in team["cases"]:
        if (
            not isinstance(card["id"], int)
            or not card["tasks"]
            or any(type(n) is not int for n in card["tasks"])
        ):
            raise ValueError("Expected numeric task and case IDs")
        cases.append({k: card[k] for k in ("id", "name", "action", "tasks")})
    if not cases or len(cases) != len({x["id"] for x in cases}):
        raise ValueError("Missing or duplicate case mapping")
    clean["cases"] = cases
    inv = {
        k: inventory[k]
        for k in ("system", "arch", "at", "files", "version", "status", "beat")
    }
    inv["processes"] = [
        {
            "pid": int(p["pid"]),
            "parent": int(p["parent"]),
            "name": checked(p["name"], r"[\w. @:/+-]{1,64}", "[name filtered]"),
            "state": checked(p["state"], r"[A-Za-z]{1,12}"),
            "seen": int(p["seen"]),
        }
        for p in inventory["processes"][:1500]
    ]
    records = {int(r["alert_id"]): r for r in export["data"]}
    if len(records) != len(export["data"]):
        raise ValueError("Duplicate IRIS alert ID")
    alerts, flows = events(team, records.values())
    clean.update(
        inventory=inv,
        inventoryAt=int(inventory["captured"]),
        alerts=alerts,
        flows=flows,
        alertsAt=int(export["captured"]),
        limited=len(records) < int(export["total"]),
        refreshed=int(time.time()),
    )
    return clean


def main():
    parser = ArgumentParser(description=__doc__)
    for name in ("team", "inventory", "export", "destination"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    raw = [
        json.loads(f.read_text(encoding="utf-8"))
        for f in (args.team, args.inventory, args.export)
    ]
    result = build(*raw)
    folder = args.destination
    if not folder.is_dir():
        raise ValueError("Create a private output directory first")
    # The destination must be a private, setgid directory owned by the publisher.
    with tempfile.NamedTemporaryFile(
        "w", dir=folder, delete=False, encoding="utf-8"
    ) as fp:
        tmp = Path(fp.name)
        json.dump(result, fp, separators=(",", ":"))
    try:
        tmp.chmod(0o640)
        os.replace(tmp, folder / (result["group"] + ".json"))
    finally:
        tmp.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
