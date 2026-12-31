"""Check a private Prowler dashboard CSV against an independent team manifest."""

import argparse
import csv
import json
from pathlib import Path
import re
import sys

CONTROLS = {
    "ec2_ebs_volume_encryption": "volume",
    "ec2_ebs_volume_snapshots_exists": "volume",
    "ec2_securitygroup_from_launch_wizard": "security-group",
    "ec2_securitygroup_with_many_ingress_egress_rules": "security-group",
}


def verify(stream, approved):
    """Validate the scope and shape of one export. Never print resource IDs."""
    if not isinstance(approved, dict) or set(approved) != set(CONTROLS.values()):
        raise ValueError("expected exactly two resource keys")
    boundary = set()
    for kind, prefix in (("volume", "vol"), ("security-group", "sg")):
        arn = approved[kind]
        pattern = rf"arn:aws:ec2:([a-z0-9-]+):([0-9]{{12}}):{kind}/{prefix}-[0-9a-f]{{17}}"
        match = re.fullmatch(pattern, arn) if isinstance(arn, str) else None
        if not match:
            raise ValueError("invalid resource identifier")
        boundary.add(match.groups())
    if len(boundary) != 1:
        raise ValueError("mixed account or region")

    region, account = boundary.pop()
    header = stream.readline(65537)
    if len(header) > 65536 or not header:
        raise ValueError("invalid header")
    fields = {"CHECK_ID", "STATUS", "RESOURCE_UID", "PROVIDER", "REGION"}
    delimiter = ";" if header.count(";") > header.count(",") else ","
    cols = next(csv.reader([header.lstrip("\ufeff")], delimiter=delimiter, strict=True))
    if len(set(cols)) != len(cols) or not fields.issubset(cols):
        raise ValueError("unexpected header")
    results = {}
    for row in csv.DictReader(stream, fieldnames=cols, delimiter=delimiter, strict=True):
        if None in row or None in row.values():
            raise ValueError("malformed record")
        check = row["CHECK_ID"]
        if check not in CONTROLS or check in results:
            raise ValueError("unexpected or duplicate control")
        if row["RESOURCE_UID"] != approved[CONTROLS[check]]:
            raise ValueError("resource outside team assignment")
        if row["REGION"] != region or row["PROVIDER"] != "aws":
            raise ValueError("provider or region mismatch")
        if row.get("ACCOUNT_UID", account) != account:
            raise ValueError("account mismatch")
        if row["STATUS"] not in {"PASS", "FAIL"}:
            raise ValueError("unresolved status")
        results[check] = row["STATUS"]
    if set(results) != set(CONTROLS):
        raise ValueError("incomplete control set")
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("export", type=Path)
    args = parser.parse_args()
    try:
        if args.manifest.stat().st_size > 4096 or args.export.stat().st_size > 4_000_000:
            raise ValueError("unexpected file size")
        approved = json.loads(args.manifest.read_text(encoding="utf-8-sig"))
        with args.export.open(encoding="utf-8-sig", newline="") as stream:
            results = verify(stream, approved)
    except (OSError, ValueError, csv.Error, RecursionError):
        print("Review required. Check the approved assignment and unfiltered CSV.",
              file=sys.stderr)
        return 1
    print("Scope matched. Review every failed control in the private case.")
    for check in sorted(results):
        print(results[check], check)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
