"""In-memory test fixtures for the four-row Prowler export checker."""

import csv
import io
import unittest

from cloud.verify_export import CONTROLS, verify


class TestProwlerExport(unittest.TestCase):
    def setUp(self):
        self.account = "0" * 12
        root = f"arn:aws:ec2:eu-north-1:{self.account}:"
        self.assignment = {
            "volume": root + "volume/vol-" + "a" * 17,
            "security-group": root + "security-group/sg-" + "b" * 17,
        }
        self.rows = [
            [code, "FAIL" if "snapshots" in code else "PASS",
             self.assignment[kind], "aws", "eu-north-1", self.account]
            for code, kind in CONTROLS.items()
        ]

    def export(self, sep=","):
        stream = io.StringIO()
        writer = csv.writer(stream, delimiter=sep, quoting=csv.QUOTE_ALL)
        writer.writerow(["CHECK_ID", "STATUS", "RESOURCE_UID",
                         "PROVIDER", "REGION", "ACCOUNT_UID"])
        writer.writerows(self.rows)
        stream.seek(0)
        return stream

    def test_current_status_is_observed_not_assumed(self):
        for sep in (",", ";"):
            result = verify(self.export(sep), self.assignment)
            self.assertEqual(list(result.values()).count("FAIL"), 1)
        self.rows[1][1] = "PASS"
        self.assertEqual(set(verify(self.export(), self.assignment).values()), {"PASS"})

    def test_other_team_cannot_be_silently_accepted(self):
        self.rows[2][2] = self.rows[2][2][:-1] + "c"
        with self.assertRaises(ValueError):
            verify(self.export(), self.assignment)

    def test_incomplete_and_duplicate_rows(self):
        self.rows.pop()
        with self.assertRaises(ValueError):
            verify(self.export(), self.assignment)
        self.rows.append(self.rows[0])
        with self.assertRaises(ValueError):
            verify(self.export(), self.assignment)

    def test_unexpected_values(self):
        for field, value in [(0, "shared"), (1, "UNKNOWN"), (3, "other"),
                             (4, "us-east-1"), (5, "1" * 12)]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                previous = self.rows[0][field]
                self.rows[0][field] = value
                try:
                    verify(self.export(), self.assignment)
                finally:
                    self.rows[0][field] = previous

    def test_malformed_header_and_mixed_scope(self):
        with self.assertRaises(ValueError):
            verify(io.StringIO("REGION,REGION\n"), self.assignment)
        self.assignment["volume"] = self.assignment["volume"].replace("eu-north-1", "us-east-1")
        with self.assertRaises(ValueError):
            verify(self.export(), self.assignment)
