"""Offline checks with small fixtures. No AWS, IRIS or Velociraptor calls."""

import importlib.util
import json
from pathlib import Path
import unittest

BASE = Path(__file__).resolve().parents[1] / "forensics" / "dashboard"


def module(name):
    spec = importlib.util.spec_from_file_location(
        "dashboard_" + name, BASE / (name + ".py")
    )
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


server = module("server")
project = module("project")


class EndpointSecurityTest(unittest.TestCase):
    def setUp(self):
        self.team = dict(
            group="G1",
            host="alpha",
            agent=1,
            customer=71,
            service="Example service",
            client="Example client",
            iris="https://cases.example.invalid/example",
            cases=[dict(id=91, name="Example", tasks=[201], action="Review")],
        )
        self.inv = dict(
            group="G1",
            host="alpha",
            agent=1,
            system="Linux",
            arch="x86_64",
            at=100,
            files=0,
            version="test",
            status="active",
            beat=99,
            captured=111,
            processes=[
                dict(pid=1, parent=0, name="init", state="S", seen=98, args="PRIVATE")
            ],
        )
        self.event = dict(
            alert_id=1,
            alert_customer_id=71,
            alert_source="Wazuh",
            cases=[91, 999],
            alert_source_event_time="2026-01-01T01:05:00+01:00",
            alert_title="[TEST] | File added",
            alert_severity_id=1,
            alert_description="PRIVATE",
            alert_source_content=dict(
                lab_group="G1",
                wazuh_agent="alpha",
                wazuh_rule="554",
                path="/etc/PRIVATE/example.conf",
                raw="PRIVATE",
            ),
        )

    def view(self, *rows):
        return project.build(
            self.team, self.inv, dict(captured=112, total=len(rows), data=list(rows))
        )

    def test_group_and_review_scopes(self):
        for g in ("G1", "G2", "G3"):
            self.assertEqual(server.scope("analyst", g + "|unrelated"), [g])
        self.assertEqual(
            server.scope("reviewer", "Endpoint Reviewers"), ["G1", "G2", "G3"]
        )
        for claims in ("", "unrelated", "G2|G3", "G1|Endpoint Reviewers"):
            self.assertEqual(server.scope("analyst", claims), [])
        self.assertEqual(server.scope("", "G1"), [])

    def test_each_identity_field_is_required(self):
        meta = self.event["alert_source_content"]
        for delta in [
            dict(alert_customer_id=72),
            dict(alert_source_content={**meta, "lab_group": "G2"}),
            dict(alert_source_content={**meta, "wazuh_agent": "beta"}),
            dict(alert_source_content={}),
        ]:
            self.assertEqual(self.view({**self.event, **delta})["alerts"], [])
        self.inv["host"] = "beta"
        with self.assertRaises(ValueError):
            self.view(self.event)

    def test_private_fields_removed_and_exercise_label_kept(self):
        result = self.view(self.event)
        self.assertNotIn("PRIVATE", json.dumps(result))
        (alert,) = result["alerts"]
        self.assertEqual(alert["cases"], [91])
        self.assertTrue(alert["test"] and alert["fim"])
        self.assertEqual(alert["file"], "example.conf")
        self.assertEqual(alert["at"], project.stamp("2026-01-01T00:05:00Z"))
        self.assertEqual(result["alertsAt"], 112)
        with self.assertRaises(ValueError):
            self.view(self.event, self.event)

    def test_flow_requires_group_and_host(self):
        flow = dict(
            lab_group="G1",
            hostname="alpha",
            flow_id="F.EXAMPLE",
            artifacts=["Generic.Client.Info"],
            rows=1,
            start_utc="2026-01-01T01:00:00Z",
            raw="PRIVATE",
        )
        event = dict(
            alert_id=2,
            alert_customer_id=71,
            alert_source="Velociraptor",
            alert_source_content=flow,
        )
        result = self.view(event)
        self.assertEqual(result["flows"][0]["flow"], "F.EXAMPLE")
        self.assertNotIn("PRIVATE", json.dumps(result))
        self.assertFalse(result["alerts"])
        flow["hostname"] = "beta"
        self.assertEqual(self.view(event)["flows"], [])
