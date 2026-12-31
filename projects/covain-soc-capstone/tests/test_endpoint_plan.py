"""Offline checks for the public Velociraptor casework templates."""

from pathlib import Path
import subprocess
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "forensics" / "plan.py"


class TestEndpointPlan(unittest.TestCase):
    def render(self, group):
        return subprocess.run(
            [sys.executable, "-B", str(SCRIPT), group],
            capture_output=True, text=True, timeout=10, check=False
        )

    def test_six_cases_nine_unique_cards(self):
        titles = set()
        for group, service in (("G1", "Flask"), ("G2", "Tomcat"), ("G3", "PHP")):
            result = self.render(group)
            self.assertEqual(result.returncode, 0, result.stderr)
            cards = result.stdout.split("## ")[1:]
            self.assertEqual(len(cards), 3)
            self.assertIn(service, cards[0])
            for number, card in enumerate(cards, 1):
                title = card.splitlines()[0]
                titles.add(title)
                self.assertTrue(title.startswith(f"{group}-VR-{number:02} | "))
                case = "permissions" if number == 1 else "investigation"
                self.assertIn(f"existing {case} case for {group}", card)
                self.assertIn("Generic.Client.Info", card)
                self.assertIn("Stop on a mismatch", card)
                self.assertIn("UTC", card)
                self.assertIn("Covain Endpoint Security", card)
                self.assertIn("Forensics > Open Velociraptor", card)
                self.assertIn("File integrity" if number == 1 else "Linked alerts", card)
                self.assertIn("Draft in Response", card)
                self.assertIn("Copy to IRIS Notes", card)
            self.assertIn("independently", cards[-1])
            for other in {"G1", "G2", "G3"} - {group}:
                self.assertNotIn(other, result.stdout)
            self.assertNotRegex(result.stdout, r"https?://|\b[CF]\.[A-Za-z0-9]{8,}|#\d+")
        self.assertEqual(len(titles), 9)

    def test_unknown_team_gets_no_cards(self):
        result = self.render("other")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(result.stdout)
