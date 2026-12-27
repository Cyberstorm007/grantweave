# Cyberstorm007 | github.com/Cyberstorm007
import json
from pathlib import Path
import unittest
from grantweave import review, impact


class Grants(unittest.TestCase):
    def setUp(self):
        self.data = json.loads(Path("example.json").read_text())

    def test_inherited(self):
        result = review(self.data)
        self.assertEqual(result["users"][0]["paths"]["approve"], ["lead", "approver"])
        self.assertEqual(result["counts"]["conflict:request+approve"], 1)

    def test_inactive(self):
        self.assertEqual(review(self.data)["counts"]["inactive_with_grants"], 1)

    def test_cycle_and_shortest(self):
        self.data["groups"]["staff"]["inherits"] = ["lead"]
        self.data["users"]["demo-a"]["groups"].append("staff")
        self.assertEqual(review(self.data)["users"][0]["paths"]["view"], ["staff"])

    def test_alternate(self):
        self.data["users"]["demo-a"]["groups"].append("approver")
        self.assertEqual(impact(self.data, "lead")["changes"][0]["lost"], ["request"])

    def test_redact(self):
        self.assertNotIn("demo-", json.dumps(impact(self.data, "buyer", True)))

    def test_unknown(self):
        self.data["groups"]["another"] = {"inherits": ["missing"]}
        with self.assertRaises(ValueError):
            review(self.data)
