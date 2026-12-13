"""Checks the S1 collector's behavior when a host has no threat story."""

import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import collect_s1


class S1CollectionTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.folder = Path(self.temporary.name)
        self.start = datetime(2026, 12, 13, 11, 57, tzinfo=timezone.utc)
        self.end = datetime(2026, 12, 13, 12, 5, tzinfo=timezone.utc)

    def fake_pages(self, base, token, params, path="/web/api/v2.1/threats"):
        if path == "/web/api/v2.1/agents":
            return iter([[{"id": "agent-nashua", "computerName": "NASHUA",
                           "isActive": True, "infected": False,
                           "lastActiveDate": "2026-12-13T12:46:00Z"}]])
        return iter([[]])

    def test_no_threat_story_is_explicit_and_agent_snapshot_is_separate(self):
        with patch.object(collect_s1, "get_pages", side_effect=self.fake_pages):
            collect_s1.collect_window(self.folder, "https://s1.test", "fake-token",
                                      "NASHUA", self.start, self.end, operation_id="operation-3")
        explore = json.loads((self.folder / "s1-explore-events.json").read_text())
        agent = json.loads((self.folder / "s1-agent-status.json").read_text())
        self.assertEqual(explore["collection_status"], "success")
        self.assertEqual(explore["coverage_status"], "no_known_threat_stories")
        self.assertEqual(explore["event_count"], 0)
        self.assertEqual(agent["observation"], "found")
        self.assertEqual(agent["agents"][0]["isActive"], True)
        self.assertIn("not agent state throughout", agent["limitations"][0])

    def test_agent_api_error_does_not_discard_threat_export(self):
        def pages(base, token, params, path="/web/api/v2.1/threats"):
            if path == "/web/api/v2.1/agents":
                raise ValueError("HTTP 403")
            return iter([[]])

        with patch.object(collect_s1, "get_pages", side_effect=pages):
            collect_s1.collect_window(self.folder, "https://s1.test", "fake-token",
                                      "NASHUA", self.start, self.end, operation_id="operation-3")
        threats = json.loads((self.folder / "s1-threats.json").read_text())
        agent = json.loads((self.folder / "s1-agent-status.json").read_text())
        self.assertEqual(threats["collection_status"], "success")
        self.assertEqual(agent["collection_status"], "error")
        self.assertEqual(agent["observation"], "unavailable")


if __name__ == "__main__":
    unittest.main()
