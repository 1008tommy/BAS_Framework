import argparse
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import collect_controls


OPERATION = "ccd0f294-40d7-46f3-bea2-7cb1d48074df"


class CollectControlsTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.config_path = self.root / "config.json"
        self.config_path.write_text(json.dumps({
            "caldera_url": "http://caldera.test:8888", "caldera_red_api_key": "red-secret",
            "wazuh_host": "wazuh.test", "wazuh_port": 22,
            "s1_url": "https://s1.test", "s1_api_token": "s1-secret"}), encoding="utf-8")
        self.args = argparse.Namespace(operation=OPERATION, config=self.config_path,
                                       host=None, s1_url=None)

    def run_case(self, availability, codes):
        calls = []

        def fake_command(script, *arguments, env):
            calls.append((script, arguments, env))
            if script == "collect_operation.py" and codes.get("wazuh", 0) == 0:
                destination = Path(arguments[arguments.index("--out") + 1])
                destination.mkdir()
            if script == "collect_s1.py":
                if "--out" in arguments:
                    Path(arguments[arguments.index("--out") + 1]).mkdir()
            return codes.get("wazuh" if script == "collect_operation.py" else "s1", 0)

        with (patch.object(collect_controls, "HERE", self.root),
              patch.object(collect_controls, "operation_report", return_value={}),
              patch.object(collect_controls, "operation_hosts", return_value=["SCRANTON"]),
              patch.object(collect_controls, "reachable", side_effect=availability),
              patch.object(collect_controls, "command", side_effect=fake_command)):
            result = collect_controls.collect(self.args)
        summary_file = next((self.root / "runs").glob("*collection-summary.json"))
        return result, calls, json.loads(summary_file.read_text(encoding="utf-8"))["hosts"][0]

    def test_both_collectors_use_same_run(self):
        result, calls, row = self.run_case([True, True], {})
        self.assertEqual(result, 0)
        self.assertEqual([call[0] for call in calls], ["collect_operation.py", "collect_s1.py"])
        self.assertEqual(row["wazuh_run"], row["s1_run"])
        self.assertIn("--run", calls[1][1])
        self.assertEqual(calls[0][2]["BAS_CALDERA_KEY"], "red-secret")
        self.assertEqual(calls[1][2]["BAS_S1_API_TOKEN"], "s1-secret")

    def test_wazuh_off_collects_s1_only(self):
        result, calls, row = self.run_case([False, True], {})
        self.assertEqual(result, 0)
        self.assertEqual([call[0] for call in calls], ["collect_s1.py"])
        self.assertIn("--operation", calls[0][1])
        self.assertEqual(row["wazuh"], "skipped_unreachable")

    def test_s1_off_collects_wazuh_only(self):
        result, calls, row = self.run_case([True, False], {})
        self.assertEqual(result, 0)
        self.assertEqual([call[0] for call in calls], ["collect_operation.py"])
        self.assertEqual(row["s1"], "skipped_unreachable")

    def test_reachable_wazuh_failure_is_not_silently_skipped(self):
        result, calls, row = self.run_case([True, True], {"wazuh": 2})
        self.assertEqual(result, 1)
        self.assertEqual(row["wazuh"], "failed")
        self.assertEqual(row["s1"], "success")
        self.assertIn("--operation", calls[1][1])

    def test_both_off_records_skips(self):
        result, calls, row = self.run_case([False, False], {})
        self.assertEqual(result, 1)
        self.assertEqual(calls, [])
        self.assertEqual(row["wazuh"], "skipped_unreachable")
        self.assertEqual(row["s1"], "skipped_unreachable")

    def test_s1_summary_reports_scope_separately_from_success(self):
        (self.root / "s1-threats.json").write_text(json.dumps({"threat_count": 0}), encoding="utf-8")
        (self.root / "s1-explore-events.json").write_text(json.dumps({
            "event_count": 0, "coverage_status": "no_known_threat_stories",
            "known_host_threat_count": 0}), encoding="utf-8")
        (self.root / "s1-agent-status.json").write_text(json.dumps({
            "observation": "found"}), encoding="utf-8")
        fields = collect_controls.s1_evidence_summary(self.root)
        self.assertEqual(fields["s1_new_threat_count"], 0)
        self.assertEqual(fields["s1_explore_coverage_status"], "no_known_threat_stories")
        self.assertEqual(fields["s1_agent_observation_at_collection"], "found")


if __name__ == "__main__":
    unittest.main()
