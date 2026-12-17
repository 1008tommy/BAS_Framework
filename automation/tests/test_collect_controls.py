import argparse
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import bas
import collection.collect_controls as collect_controls
from collection.collect_operation import ubuntu_password


OPERATION = "ccd0f294-40d7-46f3-bea2-7cb1d48074df"


class LauncherTests(unittest.TestCase):
    def test_subcommand_passes_arguments_and_restores_argv(self):
        seen = []
        module = SimpleNamespace(main=lambda: seen.append(sys.argv[:]) or 7)
        with (patch.object(bas.importlib, "import_module", return_value=module) as importer,
              patch.object(sys, "argv", ["bas.py", "original"])):
            self.assertEqual(bas.main(["collect", "--operation", OPERATION]), 7)
            self.assertEqual(sys.argv, ["bas.py", "original"])
        importer.assert_called_once_with("collection.collect_controls")
        self.assertEqual(seen, [["bas.py collect", "--operation", OPERATION]])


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

    def test_list_queries_caldera_without_checking_controls(self):
        operations = [{"id": OPERATION, "name": "APT29 step 1", "state": "finished"}]
        output = io.StringIO()
        with (patch.object(collect_controls, "caldera_request", return_value=operations) as request,
              patch.object(collect_controls, "reachable") as reachable,
              redirect_stdout(output)):
            self.assertEqual(collect_controls.list_operations(self.args), 0)
        request.assert_called_once_with("http://caldera.test:8888", "red-secret", "operations")
        reachable.assert_not_called()
        self.assertIn(f"{OPERATION} | APT29 step 1 | finished", output.getvalue())

    def run_case(self, availability, codes):
        calls = []

        def fake_command(script, *arguments, env):
            calls.append((script, arguments, env))
            if script == "collect-wazuh" and codes.get("wazuh", 0) == 0:
                destination = Path(arguments[arguments.index("--out") + 1])
                destination.mkdir()
            if script == "collect-s1":
                if "--out" in arguments:
                    Path(arguments[arguments.index("--out") + 1]).mkdir()
            return codes.get("wazuh" if script == "collect-wazuh" else "s1", 0)

        with (patch.object(collect_controls, "HERE", self.root),
              patch.object(collect_controls, "operation_report", return_value={}),
              patch.object(collect_controls, "operation_hosts", return_value=["SCRANTON"]),
              patch.object(collect_controls, "reachable", side_effect=availability),
              patch.object(collect_controls, "command", side_effect=fake_command)):
            result = collect_controls.collect(self.args)
        summary_files = list((self.root / "runs").glob("*collection-summary.json"))
        row = json.loads(summary_files[0].read_text(encoding="utf-8"))["hosts"][0] if summary_files else None
        return result, calls, row

    def test_both_collectors_use_same_run(self):
        result, calls, row = self.run_case([True, True], {})
        self.assertEqual(result, 0)
        self.assertEqual([call[0] for call in calls], ["collect-wazuh", "collect-s1"])
        self.assertIsNone(row)
        self.assertIn("--run", calls[1][1])
        self.assertEqual(calls[0][1][calls[0][1].index("--out") + 1],
                         calls[1][1][calls[1][1].index("--run") + 1])
        self.assertEqual(calls[0][2]["BAS_CALDERA_KEY"], "red-secret")
        self.assertEqual(calls[1][2]["BAS_S1_API_TOKEN"], "s1-secret")

    def test_wazuh_off_collects_s1_only(self):
        result, calls, row = self.run_case([False, True], {})
        self.assertEqual(result, 0)
        self.assertEqual([call[0] for call in calls], ["collect-s1"])
        self.assertIn("--operation", calls[0][1])
        self.assertEqual(row["wazuh"], "skipped_unreachable")

    def test_s1_off_collects_wazuh_only(self):
        result, calls, row = self.run_case([True, False], {})
        self.assertEqual(result, 0)
        self.assertEqual([call[0] for call in calls], ["collect-wazuh"])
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

    def test_missing_s1_token_skips_s1_without_prompting(self):
        config = json.loads(self.config_path.read_text(encoding="utf-8"))
        config["s1_api_token"] = ""
        self.config_path.write_text(json.dumps(config), encoding="utf-8")
        with (patch.dict("os.environ", {"BAS_S1_API_TOKEN": ""}),
              patch.object(collect_controls.sys, "stdin", io.StringIO()),
              patch.object(collect_controls.getpass, "getpass") as prompt):
            result, calls, row = self.run_case([True, True], {})
        prompt.assert_not_called()
        self.assertEqual(result, 0)
        self.assertEqual([call[0] for call in calls], ["collect-wazuh"])
        self.assertEqual(row["s1"], "skipped_no_token")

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


class UbuntuPasswordTests(unittest.TestCase):
    def setUp(self):
        self.config = {"wazuh_user": "labadmin", "wazuh_host": "wazuh.test",
                       "wazuh_password": "shared-secret"}

    def test_single_config_password_works_for_ssh_and_sudo(self):
        with (patch.dict("os.environ", {"BAS_SSH_PASSWORD": "", "BAS_SUDO_PASSWORD": ""}),
            patch("collection.collect_operation.getpass.getpass") as prompt):
            self.assertEqual(ubuntu_password(self.config, "ssh"), "shared-secret")
            self.assertEqual(ubuntu_password(self.config, "sudo"), "shared-secret")
            prompt.assert_not_called()

    def test_sudo_override_takes_precedence(self):
        self.config["wazuh_sudo_password"] = "sudo-secret"
        with patch.dict("os.environ", {"BAS_SUDO_PASSWORD": "env-secret"}):
            self.assertEqual(ubuntu_password(self.config, "sudo"), "env-secret")
        with patch.dict("os.environ", {"BAS_SUDO_PASSWORD": ""}):
            self.assertEqual(ubuntu_password(self.config, "sudo"), "sudo-secret")

    def test_blank_config_still_prompts(self):
        self.config["wazuh_password"] = ""
        with (patch.dict("os.environ", {"BAS_SSH_PASSWORD": ""}),
            patch("collection.collect_operation.getpass.getpass", return_value="prompt-secret")):
            self.assertEqual(ubuntu_password(self.config, "ssh"), "prompt-secret")

if __name__ == "__main__":
    unittest.main()
