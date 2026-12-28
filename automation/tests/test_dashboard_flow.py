"""Focused checks for dashboard launch and runner failure reporting."""
import argparse
import copy
from contextlib import redirect_stdout
import shutil
import subprocess
import io
import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import reporting
import reporting.build_dashboard as build_dashboard
import collection.run_scenario as run_scenario
import reporting.serve_dashboard as serve_dashboard


class RunnerFlowTests(unittest.TestCase):
    def test_apt29_stage_uses_its_own_host_and_group(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "config.json"
            config.write_text(json.dumps({"caldera_url": "http://lab:8888", "windows_host": "SCRANTON"}))
            args = argparse.Namespace(config=config,
                specs=[run_scenario.HERE / "scenarios" / "apt29-s1-step-3.json"], collect=False)
            with patch.dict(os.environ, {"BAS_CALDERA_KEY": "synthetic-test-key"}), \
                 patch.object(run_scenario, "Caldera") as caldera, \
                 patch.object(run_scenario, "check_target") as target, \
                 patch.object(run_scenario, "run_one", return_value=("operation-id", "finished", True)) as launch:
                caldera.return_value.health.return_value = True
                run_scenario.run(args)
            target.assert_called_once_with(caldera.return_value.agents.return_value,
                                           "day-1-lateral-movement", "NASHUA")
            self.assertEqual(launch.call_args.args[2:4], ("day-1-lateral-movement", "NASHUA"))

    def test_empty_operation_cannot_be_scored(self):
        spec = run_scenario.load_spec(run_scenario.HERE / "scenarios" / "discovery.json")
        client = Mock()
        client.adversary.return_value = {"name": spec["name"]}
        client.planner_id.return_value = "planner-id"
        client.create_operation.return_value = {"id": "empty-id", "source": {"id": "source-id"}}
        client.operation_links.return_value = []
        with patch.object(run_scenario, "resolve_source", return_value="source-id"), \
             patch.object(run_scenario, "wait_for_operation", return_value=({}, "finished")):
            with self.assertRaisesRegex(ValueError, "finished without executing any ability"):
                run_scenario.run_one(client, spec, "red", "SCRANTON", {})

    def test_unfinished_link_cannot_be_scored(self):
        spec = run_scenario.load_spec(run_scenario.HERE / "scenarios" / "discovery.json")
        client = Mock()
        client.adversary.return_value = {"name": spec["name"]}
        client.planner_id.return_value = "planner-id"
        client.create_operation.return_value = {"id": "unfinished-id", "source": {"id": "source-id"}}
        client.operation_links.return_value = [{"id": "link-id", "status": -3, "finish": None}]
        with patch.object(run_scenario, "resolve_source", return_value="source-id"), \
             patch.object(run_scenario, "wait_for_operation", return_value=({}, "finished")):
            with self.assertRaisesRegex(ValueError, "unfinished ability link"):
                run_scenario.run_one(client, spec, "red", "SCRANTON", {})

    def test_fact_validation_does_not_log_private_values(self):
        spec = {"scenario": "apt29-s1-step-2", "source_name": "APT29 S1 Lab Facts",
                "required_fact_traits": ["pivot.auth.password"]}
        client = Mock()
        client.get.return_value = [{"id": "facts-id", "name": "APT29 S1 Lab Facts",
                                    "facts": [{"trait": "pivot.auth.password", "value": "private-test-value"}]}]
        output = io.StringIO()
        with redirect_stdout(output):
            self.assertEqual(run_scenario.resolve_source(client, spec), "facts-id")
        self.assertIn("pivot.auth.password verified", output.getvalue())
        self.assertNotIn("private-test-value", output.getvalue())

    def test_apt29_source_override_and_stage_timeout(self):
        spec = run_scenario.load_spec(run_scenario.HERE / "scenarios" / "apt29-s1-step-2.json")
        client = Mock()
        client.adversary.return_value = {"name": spec["name"]}
        client.planner_id.return_value = "planner-id"
        client.create_operation.return_value = {"id": "operation-id", "source": {"id": "source-id"}}
        client.operation_links.return_value = [{"id": "link-id", "status": 0, "finish": "2026-12-24T10:00:00Z"}]
        with patch.object(run_scenario, "resolve_source", return_value="source-id") as source, \
             patch.object(run_scenario, "wait_for_operation", return_value=({}, "finished")) as wait:
            run_scenario.run_one(client, spec, "rtlo_group", "SCRANTON",
                                 {"apt29_source_name": "My APT29 Facts"})
        self.assertEqual(source.call_args.args[1]["source_name"], "My APT29 Facts")
        self.assertEqual(wait.call_args.args[2], 3600)

    def run_with(self, operation_result, collector_code, builder_code=0):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "config.json"
            config.write_text(json.dumps({
                "caldera_url": "http://lab:8888", "windows_host": "WIN11-TEST01",
            }), encoding="utf-8")
            args = argparse.Namespace(
                config=config,
                specs=[run_scenario.HERE / "scenarios" / "discovery.json"],
                collect=True,
            )
            with patch.dict(os.environ, {"BAS_CALDERA_KEY": "synthetic-test-key"}), \
                 patch.object(run_scenario, "Caldera") as caldera, \
                 patch.object(run_scenario, "check_target"), \
                 patch.object(run_scenario, "run_one", return_value=operation_result), \
                 patch.object(run_scenario.subprocess, "run", side_effect=[
                     SimpleNamespace(returncode=collector_code),
                     SimpleNamespace(returncode=builder_code),
                 ]) as child:
                caldera.return_value.health.return_value = True
                with self.assertRaises(ValueError) as raised:
                    run_scenario.run(args)
                return str(raised.exception), child.call_args_list

    def test_collection_failure_is_visible_and_dashboard_is_not_rebuilt(self):
        message, calls = self.run_with(("op-id", "finished", True), 1)
        self.assertIn("collection and scoring failed", message)
        self.assertEqual(len(calls), 1)

    def test_failed_cleanup_is_visible_even_when_collection_succeeds(self):
        message, calls = self.run_with(("op-id", "finished", False), 0)
        self.assertIn("cleanup failed", message)
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[0].kwargs["cwd"], str(run_scenario.HERE))

    def test_launch_collects_both_controls_for_the_operation(self):
        _, calls = self.run_with(("op-id", "finished", False), 0)
        command = calls[0].args[0]
        self.assertEqual(command[2], "collect")
        self.assertEqual(command[command.index("--operation") + 1], "op-id")

    def test_deferred_collection_waits_for_second_operation_and_keeps_runs_separate(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "config.json"
            config.write_text(json.dumps({"caldera_url": "http://lab:8888", "windows_host": "SCRANTON"}))
            args = argparse.Namespace(config=config, collect=False, collect_after_all=True,
                specs=[run_scenario.HERE / "scenarios" / f"apt29-s1-step-{stage}.json"
                       for stage in (1, 2)])
            events = []

            def launch(client, spec, group, host, settings):
                events.append(("launch", spec["scenario"], group))
                return (f"operation-{len([e for e in events if e[0] == 'launch'])}", "finished", True)

            def child(command, **kwargs):
                events.append((command[2], command[-1] if command[2] == "collect" else None))
                return SimpleNamespace(returncode=0)

            with patch.dict(os.environ, {"BAS_CALDERA_KEY": "synthetic-test-key"}), \
                 patch.object(run_scenario, "Caldera") as caldera, \
                 patch.object(run_scenario, "check_target"), \
                 patch.object(run_scenario, "wait_for_target") as next_target, \
                 patch.object(run_scenario, "run_one", side_effect=launch), \
                 patch.object(run_scenario.subprocess, "run", side_effect=child):
                caldera.return_value.health.return_value = True
                run_scenario.run(args)
            self.assertEqual(events, [
                ("launch", "apt29-s1-step-1", "red"),
                ("launch", "apt29-s1-step-2", "rtlo_group"),
                ("collect", "operation-1"), ("collect", "operation-2"),
                ("build-dashboard", None),
            ])
            next_target.assert_called_once_with(caldera.return_value, "rtlo_group", "SCRANTON")

    def test_deferred_collection_saves_first_operation_if_second_cannot_start(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "config.json"
            config.write_text(json.dumps({"caldera_url": "http://lab:8888", "windows_host": "SCRANTON"}))
            args = argparse.Namespace(config=config, collect=False, collect_after_all=True,
                specs=[run_scenario.HERE / "scenarios" / f"apt29-s1-step-{stage}.json"
                       for stage in (1, 2)])
            with patch.dict(os.environ, {"BAS_CALDERA_KEY": "synthetic-test-key"}), \
                 patch.object(run_scenario, "Caldera") as caldera, \
                 patch.object(run_scenario, "check_target"), \
                 patch.object(run_scenario, "wait_for_target", side_effect=ValueError("Step 2 agent missing")), \
                 patch.object(run_scenario, "run_one", return_value=("operation-1", "finished", True)), \
                 patch.object(run_scenario.subprocess, "run", return_value=SimpleNamespace(returncode=0)) as child:
                caldera.return_value.health.return_value = True
                with self.assertRaisesRegex(ValueError, "Step 2 agent missing"):
                    run_scenario.run(args)
            self.assertEqual([call.args[0][2] for call in child.call_args_list],
                             ["collect", "build-dashboard"])
            self.assertEqual(child.call_args_list[0].args[0][-1], "operation-1")

    def test_dashboard_rebuild_failure_is_visible(self):
        message, _ = self.run_with(("op-id", "finished", True), 0, 1)
        self.assertIn("dashboard rebuild failed", message)

    def test_thief_source_is_resolved_by_name_when_bundle_id_differs(self):
        spec = run_scenario.load_spec(run_scenario.HERE / "scenarios" / "thief-lab.json")
        client = Mock()
        client.get.return_value = [
            {"id": "basic-id", "name": "basic", "facts": [
                {"trait": "file.sensitive.extension", "value": "png"}]},
            {"id": "installed-thief-id", "name": "Thief-Lab", "facts": [
                {"trait": "file.sensitive.extension", "value": "txt"}]},
        ]
        self.assertEqual(run_scenario.resolve_source(client, spec), "installed-thief-id")

    def test_caldera_basic_fallback_is_reported_as_an_error(self):
        spec = run_scenario.load_spec(run_scenario.HERE / "scenarios" / "thief-lab.json")
        client = Mock()
        client.adversary.return_value = {"name": "Thief-Lab"}
        client.planner_id.return_value = "atomic-id"
        client.get.return_value = [{"id": "installed-thief-id", "name": "Thief-Lab", "facts": [
            {"trait": "file.sensitive.extension", "value": "txt"}]}]
        client.create_operation.return_value = {"id": "operation-id", "source": {"id": "basic-id", "name": "basic"}}
        with self.assertRaisesRegex(ValueError, "selected fact source 'basic'"):
            run_scenario.run_one(client, spec, "red", "WIN11-TEST01", {})

    def test_finished_state_waits_for_cleanup_and_report_finish(self):
        client = Mock()
        client.operation.return_value = {"state": "finished"}
        client.operation_report.side_effect = [{"finish": None}, {"finish": "2026-11-11T07:42:00Z"}]
        _, state = run_scenario.wait_for_operation(client, "operation-id", 60, poll=0,
                                                    sleeper=lambda _: None)
        self.assertEqual(state, "finished")
        self.assertEqual(client.operation_report.call_count, 2)

    def test_open_report_times_out_without_claiming_cleanup_failure(self):
        client = Mock()
        client.operation.return_value = {"state": "finished"}
        client.operation_report.return_value = {"finish": None}
        with self.assertRaisesRegex(TimeoutError, "not fully closed"):
            run_scenario.wait_for_operation(client, "operation-id", 0)


class DashboardLaunchTests(unittest.TestCase):
    def test_apt29_preflight_checks_selected_endpoint(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            scenarios = root / "scenarios"
            scenarios.mkdir()
            (scenarios / "apt29-s1-step-3.json").write_text(json.dumps({
                "scenario": "apt29-s1-step-3", "name": "VM2", "planner": "atomic",
                "adversary_id": "e550f8d7-a1a2-41f4-8680-47142af1d769",
                "target_host": "NASHUA", "target_group": "day-1-lateral-movement"}))
            config = root / "config.json"
            config.write_text(json.dumps({"caldera_url": "http://lab:8888", "windows_host": "SCRANTON"}))
            with patch.object(serve_dashboard, "CONFIG", config), \
                 patch.object(serve_dashboard, "SCENARIOS", scenarios), \
                 patch.object(serve_dashboard, "Caldera") as caldera, \
                 patch.object(serve_dashboard, "check_target", return_value={"paw": "vm2", "last_seen": "now"}) as target, \
                 patch.object(serve_dashboard, "wazuh_agent_status", return_value="active") as wazuh:
                checks = serve_dashboard.preflight("apt29-s1-step-3")
            self.assertTrue(all(c["ok"] for c in checks))
            target.assert_called_once_with(caldera.return_value.agents.return_value,
                                           "day-1-lateral-movement", "NASHUA")
            wazuh.assert_called_once_with(json.loads(config.read_text()), "NASHUA")

    def test_full_apt29_preflight_checks_both_wazuh_hosts(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "config.json"
            settings = {"caldera_url": "http://lab:8888", "windows_host": "SCRANTON",
                        "s1_url": "https://s1.test"}
            config.write_text(json.dumps(settings))
            with patch.object(serve_dashboard, "CONFIG", config), \
                 patch.object(serve_dashboard, "Caldera") as caldera, \
                 patch.object(serve_dashboard, "check_target", return_value={"paw": "first", "last_seen": "now"}) as target, \
                 patch.object(serve_dashboard, "wazuh_agent_status", return_value="active") as wazuh, \
                 patch.object(serve_dashboard, "s1_agent_status", return_value="online") as s1:
                checks = serve_dashboard.preflight("apt29-s1-step-1", full=True)
            self.assertTrue(all(c["ok"] for c in checks))
            target.assert_called_once_with(caldera.return_value.agents.return_value, "red", "SCRANTON")
            self.assertEqual([c.args[1] for c in wazuh.call_args_list], ["SCRANTON", "NASHUA"])
            self.assertEqual([c.args[1] for c in s1.call_args_list], ["SCRANTON", "NASHUA"])

    def test_wazuh_agent_lookup_uses_selected_hosts_id(self):
        config = {"windows_host": "SCRANTON", "wazuh_agent_id": "004",
                  "wazuh_agent_ids": {"SCRANTON": "004", "NASHUA": "005"}}
        with patch.object(serve_dashboard.collect_operation, "connect") as connect, \
             patch.object(serve_dashboard.collect_operation, "remote", return_value="Status: Active") as remote:
            self.assertIn("NASHUA", serve_dashboard.wazuh_agent_status(config, "NASHUA"))
        self.assertIn("005", remote.call_args.args[1])
        connect.return_value.close.assert_called_once()
        with self.assertRaisesRegex(ValueError, "No Wazuh agent ID configured"):
            serve_dashboard.wazuh_agent_status(config, "UNKNOWN")

    def test_s1_preflight_uses_new_online_agent_after_reinstall(self):
        config = {"windows_host": "SCRANTON", "s1_url": "https://s1.apt29.test",
                  "s1_api_token": "synthetic-test-token"}
        agents = [[{"computerName": "SCRANTON", "isActive": False,
                   "lastActiveDate": "2026-12-21T15:31:36Z"}],
                  [{"computerName": "SCRANTON.apt29.test", "isActive": True,
                    "lastActiveDate": "2026-12-22T00:50:00Z", "agentVersion": "25.2.6.442",
                    "uuid": "new-agent-uuid"}]]
        with patch.object(serve_dashboard, "reachable", return_value=True), \
             patch.object(serve_dashboard.collect_s1, "get_pages", return_value=iter(agents)):
            status = serve_dashboard.s1_agent_status(config)
        self.assertIn("online", status)
        self.assertIn("new-agent-uuid", status)

    def request(self, data=None):
        body = json.dumps(data or {"scenario": "discovery"}).encode()
        handler = object.__new__(serve_dashboard.Handler)
        handler.path = "/api/launch"
        handler.server = SimpleNamespace(server_port=8787)
        handler.headers = {"Content-Length": str(len(body)), "Content-Type": "application/json",
                           "Host": "127.0.0.1:8787", "Origin": "http://127.0.0.1:8787"}
        handler.rfile = io.BytesIO(body)
        responses = []
        handler._send = lambda code, payload, ctype="application/json": responses.append((code, payload))
        return handler, responses

    def test_missing_config_is_reported_before_launch(self):
        with tempfile.TemporaryDirectory() as directory, \
             patch.object(serve_dashboard, "CONFIG", Path(directory) / "config.json"), \
             patch.object(serve_dashboard, "valid_scenarios", return_value={"discovery"}):
            handler, responses = self.request()
            handler.do_POST()
        self.assertEqual(responses[0][0], 503)

    def test_second_scenario_cannot_start_during_active_run(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "config.json").write_text("{}", encoding="utf-8")
            with patch.object(serve_dashboard, "CONFIG", Path(directory) / "config.json"), \
                 patch.object(serve_dashboard, "valid_scenarios", return_value={"discovery"}), \
                 patch.dict(serve_dashboard.JOBS, {"first": {"state": "running"}}, clear=True):
                handler, responses = self.request()
                handler.do_POST()
                self.assertEqual(responses[0][0], 409)
                self.assertEqual(json.loads(responses[0][1])["job"], "first")
                self.assertEqual(set(serve_dashboard.JOBS), {"first"})

    def test_page_reconnects_to_a_running_job(self):
        with patch.dict(serve_dashboard.JOBS, {"first": {"state": "running"}}, clear=True):
            page = serve_dashboard.render_page()
        self.assertIn(b'"active_job": "first"', page)

    def test_runner_receives_selected_config_path(self):
        selected = Path("C:/external/config.json")
        process = SimpleNamespace(stdout=iter(["finished\n"]), returncode=0)
        process.wait = lambda: None
        with patch.object(serve_dashboard, "CONFIG", selected), \
             patch.dict(serve_dashboard.JOBS, {"job": {"state": "running", "log": []}}, clear=True), \
             patch.object(serve_dashboard.subprocess, "Popen", return_value=process) as child:
            serve_dashboard.run_job("job", "discovery")
            command = child.call_args.args[0]
            self.assertEqual(command[command.index("--config") + 1], str(selected))
            self.assertEqual(serve_dashboard.JOBS["job"]["state"], "done")

    def test_dashboard_full_apt29_launches_four_stages_before_collection(self):
        scenarios = build_dashboard.load_scenarios(serve_dashboard.SCENARIOS)
        step_one = next(spec for spec in scenarios if spec["scenario"] == "apt29-s1-step-1")
        self.assertEqual(step_one["chain_steps"],
                         ["apt29-s1-step-2", "apt29-s1-step-3", "apt29-s1-step-4"])
        command = serve_dashboard.scenario_command("apt29-s1-step-1", chained=True)
        self.assertEqual(command[2], "run-scenario")
        self.assertTrue(command[3].endswith("apt29-s1-step-1.json"))
        self.assertTrue(command[4].endswith("apt29-s1-step-2.json"))
        self.assertTrue(command[5].endswith("apt29-s1-step-3.json"))
        self.assertTrue(command[6].endswith("apt29-s1-step-4.json"))
        self.assertEqual(command[-1], "--collect-after-all")
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "config.json"
            config.write_text("{}")
            with patch.object(serve_dashboard, "CONFIG", config), \
                 patch.dict(serve_dashboard.JOBS, {}, clear=True), \
                 patch.object(serve_dashboard.threading, "Thread") as worker:
                handler, responses = self.request({"scenario": "apt29-s1-step-1", "chained": True})
                handler.do_POST()
            self.assertEqual(responses[0][0], 200)
            self.assertEqual(worker.call_args.kwargs["args"][1:], ("apt29-s1-step-1", True, None))
        page = serve_dashboard.render_page()
        self.assertIn(b"Run selected APT29 stages", page)
        self.assertIn(b"renderApt29Card", page)

    def test_selected_apt29_subset_uses_separate_operations_and_checked_hosts(self):
        stages = ["apt29-s1-step-1", "apt29-s1-step-2", "apt29-s1-step-3"]
        command = serve_dashboard.scenario_command("apt29-s1-step-1", steps=stages)
        self.assertEqual([Path(item).stem for item in command[3:6]], stages)
        self.assertEqual(command[-1], "--collect-after-all")
        config_data = {"caldera_url": "http://lab:8888", "windows_host": "SCRANTON",
                       "s1_url": "https://s1.test"}
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "config.json"
            config.write_text(json.dumps(config_data))
            with patch.object(serve_dashboard, "CONFIG", config), \
                 patch.object(serve_dashboard, "Caldera") as caldera, \
                 patch.object(serve_dashboard, "check_target", return_value={"paw": "first", "last_seen": "now"}) as target, \
                 patch.object(serve_dashboard, "wazuh_agent_status", return_value="active") as wazuh, \
                 patch.object(serve_dashboard, "s1_agent_status", return_value="online") as s1, \
                 patch.dict(serve_dashboard.JOBS, {}, clear=True), \
                 patch.object(serve_dashboard.threading, "Thread") as worker:
                checks = serve_dashboard.preflight("apt29-s1-step-1", steps=stages)
                self.assertTrue(all(item["ok"] for item in checks))
                target.assert_called_once_with(caldera.return_value.agents.return_value, "red", "SCRANTON")
                self.assertEqual([item.args[1] for item in wazuh.call_args_list], ["SCRANTON", "NASHUA"])
                self.assertEqual([item.args[1] for item in s1.call_args_list], ["SCRANTON", "NASHUA"])
                handler, responses = self.request({"scenario": "apt29-s1-step-1", "steps": stages})
                handler.do_POST()
                self.assertEqual(responses[0][0], 200)
                self.assertEqual(worker.call_args.kwargs["args"][1:],
                                 ("apt29-s1-step-1", False, stages))

    def test_selected_apt29_step_three_checks_nashua_agent(self):
        config_data = {"caldera_url": "http://lab:8888", "windows_host": "SCRANTON"}
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "config.json"
            config.write_text(json.dumps(config_data))
            with patch.object(serve_dashboard, "CONFIG", config), \
                 patch.object(serve_dashboard, "Caldera") as caldera, \
                 patch.object(serve_dashboard, "check_target", return_value={"paw": "third", "last_seen": "now"}) as target, \
                 patch.object(serve_dashboard, "wazuh_agent_status", return_value="active") as wazuh:
                checks = serve_dashboard.preflight("apt29-s1-step-1", steps=["apt29-s1-step-3"])
            self.assertTrue(all(item["ok"] for item in checks))
            target.assert_called_once_with(caldera.return_value.agents.return_value,
                                           "day-1-lateral-movement", "NASHUA")
            wazuh.assert_called_once_with(config_data, "NASHUA")

    def test_selected_apt29_stage_list_rejects_missing_duplicates_and_wrong_order(self):
        for steps in ([], ["apt29-s1-step-2", "apt29-s1-step-1"],
                      ["apt29-s1-step-1", "apt29-s1-step-1"], ["discovery"]):
            with self.subTest(steps=steps), self.assertRaisesRegex(ValueError, "Select one or more"):
                serve_dashboard.scenario_command("apt29-s1-step-1", steps=steps)

    def test_launch_creates_trackable_job(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "config.json").write_text("{}", encoding="utf-8")
            with patch.object(serve_dashboard, "CONFIG", Path(directory) / "config.json"), \
                 patch.object(serve_dashboard, "valid_scenarios", return_value={"discovery"}), \
                 patch.dict(serve_dashboard.JOBS, {}, clear=True), \
                 patch.object(serve_dashboard.threading, "Thread") as worker:
                handler, responses = self.request()
                handler.do_POST()
                self.assertEqual(responses[0][0], 200)
                job = json.loads(responses[0][1])["job"]
                self.assertEqual(serve_dashboard.JOBS[job]["state"], "running")
                worker.return_value.start.assert_called_once()



class CompareRunsTests(unittest.TestCase):
    specs = [{"scenario": "file-delivery", "name": "File Delivery and Execution Lab"},
             {"scenario": "discovery", "name": "Discovery"}]

    def run_data(self, day, operation, name="file-delivery", complete=True):
        stamp = f"202611{day:02}T120000Z"
        when = f"2026-11-{day:02}T12:00:00Z"
        rows = [{"operation_name": f"{name}-{stamp}", "run_utc": when, "host": "TEST-PC",
                 "execution": "reported_success", "ability_id": ability, "ability_name": ability,
                 "technique_id": technique, "outcome": outcome, "rule_ids": rule}
                for ability, technique, outcome, rule in [
                    ("File creation", "T1105", "detected_unlabelled" if day == 1 else "telemetry_only",
                     "100" if day == 1 else ""),
                    ("Execution", "T1059.001", "telemetry_only", "")]]
        return {"run_id": f"{stamp}-{operation}", "meta": {"operation_id": operation,
                "collection_complete": complete, "archive_collection_status": "success"},
                "result": {"results": rows}}

    def test_compare_picker_only_pairs_the_same_scenario(self):
        if not shutil.which("node"):
            self.skipTest("Node is required for the embedded JavaScript picker check")
        runs = [self.run_data(1, "first"), self.run_data(2, "second"),
                self.run_data(3, "third", name="discovery")]
        data = build_dashboard.build_data(runs, self.specs)
        source = Path(build_dashboard.__file__).read_text(encoding="utf-8")
        picker = (source[source.index("function compareOptions("):source.index("function compareIssues(")]
                  + source[source.index("function initCompare("):source.index("/*__REPORT_CODE__*/")])
        script = r"""
const assert = require("node:assert/strict"), vm = require("node:vm"), fs = require("node:fs");
const {picker, runs} = JSON.parse(fs.readFileSync(0, "utf8"));
class Select {
  constructor(){ this.options = []; this.value = ""; this.disabled = false; }
  replaceChildren(){ this.options = []; this.value = ""; }
  append(option){ this.options.push(option); if (this.options.length === 1) this.value = option.value; }
}
const selects = {cmpScenario:new Select(), cmpBase:new Select(), cmpLater:new Select()};
const groups = new Map(runs.map(r => [r.run_id, "scenario:" + r.compare_scenario]));
const labels = new Map([["scenario:file-delivery", "File Delivery"], ["scenario:discovery", "Discovery"]]);
let shown;
const context = {DATA:{runs}, runGroups:groups, groupLabels:labels,
  $:id => selects[id], el:(_tag,_class,label) => ({textContent:label}),
  fmtTime:value => value, renderComparison:(base,later) => {shown = [base?.run_id, later?.run_id];}};
vm.createContext(context);
vm.runInContext(picker, context);
context.initCompare();
assert.equal(selects.cmpScenario.value, "scenario:file-delivery");
assert.ok(selects.cmpScenario.options.every(o => o.value));
assert.equal(selects.cmpBase.value, runs[0].run_id);
assert.deepEqual(selects.cmpLater.options.map(o => o.value), [runs[1].run_id]);
assert.deepEqual(shown, [runs[0].run_id, runs[1].run_id]);
selects.cmpScenario.value = "scenario:discovery";
selects.cmpScenario.onchange();
assert.equal(selects.cmpBase.value, runs[2].run_id);
assert.equal(selects.cmpLater.options.length, 0);
assert.equal(selects.cmpLater.disabled, true);
assert.deepEqual(shown, [runs[2].run_id, undefined]);
"""
        subprocess.run(["node", "-e", script], input=json.dumps({"picker": picker,
                        "runs": data["runs"]}), text=True, check=True)

    def test_known_scenario_and_execution_identity(self):
        r = self.run_data(1, "a")
        r["run_id"] = "recollected-later"
        info = build_dashboard.comparison_metadata(r, self.specs)
        self.assertEqual(("file-delivery", "a", ["test-pc"], "2026-11-01"),
                         (info["compare_scenario"], info["operation_id"], info["hosts"], info["execution_time"][:10]))
        for step in r["result"]["results"]:
            step["operation_name"] = "file-delivery-unrelated"
        self.assertIsNone(build_dashboard.comparison_metadata(r, self.specs)["compare_scenario"])

    def test_newest_collection_is_used_once_per_operation_and_host(self):
        old = self.run_data(1, "opA", complete=False)
        new = copy.deepcopy(old)
        new["run_id"] = "20261105T120000Z-opA"
        new["meta"]["collection_complete"] = True
        new["result"]["results"][0]["outcome"] = "telemetry_only"
        other_host = copy.deepcopy(old)
        other_host["run_id"] = "20261106T120000Z-opA-other"
        other_host["meta"]["windows_host"] = "OTHER-PC"
        for row in other_host["result"]["results"]:
            row["host"] = "OTHER-PC"
        data = build_dashboard.build_data([old, new, other_host], self.specs)
        self.assertEqual({r["run_id"] for r in data["runs"]}, {new["run_id"], other_host["run_id"]})
        self.assertEqual(len(data["rows"]), 4)
        self.assertEqual(next(r for r in data["rows"] if r["host"] == "TEST-PC")["outcome"],
                         "telemetry_only")

    def test_results_use_only_the_newest_execution_of_each_scenario(self):
        first, second = self.run_data(1, "one"), self.run_data(2, "two")
        first["run_id"] = "20261109T120000Z-one"      # collected again later, but executed first
        second["profile"] = {"adversary_id": "profile-a", "name": "Renamed since"}
        other_host = copy.deepcopy(second)            # the same operation on a second endpoint
        other_host["run_id"] += "-other"
        other_host["meta"]["windows_host"] = "OTHER-PC"
        discovery = self.run_data(1, "three", name="discovery")
        unknown = [self.run_data(day, f"manual-{day}", name="manual") for day in (1, 2)]   # no card and no ID
        specs = [dict(self.specs[0], adversary_id="profile-a"), self.specs[1]]
        data = build_dashboard.build_data([first, second, other_host, discovery, *unknown], specs)
        self.assertEqual({r["run_id"] for r in data["runs"] if not r["latest"]}, {first["run_id"]})
        self.assertEqual(len(data["runs"]), 6)        # Compare runs still gets every run
        shown = build_dashboard.latest_rows(data)
        self.assertEqual((len(data["rows"]), len(shown)), (12, 10))
        self.assertNotIn(first["run_id"], {r["run_id"] for r in shown})

    def test_a_run_without_a_time_never_replaces_a_dated_one(self):
        dated, undated = self.run_data(1, "one"), self.run_data(2, "two")
        for row in undated["result"]["results"]:
            del row["run_utc"]
        data = build_dashboard.build_data([dated, undated], self.specs)
        self.assertEqual({r["run_id"]: r["latest"] for r in data["runs"]},
                         {dated["run_id"]: True, undated["run_id"]: False})

    def test_saved_navigator_layers_use_the_latest_runs(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for run in (self.run_data(1, "one"), self.run_data(2, "two")):
                (root / "runs" / run["run_id"] / "results").mkdir(parents=True)
                (root / "runs" / run["run_id"] / "results/results.json").write_text(json.dumps(run["result"]))
                (root / "runs" / run["run_id"] / "run-metadata.json").write_text(json.dumps(run["meta"]))
            (root / "scenarios").mkdir()
            (root / "scenarios/file-delivery.json").write_text(json.dumps(self.specs[0]))
            with patch("sys.argv", ["build", "--runs", str(root / "runs"), "--scenarios", str(root / "scenarios"),
                                    "--out", str(root / "out")]):
                build_dashboard.main()
            layer = json.loads((root / "out/navigator-wazuh.json").read_text(encoding="utf-8"))
            # The first run had an alert for T1105 (75); the latest one only logged it (40).
            self.assertEqual({t["techniqueID"]: t["score"] for t in layer["techniques"]}, {"T1105": 40, "T1059.001": 40})

    def test_saved_cleanup_is_not_a_scored_repeat_of_the_same_ability(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder) / "run"
            (root / "results").mkdir(parents=True)
            original = self.run_data(1, "opA")["result"]["results"][0]
            rows = [dict(original, link_id=lid) for lid in ["stage", "reset"]]
            (root / "results/results.json").write_text(json.dumps({"results": rows}))
            (root / "run-metadata.json").write_text(json.dumps({"cleanup_link_ids": ["reset", "old"]}))
            (root / "caldera-links.json").write_text(json.dumps([
                {"id": "stage", "status": 0, "cleanup": 0},
                {"id": "reset", "status": 1, "cleanup": 1, "ability": {"name": "Stage file"}},
                {"id": "reset2", "status": 0, "cleanup": True}]))
            data = build_dashboard.build_data(build_dashboard.load_runs(folder), self.specs)
            self.assertEqual([row["link_id"] for row in data["rows"]], ["stage"])
            cleanup = data["runs"][0]["cleanup"]
            self.assertEqual({s["id"]: s["status"] for s in cleanup["steps"]},
                             {"reset": "1", "old": None, "reset2": "0"})
            for filename in ["caldera-links.json", "run-metadata.json"]:
                (root / filename).unlink()
            self.assertEqual(build_dashboard.load_runs(folder)[0]["cleanup"], {"recorded": False, "steps": []})

    def test_report_and_kpis_use_selected_run_evidence(self):
        if not shutil.which("node") or subprocess.run(
                ["node", "-e", "require.resolve('jsdom')"], capture_output=True).returncode:
            self.skipTest("Install jsdom for the optional offline report interaction test")
        run = self.run_data(1, "opA", complete=False)
        run["cleanup"] = {"recorded": True, "steps": [
            {"id": "reset", "name": "Stage file", "status": "0"},
            {"id": "retry", "name": None, "status": "1"},
            {"id": "old", "name": None, "status": None}]}
        rows = run["result"]["results"]
        rows[0].update(ability_name="Upload", technique_id="T1041", technique_match="different",
                       alert_mitre_ids="T1070.004", evidence=[{"rule_id": "100",
                       "rule_description": "File deleted <img src=x>", "rule_mitre_ids": ["T1070.004"]},
                       {"rule_id": "999", "rule_description": "Ambiguous candidate", "ambiguous": True}])
        for kind in ["exact", "related", "none"]:
            rows.append(dict(rows[0], ability_name=kind, technique_match=kind, outcome=(
                "detected_unlabelled" if kind == "none" else "detected_labelled")))
        other = self.run_data(2, "opB", name="discovery")
        specs = [dict(self.specs[0], evaluation_objective="Review test evidence.")]
        data = build_dashboard.build_data([run, other], specs)
        script = r"""
const assert = require("node:assert/strict"), {JSDOM} = require("jsdom");
const {window:w} = new JSDOM(require("fs").readFileSync(0,"utf8"), {runScripts:"dangerously", pretendToBeVisual:true});
const get = id => w.document.getElementById(id);
assert.equal(get("dlReport").disabled,true);
get("fRun").value="20261101T120000Z-opA"; get("fRun").dispatchEvent(new w.Event("change"));
const counts = [...get("kpis").children].map(t => t.querySelector(".n").firstChild.textContent);
assert.deepEqual(counts.slice(0,4),["5","4","1","1"]);
get("search").value="Upload";get("search").dispatchEvent(new w.Event("input"));
assert.equal(get("tbody").querySelectorAll("tr.row").length,1);
let file;
w.download = (name,html,type) => {file={name,html,type};};
get("dlReport").click();
assert.match(file.name,/opA\.html$/);
const doc = new JSDOM(file.html).window.document;
assert.equal(doc.querySelectorAll("tbody tr").length,5);
assert.equal(doc.querySelectorAll("script,img").length,0);
assert.doesNotMatch(doc.body.textContent,/opB|Ambiguous candidate/);
assert.match(doc.body.textContent,/Review test evidence/);
assert.match(doc.body.textContent,/collection not confirmed complete/);
const reset = get("cleanupStatus").textContent;
assert.match(reset,/Reported success/);
assert.match(reset,/status 1, review required/);
assert.match(reset,/Status unavailable/);
assert.ok(doc.body.textContent.includes(reset));
const line = doc.querySelector("tbody tr").textContent;
assert.match(line,/Rule 100: File deleted <img src=x>/);
assert.match(line,/Different tag.*does not confirm the tested behaviour/);
assert.match(doc.body.textContent,/Related tag \(parent or sub-technique\)/);
assert.match(doc.body.textContent,/No tag\./);
assert.match(doc.body.textContent,/No matched alert|Logged without a matched alert/);
w.close();
"""
        subprocess.run(["node", "-e", script], input=build_dashboard.render_html(data), text=True, check=True)

    def test_results_filters_follow_run_and_scenario_in_both_directions(self):
        if not shutil.which("node") or subprocess.run(
                ["node", "-e", "require.resolve('jsdom')"], capture_output=True).returncode:
            self.skipTest("Install jsdom for the optional dashboard interaction test")
        runs = [self.run_data(1, "one"), self.run_data(2, "two"), self.run_data(3, "three", name="discovery")]
        specs = [dict(self.specs[0], adversary_id="profile-a"), dict(self.specs[1], adversary_id="profile-b")]
        # Manual and automatically named executions of the same profile must share an option.
        runs[0]["profile"] = {"adversary_id": "profile-a"}
        for row in runs[0]["result"]["results"]:
            row["operation_name"] = "Test"
        for row, link in zip(runs[2]["result"]["results"], ["x", "y"]):
            row.update(technique_id="T1057", tactic="discovery", link_id=link)
        runs[2]["result"]["results"][0]["outcome"] = "missed"
        runs[2]["s1_by_link"] = {"x": {"s1_assessment": "s1_specific_indicator_observed"},
                                 "y": {"s1_assessment": "s1_process_observed"}}
        data = build_dashboard.build_data(runs, specs)
        script = r"""
const assert=require("node:assert/strict"), {JSDOM}=require("jsdom");
const {window:w}=new JSDOM(require("fs").readFileSync(0,"utf8"),{runScripts:"dangerously",pretendToBeVisual:true});
const get=id=>w.document.getElementById(id), opts=id=>Array.from(get(id).options,o=>o.value);
const pick=(id,value)=>{get(id).value=value;assert.equal(get(id).value,value);get(id).dispatchEvent(new w.Event("change"));};
const count=()=>get("tbody").querySelectorAll("tr.row").length;
const a="20261101T120000Z-one", b="20261102T120000Z-two", c="20261103T120000Z-three";
const delivery="scenario:file-delivery", discovery="scenario:discovery";
// Results holds the latest run of each scenario; the older run is only in Compare runs.
assert.deepEqual(opts("fRun"),["",b,c]);assert.equal(count(),4);
assert.match(get("ctx").textContent,/4 steps, 2 runs/);
assert.equal(get("health").children.length,2);
get("cmpScenario").value=delivery;get("cmpScenario").onchange();
assert.deepEqual([opts("cmpBase"),opts("cmpLater")],[[a],[b]]);
assert.deepEqual(new Set(opts("fScenario")),new Set(["",delivery,discovery]));
pick("fRun",c);assert.equal(get("fScenario").value,discovery);assert.equal(get("fRun").value,c);
assert.deepEqual(opts("fRun"),["",b,c]);assert.equal(count(),2);
assert.ok(get("tbody").querySelector("tr.row").textContent.includes("T1057"));
pick("fRun",b);assert.equal(get("fScenario").value,delivery);
pick("fRun","");assert.equal(get("fScenario").value,delivery);assert.equal(count(),2);
assert.equal(get("health").children.length,1);
pick("fTechnique","T1105");assert.equal(count(),1);
pick("fScenario",discovery);
assert.deepEqual(opts("fRun"),["",c]);assert.equal(get("fTechnique").value,"");assert.equal(count(),2);
pick("fRun",c);assert.deepEqual(opts("fRun"),["",b,c]);assert.equal(get("fRun").value,c);
assert.deepEqual(new Set(opts("fScenario")),new Set(["",delivery,discovery]));
pick("fScenario",delivery);assert.equal(get("fRun").value,"");assert.equal(count(),2);
assert.deepEqual(opts("fRun"),["",b]);
pick("fRun",b);pick("fScenario","");assert.deepEqual(opts("fRun"),["",b,c]);assert.equal(count(),4);
// One outcome filter: a step is listed when Wazuh or S1 has the outcome.
assert.equal(get("fS1Outcome"),null);
assert.deepEqual(opts("fOutcome"),["","specific_detection","generic_detection","telemetry_only","no_detection_observed","not_assessable","not_collected"]);
for(const [outcome,steps] of [["specific_detection",0],["generic_detection",1],["telemetry_only",3],
  ["no_detection_observed",1],["not_assessable",0],["not_collected",2]]){pick("fOutcome",outcome);assert.equal(count(),steps,outcome);}
pick("fOutcome","");assert.equal(count(),4);
pick("fRun",c);pick("fTactic","discovery");pick("fOutcome","telemetry_only");
get("clearFilters").click();
for(const id of ["fScenario","fRun","fTactic","fTechnique","fOutcome"]) assert.equal(get(id).value,"");
assert.deepEqual(opts("fRun"),["",b,c]);assert.equal(count(),4);w.close();
"""
        subprocess.run(["node", "-e", script], input=build_dashboard.render_html(data), text=True, check=True)

    def test_a_run_belongs_to_its_own_card_only(self):
        """A run of thief-lab-v2 must not show under thief-lab, which its name starts with."""
        if not shutil.which("node") or subprocess.run(
                ["node", "-e", "require.resolve('jsdom')"], capture_output=True).returncode:
            self.skipTest("Install jsdom for the optional dashboard interaction test")
        specs = [{"scenario": "thief-lab", "name": "Thief-Lab", "adversary_id": "one"},
                 {"scenario": "thief-lab-v2", "name": "Thief Lab v2", "adversary_id": "two"},
                 {"scenario": "discovery", "name": "Discovery", "adversary_id": "three"},
                 {"scenario": "no-id", "name": "Card without an ID"}]
        by_id = self.run_data(1, "a", name="thief-lab-v2")
        by_id["profile"] = {"adversary_id": "two", "name": "Thief-Lab"}   # the ID decides, not the name
        by_name = self.run_data(2, "b", name="discovery")                 # an older run that saved no ID
        data = build_dashboard.build_data([by_id, by_name], specs)
        script = r"""
const assert=require("node:assert/strict"), {JSDOM}=require("jsdom");
const {window:w}=new JSDOM(require("fs").readFileSync(0,"utf8"),{runScripts:"dangerously",pretendToBeVisual:true});
const last=i=>w.eval(`(lastRun(DATA.scenarios[${i}])||[{}])[0].run_id||"none"`);
assert.equal(last(0),"none");
assert.equal(last(1),"20261101T120000Z-a");
assert.equal(last(2),"20261102T120000Z-b");
assert.equal(last(3),"none");
const names=Array.from(w.document.getElementById("fScenario").options,o=>o.textContent);
assert.deepEqual(names,["All scenarios","Discovery","Thief Lab v2"]);w.close();
"""
        subprocess.run(["node", "-e", script], input=build_dashboard.render_html(data), text=True, check=True)

    def test_upload_preview_shows_commands_as_text(self):
        if not shutil.which("node") or subprocess.run(
                ["node", "-e", "require.resolve('jsdom')"], capture_output=True).returncode:
            self.skipTest("Install jsdom for the optional dashboard interaction test")
        script = r"""
const assert=require("node:assert/strict"), {JSDOM}=require("jsdom");
const {window:w}=new JSDOM(require("fs").readFileSync(0,"utf8"),{runScripts:"dangerously",pretendToBeVisual:true});
assert.equal(w.document.getElementById("upPanel").hidden,true);   // a saved copy can't upload
const shell={shell:"psh",platform:"windows",command:"<img src=x onerror=alert(1)>",timeout:120,cleanup:["Remove-Item x"],
  payloads:["note.ps1"],parsers:[{module:"m",parserconfigs:[{source:"host.file.path"}]}]};
const step={name:"<b>Find</b>",description:"",tactic:"collection",technique_id:"T1005",technique_name:"Data",on_caldera:false,shells:[shell]};
const box=w.uploadPreview({name:"Lab",description:"",warnings:["This scenario won't clean up after itself."],
  steps:[step,{...step,on_caldera:true,shells:[{...shell,cleanup:[],payloads:[],parsers:[],timeout:null}]}]},"yaml");
assert.equal(box.querySelectorAll("img,b").length,0);
const text=box.textContent;
for(const part of ["<b>Find</b>","<img src=x onerror=alert(1)>","stops after 120 s","Remove-Item x","Payload files: note.ps1",
  "Passes on to later steps: host.file.path","No cleanup command","Will be added","Already there","won't clean up"]) assert.ok(text.includes(part),part);
assert.deepEqual(Array.from(box.querySelectorAll("button"),b=>b.textContent),["Add scenario","Cancel"]);w.close();
"""
        page = build_dashboard.render_html(build_dashboard.build_data([], []))
        subprocess.run(["node", "-e", script], input=page, text=True, check=True)

    def test_offline_compare_controls(self):
        # Optional: Node with jsdom exercises the actual embedded dashboard script offline.
        if not shutil.which("node") or subprocess.run(
                ["node", "-e", "require.resolve('jsdom')"], capture_output=True).returncode:
            self.skipTest("Install jsdom for the optional offline dashboard interaction test")
        runs = [self.run_data(1, "opA"), self.run_data(2, "opB"), self.run_data(3, "opC", complete=False),
                self.run_data(4, "only", name="discovery")]
        recollected = copy.deepcopy(runs[0])
        recollected["run_id"] = "20261105T120000Z-opA"
        runs.append(recollected)
        runs[2]["meta"]["windows_host"] = "OTHER-PC"
        runs[2]["result"]["results"].pop()
        runs[2]["result"]["results"].append(dict(runs[2]["result"]["results"][0], ability_id="new", ability_name="New step"))
        data = build_dashboard.build_data(runs, self.specs)
        script = r"""
const assert = require("node:assert/strict");
const {JSDOM, VirtualConsole} = require("jsdom");
const errors = [], console = new VirtualConsole();
console.on("jsdomError", err => errors.push(err.message));
const {window} = new JSDOM(require("node:fs").readFileSync(0,"utf8"), {
  pretendToBeVisual:true, runScripts:"dangerously", url:"file:///saved/index.html#compare", virtualConsole:console});
const get = id => window.document.getElementById(id);
const pick = (id,v) => {const s = get(id); s.value=v; assert.equal(s.value,v); s.onchange();};
assert.deepEqual(errors, []);
assert.ok(get("view-compare").classList.contains("on"));
assert.equal(get("cmpScenario").value,"scenario:file-delivery");
assert.equal(get("cmpScenario").options.length,2);
assert.ok([...get("cmpScenario").options].every(o => o.value));
assert.equal(get("cmpBase").options.length,2);
// Opens on two runs of one scenario on one endpoint, not on the newest two runs of anything.
assert.equal(get("cmpBase").value,"20261105T120000Z-opA");
assert.equal(get("cmpLater").value,"20261102T120000Z-opB");
assert.equal(get("cmpPanel").hidden,false);
assert.match(get("cmpNotice").textContent,/Both runs were on test-pc/);
assert.match(get("cmpBody").textContent,/Ran successfully/);
assert.doesNotMatch(get("view-compare").textContent,/reported_success/);
assert.deepEqual([...get("cmpLater").options].map(o => o.value),
  ["20261102T120000Z-opB","20261103T120000Z-opC"]);
const changes = () => [...get("cmpBody").rows].map(r => r.lastElementChild.textContent);
assert.deepEqual(changes(), ["Matched alert → Telemetry only","Same evidence category"]);
pick("cmpLater","20261103T120000Z-opC");
assert.match(get("cmpNotice").textContent,/Endpoint differs/);
assert.match(get("cmpNotice").textContent,/collection not confirmed complete/);
assert.deepEqual(changes(), ["Comparison limited","Only in earlier run","Only in later run"]);
pick("cmpBase","20261102T120000Z-opB");
assert.equal(get("cmpLater").value,"20261103T120000Z-opC");
pick("cmpScenario","scenario:discovery");
assert.equal(get("cmpLater").options.length,0);
assert.ok(get("cmpLater").disabled && get("cmpPanel").hidden);
assert.match(get("cmpNotice").textContent,/run it again to compare/);
assert.deepEqual(errors, []);
window.close();
"""
        subprocess.run(["node", "-e", script], input=build_dashboard.render_html(data), text=True, check=True)


class S1ThreatTests(unittest.TestCase):
    """Whether S1 had a threat for a run, read from the saved threat files."""
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def save(self, new=(), known=(), agent="found", finalized=True, explore=0, matched=()):
        run = self.root / "run"
        (run / "results").mkdir(parents=True, exist_ok=True)
        window = {"window_start": "2026-12-13T12:00:00+00:00", "window_end": "2026-12-13T12:10:00+00:00",
                  "window_finalized": finalized}
        files = {
            "results/results.json": {"results": [{"link_id": "one", "host": "PC", "outcome": "telemetry_only",
                "ability_name": "List files", "technique_id": "T1083", "run_utc": "2026-12-13T12:02:00Z"}]},
            "run-metadata.json": {"operation_id": "op", "windows_host": "PC"},
            "s1-ability-correlation.json": {"operation_id": "op", "windows_host": "PC",
                "s1_agent_observation_at_collection": agent, "explore_event_count": explore,
                "new_threat_count": len(new), "results": [{"link_id": "one",
                    "s1_assessment": "s1_process_observed" if matched else "not_assessable",
                    "matched_events": [{"event_id": "e", "s1_threat_id": i} for i in matched]}]},
            "s1-threats.json": dict(window, threats=[{"id": i, "raw": "PRIVATE-RAW", "threatInfo": {
                "createdAt": "2026-12-13T12:03:00Z", "threatName": "new.exe", "classification": "Malware",
                "confidenceLevel": "malicious"}} for i in new]),
            "s1-threat-events.json": dict(window, collection_status="success", threats_scanned=[
                {"id": i, "created_at": created, "name": "old.exe", "in_window_event_count": count}
                for i, created, count in known]),
        }
        for name, content in files.items():
            (run / name).write_text(json.dumps(content), encoding="utf-8")
        return build_dashboard.build_data(build_dashboard.load_runs(self.root), [])

    def status(self, **saved):
        return self.save(**saved)["runs"][0]["s1"]["threat"]

    def test_new_threat_carries_its_details_but_no_raw_record(self):
        data = self.save(new=["7"], known=[("7", "2026-12-13T12:03:00Z", 4)])
        threat = data["runs"][0]["s1"]["threat"]
        self.assertEqual(threat["status"], "new")
        self.assertEqual({k: threat["threats"][0][k] for k in ("name", "classification", "confidence", "event_count")},
                         {"name": "new.exe", "classification": "Malware", "confidence": "malicious", "event_count": 4})
        self.assertNotIn("PRIVATE-RAW", build_dashboard.render_html(data))

    def test_evidence_from_an_older_threat_is_not_called_new(self):
        threat = self.status(known=[("1", "2026-12-12T09:00:00Z", 51), ("2", "2026-12-12T10:00:00Z", 0)], explore=51)
        self.assertEqual(threat["status"], "earlier")
        self.assertEqual([t["id"] for t in threat["threats"]], ["1"])   # the idle threat is left out
        self.assertIsNone(threat["threats"][0]["classification"])       # runs saved before it was collected

    def test_threat_raised_after_the_window_is_not_called_earlier(self):
        threat = self.status(known=[("1", "2026-12-13T12:15:00Z", 0)], explore=3, matched=["1"])
        self.assertEqual(threat["status"], "later")

    def test_no_threat_needs_a_present_agent_and_a_finished_window(self):
        idle = [("1", "2026-12-12T09:00:00Z", 0)]
        self.assertEqual(self.status(known=idle), {"status": "none", "threats": []})
        self.assertEqual(self.status(known=idle, agent="not_found")["status"], "unknown")
        self.assertEqual(self.status(known=idle, finalized=False)["status"], "unknown")
        self.assertEqual(self.status(known=idle, explore=5)["status"], "unknown")

    def test_missing_threat_files_are_unknown_not_no_threat(self):
        self.save()
        (self.root / "run" / "s1-threats.json").unlink()
        run = build_dashboard.load_runs(self.root)[0]
        self.assertEqual(run["s1_summary"]["threat"], {"status": "unknown", "threats": []})

    def test_exported_report_covers_both_controls(self):
        if not shutil.which("node") or subprocess.run(
                ["node", "-e", "require.resolve('jsdom')"], capture_output=True).returncode:
            self.skipTest("Install jsdom for the optional offline report interaction test")
        data = self.save(new=["7"], known=[("7", "2026-12-13T12:03:00Z", 4)], explore=4, matched=["7"])
        script = r"""
const assert = require("node:assert/strict"), {JSDOM} = require("jsdom");
const {window:w} = new JSDOM(require("fs").readFileSync(0,"utf8"), {runScripts:"dangerously", pretendToBeVisual:true});
const get = id => w.document.getElementById(id);
assert.match(get("s1Threats").textContent,/S1 raised a new threat.*new\.exe.*Malware.*malicious/);
assert.match(get("tbody").querySelector("tr.det").textContent,/new\.exe.*Malware.*ID 7/);
get("fRun").value="run"; get("fRun").dispatchEvent(new w.Event("change"));
let file;
w.download = (name,html,type) => {file={name,html,type};};
get("dlReport").click();
const doc = new JSDOM(file.html).window.document, text = doc.body.textContent;
assert.match(text,/Wazuh and SentinelOne/);
assert.match(text,/S1 raised a new threat/);
const [steps,threats] = doc.querySelectorAll("table");
assert.equal(steps.querySelectorAll("th").length,5);
assert.match(steps.querySelector("tbody tr").textContent,/Telemetry only.*Matched S1 events: 1/);
assert.match(threats.querySelector("tbody tr").textContent,/new\.exe.*Malware.*malicious.*During this run/);
w.close();
"""
        subprocess.run(["node", "-e", script], input=build_dashboard.render_html(data), text=True, check=True)


class ControlReportTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def write(self, run, source, content):
        path = self.root / run / reporting.FILES[source]
        path.parent.mkdir(parents=True, exist_ok=True)
        data = content if isinstance(content, bytes) else json.dumps(content).encode("utf-8-sig")
        path.write_bytes(data)
        return hashlib.sha256(data).hexdigest()

    def test_shared_outcomes_join_only_matching_run_and_link(self):
        self.write("same", "wazuh", {"results": [{"link_id": "step-1", "host": "Office",
            "outcome": "detected_unlabelled", "ability_name": "Test ability"}]})
        self.write("same", "s1", {"operation_id": "op-1", "windows_host": "Office",
            "results": [{"link_id": "step-1", "s1_assessment": "s1_specific_indicator_observed",
                         "matched_specific_indicators": ["Service Create"],
                         "matched_events": [{"event_id": "event-1", "raw": "PRIVATE-RAW"}]}]})
        (self.root / "same" / "run-metadata.json").write_text(
            json.dumps({"operation_id": "op-1", "windows_host": "Office"}), encoding="utf-8")
        data = build_dashboard.build_data(build_dashboard.load_runs(self.root), [], runs_dir=self.root)
        row = data["rows"][0]
        self.assertEqual((row["wazuh_outcome"], row["s1_outcome"]),
                         ("generic_detection", "generic_detection"))
        self.assertEqual(row["s1_evidence_event_ids"], ["event-1"])
        page = build_dashboard.render_html(data)
        self.assertIn('"s1_outcome": "generic_detection"', page)
        self.assertNotIn("PRIVATE-RAW", page)

    def test_separate_folders_never_merge_on_endpoint(self):
        self.write("first", "wazuh", {"results": [{"host": "Office"}]})
        original = self.write("second", "s1", {"windows_host": "Office", "results": []})
        first, second = reporting.catalog(self.root, build_dashboard.load_runs(self.root))
        self.assertEqual(first["endpoint"], second["endpoint"])
        self.assertEqual(first["endpoint"], "Office")
        self.assertIsNone(first["files"]["s1"]["rows"])
        self.assertEqual(first["files"]["s1"]["status"], "missing")
        self.assertEqual(second["files"]["wazuh"]["status"], "missing")
        self.assertEqual(second["files"]["s1"]["rows"], 0)
        self.assertEqual(second["files"]["s1"]["sha256"], original)

    def test_scenario_names_are_independent_of_endpoints(self):
        for folder, key, host in (("first", "wazuh", "Office"), ("second", "s1", "Remote")):
            self.write(folder, key, {"windows_host": host, "results": []})
            (self.root / folder / "caldera-report.json").write_text(
                json.dumps({"adversary": {"name": "  Document review  ", "adversary_id": folder}}),
                encoding="utf-8")
        entries = reporting.catalog(self.root, build_dashboard.load_runs(self.root))
        self.assertEqual([r["scenario_name"] for r in entries], ["Document review"] * 2)
        self.assertEqual([r["endpoint"] for r in entries], ["Office", "Remote"])
        self.assertEqual([r["run_id"] for r in entries], ["first", "second"])

    def test_missing_profile_uses_saved_names_and_never_guesses_from_endpoint(self):
        self.write("a", "wazuh", {"results": []})
        (self.root / "a" / "run-metadata.json").write_text('{"scenario":"Monthly review"}', encoding="utf-8")
        self.write("b", "s1", {"scenario_name": "Daily review", "results": []})
        self.write("c-Office", "s1", {"windows_host": "Office", "results": []})
        entries = reporting.catalog(self.root, build_dashboard.load_runs(self.root))
        self.assertEqual([r["scenario_name"] for r in entries], ["Monthly review", "Daily review", ""])
        self.assertEqual(entries[-1]["name"], "c-Office")

    def test_live_index_discovers_new_reports_and_metadata(self):
        index = reporting.ReportIndex()
        self.assertEqual(json.loads(index.snapshot(self.root)), [])
        self.write("a", "wazuh", {"results": [{"step_output": "PRIVATE-OUTPUT"}]})
        first = index.snapshot(self.root)
        self.assertIs(index.snapshot(self.root), first)
        self.assertNotIn(b"PRIVATE-OUTPUT", first)
        self.assertEqual(json.loads(first)[0]["scenario_name"], "")
        (self.root / "a" / "run-metadata.json").write_text('{"scenario":"Daily review"}', encoding="utf-8")
        self.write("a", "s1", {"results": [{}]})
        self.write("b", "s1", {"scenario_name": "Monthly review", "results": []})
        current = json.loads(index.snapshot(self.root))
        self.assertEqual([r["scenario_name"] for r in current], ["Daily review", "Monthly review"])
        self.assertEqual(current[0]["files"]["s1"]["rows"], 1)
        self.write("b", "s1", {"scenario_name": "Updated review", "results": [{}, {}]})
        updated = json.loads(index.snapshot(self.root))
        self.assertEqual(updated[1]["scenario_name"], "Updated review")
        self.assertEqual(updated[1]["files"]["s1"]["rows"], 2)

    def test_malformed_files_and_missing_rows(self):
        self.write("broken", "wazuh", b"{")
        self.write("broken", "s1", {"results": [None]})
        self.write("valid", "wazuh", {"results": []})
        broken, valid = reporting.catalog(self.root, [])
        self.assertEqual(broken["files"]["wazuh"]["status"], "unreadable")
        self.assertEqual(broken["files"]["s1"]["status"], "invalid")
        self.assertEqual(valid["files"]["wazuh"]["status"], "saved")

    def test_inconsistent_sources_and_private_fields(self):
        self.write("same", "wazuh", {"results": [{"step_output": "PRIVATE-OUTPUT",
            "archive_evidence": [{"unused": "PRIVATE-ARCHIVE"}],
            "evidence": [{"command_line": "PRIVATE-COMMAND"}]}]})
        self.write("same", "s1", {"operation_id": "other", "windows_host": "Office-B",
            "results": [{"text": "PRIVATE-RAW"}, {}]})
        (self.root / "same" / "run-metadata.json").write_text(
            json.dumps({"windows_host": "Office-A", "operation_id": "op"}), encoding="utf-8")
        data = build_dashboard.build_data(build_dashboard.load_runs(self.root), [], runs_dir=self.root)
        self.assertEqual(len(data["report_files"][0]["issues"]), 3)
        self.assertNotIn("PRIVATE-", json.dumps(data["report_files"]))
        offline = build_dashboard.render_html(data)
        self.assertNotIn("PRIVATE-", offline)
        self.assertIn('"archive_count": 1', offline)
        self.assertEqual(data["rows"][0]["step_output"], "PRIVATE-OUTPUT")
        self.assertIn('id="view-reports"', build_dashboard.render_html(data, served=True))

    def test_self_contained_view_and_safe_text(self):
        self.write("local", "s1", {"windows_host": "</script><b>text</b>", "results": []})
        page = build_dashboard.render_html(build_dashboard.build_data([], [], runs_dir=self.root))
        self.assertEqual(page.count('data-v="reports"'), 1)
        self.assertIn('id="view-results"', page)
        self.assertNotIn("/*__", page)
        self.assertNotIn("</script><b>text</b>", page)
        self.assertNotIn('<script src=', page)

    def test_saved_reports_have_only_csv_export(self):
        data = build_dashboard.build_data([], [], runs_dir=self.root)
        for served in (False, True):
            with self.subTest(served=served):
                page = build_dashboard.render_html(data, served=served)
                view = page.split('id="view-reports"', 1)[1].split('id="view-compare"', 1)[0]
                self.assertIn('id="reportExport"', view)
                self.assertIn('id="reportScenario"', view)
                self.assertIn('id="reportHost"', view)
                self.assertNotIn('type="file"', view)
                for token in ("reportOpen", "reportSchema", "reportHelp", "reportFormat",
                              "Open report", "Download JSON schema", "detection-report.schema.json"):
                    self.assertNotIn(token, page)

    @unittest.skipUnless(shutil.which("node"), "Node is optional for the standalone format checks")
    def test_browser_format(self):
        fmt = reporting.embed("/*__REPORT_FORMAT__*/")
        script = fmt + r"""
const assert = require("node:assert/strict");
const fmt = reportFormat, now = "2026-01-01T00:00:00Z";
const result = {outcome:"not_assessable",alert_coverage:"unknown",telemetry_status:"unknown",
  alert_refs:[],telemetry_refs:[],coverage_refs:[],notes:"No source supplied."};
const activity = {scenario_id:"a",scenario_name:"Office",operation_id:"op",endpoint_id:"desk",
  step_id:"001",step_name:"Record",category:null,technique_ids:[],activity_status:"unknown",
  activity_at_utc:null,window_start_utc:now,window_end_utc:now,activity_refs:[],results:{one:result}};
const data = {schema_version:"1.0.0-draft.1",data_kind:"synthetic",evaluation_id:"doc",
  evaluation_name:"Office",revision:1,generated_at_utc:now,controls:{one:"Example"},
  activities:[activity],sources:{},evidence:{}};
assert.equal(fmt.validate(data),data);
assert.equal(fmt.observations(data)[0].step_id,"001");
assert.deepEqual(fmt.evidenceRows(data,null),[]);
assert.throws(()=>fmt.parse('{"x":1,"\\u0078":2}'),/duplicate/);
assert.throws(()=>fmt.validate({...data,activities:[activity,activity]}),/duplicates/);
assert.throws(()=>fmt.validate({...data,controls:{one:"A",two:"B"}}),/each declared control/);
assert.throws(()=>fmt.validate({...data,generated_at_utc:"2026-02-30T00:00:00Z"}),/UTC/);
assert.throws(()=>fmt.validate({...data,activities:[{...activity,activity_refs:["missing"]}]}),/missing evidence/);
assert.equal(fmt.csv(["name"],[{name:" =1+1"}]),"\ufeffname\r\n' =1+1\r\n");
"""
        subprocess.run(["node", "-"], input=script.encode(), check=True, timeout=15)

if __name__ == "__main__":
    unittest.main()
