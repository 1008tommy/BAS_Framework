"""Uploading a Caldera adversary YAML, against a fake Caldera. Nothing here contacts a server."""
import http.client
import json
import tempfile
import threading
import unittest
import uuid
from copy import deepcopy
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

import yaml

import reporting.build_dashboard as build_dashboard
import reporting.serve_dashboard as serve_dashboard
from collection.caldera_api import Caldera, NotFound
from collection.run_scenario import load_spec
from collection.scenario_upload import add_scenario, preview_scenario, read_scenario

EXPORTS = Path(__file__).resolve().parents[2] / "Scenarios" / "exports"
LOLBAS = (EXPORTS / "LOLBAS Lab.yaml").read_text(encoding="utf-8")
EXECUTOR_KEYS = {"name", "platform", "command", "code", "language", "build_target", "payloads", "uploads",
                 "timeout", "parsers", "cleanup", "variations", "additional_info"}


class FakeCaldera(Caldera):
    """The parts of the Caldera 5.3.0 API that upload uses, including its odd handling of IDs."""

    def __init__(self, *args, **kwargs):
        self.objects = {"abilities": {}, "adversaries": {}}
        self.facts = []
        self.calls = []

    def _request(self, method, path, body=None, **kwargs):
        self.calls.append((method, path))
        kind, _, ident = path.partition("/")
        if method == "GET" and kind == "sources":
            return [{"id": "s", "name": "basic", "facts": self.facts}]
        if method == "GET":
            if ident not in self.objects[kind]:
                raise NotFound(f"Caldera API HTTP 404 on GET {path}")
            return deepcopy(self.objects[kind][ident])
        if method != "POST" or ident:
            raise AssertionError(f"upload must only read and create, not {method} {path}")
        body = deepcopy(body)
        body.pop("id", None)   # 5.3.0 ignores "id" and makes up a random one
        key = {"abilities": "ability_id", "adversaries": "adversary_id"}[kind]
        body[key] = body.get(key) or str(uuid.uuid4())
        if body[key] in self.objects[kind]:
            raise ValueError(f"Caldera API HTTP 400 on POST {path}: already exists")
        if kind == "abilities":
            if not {"name", "tactic", "technique_id", "technique_name"} <= set(body) or not body["executors"]:
                raise ValueError("Caldera API HTTP 500 on POST abilities")
            for item in body["executors"]:
                if set(item) - EXECUTOR_KEYS or not isinstance(item.get("cleanup", []), list):
                    raise ValueError("Caldera API HTTP 500 on POST abilities")
                for parser in item.get("parsers", []):   # the API fills in the settings that were not sent
                    parser["parserconfigs"] = [{"edge": "", "target": "", "custom_parser_vals": {}, **config}
                                               for config in parser["parserconfigs"]]
        self.objects[kind][body[key]] = body
        return deepcopy(body)

    def posts(self):
        return [path for method, path in self.calls if method == "POST"]


def scenario_yaml(name="Thief Lab v2", **shell):
    """A two-step scenario. shell overrides settings of the first step's command."""
    first = {"psh": None, "platform": "windows", "command": "Get-Item C:\\BASLab\\input", **shell}
    return yaml.safe_dump({
        "id": "11111111-2222-4333-8444-555555555555", "name": name, "description": "Two test steps",
        "atomic_ordering": ["step-one", "step-two"], "abilities": {
            "step-one": {"name": "Find a file", "tactic": "collection", "technique_id": "T1005",
                         "technique_name": "Data from Local System", "executors": [first]},
            "step-two": {"name": "Copy the file", "tactic": "collection", "technique_id": "T1074.001",
                         "technique_name": "Local Data Staging", "executors": [
                             {"psh": None, "platform": "windows", "command": "Copy-Item '#{host.file.path}' C:\\BASLab"}]}}})


class ReadScenarioTests(unittest.TestCase):
    def test_lolbas_keeps_its_cleanup_commands(self):
        source = yaml.safe_load(LOLBAS)
        scenario = read_scenario(LOLBAS)
        self.assertEqual(scenario["order"], source["atomic_ordering"])
        for ident, step in scenario["abilities"].items():
            executor = source["abilities"][ident]["executors"][0]
            self.assertEqual(step["shells"][0]["command"], executor["command"].strip())
            self.assertEqual(step["shells"][0]["cleanup"],
                             [executor["cleanup"].strip()] if executor.get("cleanup") else [])
        self.assertEqual(sum(bool(step["shells"][0]["cleanup"]) for step in scenario["abilities"].values()), 4)

    def test_every_saved_export_can_be_read(self):
        for path in EXPORTS.glob("*.yaml"):
            with self.subTest(path=path.name):
                self.assertTrue(read_scenario(path.read_text(encoding="utf-8-sig"))["abilities"])

    def test_both_ways_of_writing_parsers_give_the_api_form(self):
        module, config = "plugins.stockpile.app.parsers.basic", {"source": "host.file.path"}
        for parsers in ({module: [config]}, [{"module": module, "parserconfigs": [config]}]):
            step = read_scenario(scenario_yaml(parsers=parsers))["abilities"]["step-one"]
            self.assertEqual(step["shells"][0]["parsers"], [{"module": module, "parserconfigs": [config]}])

    def test_files_that_are_not_a_usable_scenario_are_refused(self):
        good = yaml.safe_load(scenario_yaml())
        def changed(**fields):
            return yaml.safe_dump({**good, **fields})
        cases = {"not valid YAML": "a: [", "not a Caldera adversary": "just text",
                 "over 1 MB": "#" * 1_000_001, "must be a UUID": changed(id="../../x"),
                 "no name": changed(name=""), "no steps": changed(atomic_ordering=[]),
                 "the most that can be added": changed(atomic_ordering=["step-one"] * 101),
                 "no command": scenario_yaml(command=" "), "timeout": scenario_yaml(timeout="soon"),
                 "cleanup must be text": scenario_yaml(cleanup={"a": 1}),
                 "each parser needs a source": scenario_yaml(parsers={"m": [{}]}),
                 "doesn't accept": scenario_yaml(parsers={"m": [{"source": "a", "target": "b"}]}),
                 "which shell": scenario_yaml(cmd=None)}
        for message, text in cases.items():
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                read_scenario(text)


class UploadTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.cards = Path(folder.name) / "scenarios"
        self.cards.mkdir()
        self.local = Path(folder.name) / "local" / "scenarios"
        self.client = FakeCaldera()

    def add(self, text):
        return add_scenario(self.client, read_scenario(text), self.local, build_dashboard.load_scenarios(self.cards))

    def preview(self, text):
        return preview_scenario(self.client, read_scenario(text), build_dashboard.load_scenarios(self.cards))

    def test_preview_reads_only(self):
        found = self.preview(LOLBAS)
        self.assertEqual({method for method, _ in self.client.calls}, {"GET"})
        self.assertFalse(self.local.exists())
        self.assertEqual([step["on_caldera"] for step in found["steps"]], [False] * 5)
        self.assertEqual(found["warnings"], [])

    def test_lolbas_is_added_with_its_own_ids_and_cleanup_and_gets_a_card(self):
        card = self.add(LOLBAS)
        source = yaml.safe_load(LOLBAS)
        self.assertEqual(set(self.client.objects["abilities"]), set(source["atomic_ordering"]))
        self.assertEqual(self.client.objects["adversaries"][source["id"]]["atomic_ordering"], source["atomic_ordering"])
        for ident, saved in self.client.objects["abilities"].items():
            executor = source["abilities"][ident]["executors"][0]
            self.assertEqual(saved["executors"][0]["cleanup"],
                             [executor["cleanup"].strip()] if executor.get("cleanup") else [])
            self.assertEqual(saved["executors"][0]["timeout"], 60)
        self.assertEqual(load_spec(self.local / "lolbas-lab.json"), card)
        shown = build_dashboard.load_scenarios(self.cards)[0]
        self.assertEqual((shown["local"], shown["file"], shown["tactics"]),
                         (True, "local/scenarios/lolbas-lab.json", ["command-and-control", "defense-evasion"]))
        self.assertEqual(shown["expected_techniques"], ["T1105", "T1140", "T1197", "T1202", "T1218.011"])

    def test_payloads_parsers_and_timeout_reach_caldera(self):
        parsers = {"plugins.stockpile.app.parsers.basic": [{"source": "host.file.path"}]}
        text = scenario_yaml(payloads=["note.ps1"], parsers=parsers, timeout=120, cleanup="Remove-Item x")
        shell = self.preview(text)["steps"][0]["shells"][0]
        self.assertEqual((shell["payloads"], shell["timeout"], shell["cleanup"]), (["note.ps1"], 120, ["Remove-Item x"]))
        self.add(text)
        saved = self.client.objects["abilities"]["step-one"]["executors"][0]
        self.assertEqual((saved["payloads"], saved["timeout"], saved["cleanup"]), (["note.ps1"], 120, ["Remove-Item x"]))
        self.assertEqual(saved["parsers"][0]["parserconfigs"][0]["source"], "host.file.path")

    def test_warnings_for_missing_cleanup_and_values(self):
        warnings = self.preview(scenario_yaml())["warnings"]
        self.assertEqual(warnings[0], "This scenario won't clean up after itself.")
        self.assertRegex(warnings[1], "Step 2 .*needs host.file.path")
        parsers = {"m": [{"source": "host.file.path"}]}
        self.assertEqual(self.preview(scenario_yaml(parsers=parsers, cleanup="x"))["warnings"], [])
        self.client.facts = [{"trait": "host.file.path", "value": "C:\\BASLab\\a.txt"}]
        self.assertEqual(self.preview(scenario_yaml(cleanup="x"))["warnings"], [])

    def test_warnings_for_steps_that_will_not_run_as_expected(self):
        source = yaml.safe_load(scenario_yaml(platform="linux", uploads=["a.txt"]))
        source["abilities"]["step-one"]["technique_id"] = None
        text = " ".join(self.preview(yaml.safe_dump(source))["warnings"])
        for part in ("no Windows command", "no ATT&CK technique ID", "doesn't carry over its uploads"):
            self.assertIn(part, text)

    def test_calderas_copy_is_shown_and_never_replaced(self):
        self.add(scenario_yaml(cleanup="Remove-Item x"))
        (self.local / "thief-lab-v2.json").unlink()
        before = deepcopy(self.client.objects)
        self.client.calls.clear()
        other = scenario_yaml(command="Get-Item C:\\Other")
        found = self.preview(other)
        self.assertTrue(found["on_caldera"] and all(step["on_caldera"] for step in found["steps"]))
        self.assertEqual(found["steps"][0]["shells"][0]["command"], "Get-Item C:\\BASLab\\input")
        self.assertRegex(" ".join(found["warnings"]), "Step 1 .*different content")
        self.add(other)
        self.assertEqual((self.client.posts(), self.client.objects), ([], before))

    def test_export_without_cleanup_still_matches_calderas_fuller_copy(self):
        self.add(scenario_yaml(cleanup="Remove-Item x", timeout=90))
        (self.local / "thief-lab-v2.json").unlink()
        self.assertFalse(any("different" in text or "clean up" in text
                             for text in self.preview(scenario_yaml())["warnings"]))

    def test_a_failed_add_can_be_repeated_and_leaves_no_card(self):
        create = self.client.create_ability
        with patch.object(self.client, "create_ability", side_effect=[None, ValueError("HTTP 500")]), \
             self.assertRaisesRegex(ValueError, "HTTP 500"):
            self.add(scenario_yaml())
        self.assertFalse(self.local.exists())
        create({"ability_id": "step-one", "name": "Find a file", "tactic": "collection", "technique_id": "T1005",
                "technique_name": "Data from Local System", "executors": [
                    {"name": "psh", "platform": "windows", "command": "Get-Item C:\\BASLab\\input", "timeout": 60}]})
        self.client.calls.clear()
        self.add(scenario_yaml())
        self.assertEqual(self.client.posts(), ["abilities", "adversaries"])

    def test_no_card_when_caldera_saves_something_else(self):
        """What would happen if id were sent instead of ability_id: Caldera makes up its own."""
        create = self.client.create_ability
        with patch.object(self.client, "create_ability",
                          side_effect=lambda body: create({**body, "id": body["ability_id"], "ability_id": ""})), \
             self.assertRaisesRegex(ValueError, "did not save the scenario as it was sent"):
            self.add(scenario_yaml())
        self.assertFalse(self.local.exists())

    def test_step_missing_from_file_and_caldera_is_refused(self):
        source = yaml.safe_load(scenario_yaml())
        del source["abilities"]["step-two"]
        with self.assertRaisesRegex(ValueError, "Step 2 .*not in the file or on Caldera"):
            self.preview(yaml.safe_dump(source))

    def test_scenario_with_a_card_is_refused_and_names_never_collide(self):
        cards = build_dashboard.load_scenarios(serve_dashboard.SCENARIOS)
        for name in ("LOLBAS Lab.yaml", "APT29 S1 Step 2 - After Agent Deployed.yaml"):
            text = (EXPORTS / name).read_text(encoding="utf-8-sig")
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "already on the page"):
                preview_scenario(self.client, read_scenario(text), cards)
        card = add_scenario(self.client, read_scenario(scenario_yaml("Thief Lab")), self.local, cards)
        self.assertEqual(card["scenario"], "thief-lab-11111111")

    def test_card_from_git_wins_over_the_same_local_card(self):
        self.add(LOLBAS)
        shared = json.loads((serve_dashboard.SCENARIOS / "lolbas.json").read_text(encoding="utf-8"))
        (self.cards / "lolbas.json").write_text(json.dumps(shared), encoding="utf-8")
        self.assertEqual([(card["scenario"], card["local"]) for card in build_dashboard.load_scenarios(self.cards)],
                         [("lolbas", False)])


class UploadServerTests(unittest.TestCase):
    """The real request handler on a free localhost port, with the fake Caldera behind it."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        root = Path(folder.name)
        (root / "scenarios").mkdir()
        (root / "config.json").write_text(json.dumps({"caldera_url": "http://caldera.test:8888"}), encoding="utf-8")
        self.client = FakeCaldera()
        for name, value in (("CONFIG", root / "config.json"), ("SCENARIOS", root / "scenarios"),
                            ("Caldera", lambda *args: self.client), ("JOBS", {})):
            patcher = patch.object(serve_dashboard, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), serve_dashboard.Handler)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.page = f"127.0.0.1:{self.server.server_port}"

    def post(self, path, body, **headers):
        connection = http.client.HTTPConnection(self.page, timeout=10)
        self.addCleanup(connection.close)
        sent = {"Origin": f"http://{self.page}", "Content-Type": "application/json", **headers}
        connection.request("POST", path, json.dumps(body), {key: value for key, value in sent.items() if value})
        reply = connection.getresponse()
        return reply.status, json.loads(reply.read())

    def test_only_the_dashboard_page_can_launch_or_upload(self):
        others = [{"Origin": "http://evil.test"}, {"Origin": None}, {"Origin": "null"},
                  {"Content-Type": "text/plain"}, {"Host": "evil.test", "Origin": "http://evil.test"}]
        for path in ("/api/launch", "/api/scenario/preview", "/api/scenario/add"):
            for headers in others:
                with self.subTest(path=path, headers=headers):
                    self.assertEqual(self.post(path, {"yaml": LOLBAS}, **headers)[0], 403)
        self.assertEqual(self.client.calls, [])
        self.assertEqual(self.post("/api/launch", {"scenario": "nope"})[0], 400)

    def test_preview_then_add_then_launchable(self):
        status, reply = self.post("/api/scenario/preview", {"yaml": LOLBAS})
        self.assertEqual((status, len(reply["preview"]["steps"]), self.client.posts()), (200, 5, []))
        status, reply = self.post("/api/scenario/add", {"yaml": LOLBAS})
        self.assertEqual((status, reply["added"], [card["scenario"] for card in reply["scenarios"]]),
                         (200, "LOLBAS Lab", ["lolbas-lab"]))
        self.assertIn("lolbas-lab", serve_dashboard.valid_scenarios())
        self.assertTrue(Path(serve_dashboard.scenario_command("lolbas-lab")[3]).is_file())
        status, reply = self.post("/api/scenario/add", {"yaml": LOLBAS})
        self.assertEqual(status, 400)
        self.assertIn("already on the page", reply["error"])

    def test_problems_are_explained_and_nothing_is_added(self):
        for body, status, message in (({"yaml": "a: ["}, 400, "not valid YAML"), ({}, 400, "No file"),
                                      ([], 400, "bad json"), ({"yaml": "x" * 2_100_000}, 413, "too large")):
            with self.subTest(message=message):
                reply = self.post("/api/scenario/add", body)
                self.assertEqual(reply[0], status)
                self.assertIn(message, reply[1]["error"])
        serve_dashboard.JOBS["job"] = {"state": "running", "log": []}
        self.assertEqual(self.post("/api/scenario/add", {"yaml": LOLBAS})[0], 409)
        self.assertEqual(self.client.posts(), [])


if __name__ == "__main__":
    unittest.main()
