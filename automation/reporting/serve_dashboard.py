"""Local control console for the Wazuh BAS pipeline (localhost only). Python 3.11+.

Serves the dashboard and launches scenarios through bas.py; each launch then collects
Wazuh and SentinelOne for the same operation. It binds to 127.0.0.1 only and reuses run_scenario's
target agent, plain-text obfuscator, and cleanup checks. Credentials
come from the environment or config, or are entered once at startup, then passed to child
processes via the environment. Each job's activity log is kept in console-logs/
(gitignored). Start it from the collector folder:

    python bas.py serve-dashboard      then open http://127.0.0.1:8787
"""
import argparse
import getpass
import json
import os
import re
import shlex
import subprocess
import sys
import threading
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs, urlsplit

import reporting.build_dashboard as bd
import reporting
import collection.collect_operation as collect_operation
import collection.collect_s1 as collect_s1
from collection.caldera_api import Caldera
from collection.collect_controls import reachable
from collection.run_scenario import check_target, load_spec
from collection.scenario_upload import MAX_BYTES, add_scenario, preview_scenario, read_scenario

HERE = Path(__file__).resolve().parents[1]
RUNS = HERE / "runs"
REPORT_INDEX = reporting.ReportIndex()
SCENARIOS = HERE / "scenarios"
CONFIG = HERE / "config.json"
LOGS = None  # set by main(); finished job logs are written there
JOBS = {}
JOB_LOCK = threading.Lock()
UPLOAD_LOCK = threading.Lock()  # one scenario is added at a time


def latest_job(running_only=False):
    """Newest job id (or the newest one still running), or None."""
    with JOB_LOCK:
        return next((job for job, item in reversed(list(JOBS.items()))
                     if not running_only or item["state"] == "running"), None)


def render_page():
    runs = bd.load_runs(RUNS) if RUNS.exists() else []
    data = bd.build_data(runs, bd.load_scenarios(SCENARIOS), runs_dir=RUNS)
    config = json.loads(CONFIG.read_text(encoding="utf-8-sig")) if CONFIG.is_file() else {}
    data["default_host"] = config.get("windows_host")
    data["default_group"] = config.get("caldera_group", "red")
    data["active_job"] = latest_job(running_only=True)
    data["last_job"] = latest_job()  # the page shows this job's log again after any reload
    return bd.render_html(data, served=True).encode("utf-8")


def save_log(job, scenario):
    """Write a finished job's log to console-logs/ so it outlives the console."""
    if LOGS is None:
        return
    item = JOBS.get(job, {})
    try:
        LOGS.mkdir(exist_ok=True)
        name = f"{item.get('started', 'unknown')}-{scenario}-{job}.log"
        (LOGS / name).write_text("\n".join(item.get("log", [])) + "\n", encoding="utf-8")
    except OSError as error:
        item.setdefault("log", []).append(f"(could not save this log: {error})")


def check(name, probe):
    """Run one read-only lab probe; any failure becomes a failed check with its message."""
    try:
        return {"name": name, "ok": True, "detail": probe()}
    except Exception as error:  # urllib and paramiko raise many types; all mean "not ready"
        return {"name": name, "ok": False, "detail": str(error) or type(error).__name__}


def wazuh_agent_status(config, host=None):
    """Read-only: the manager's view of the endpoint's agent, which must be Active before a run."""
    host = host or config["windows_host"]
    mappings = {str(name).casefold(): value for name, value in (config.get("wazuh_agent_ids") or {}).items()}
    agent_id = mappings.get(host.casefold())
    if not agent_id and host.casefold() == str(config["windows_host"]).casefold():
        agent_id = config.get("wazuh_agent_id")
    if not agent_id:
        raise ValueError(f"No Wazuh agent ID configured for {host}; add it to wazuh_agent_ids")
    agent_id = str(agent_id)
    ssh = collect_operation.connect(config)
    try:
        out = collect_operation.remote(ssh, shlex.join(["sudo", "-k", "-S", "-p", "", "--",
                                       "/var/ossec/bin/agent_control", "-i", agent_id]),
                                       os.environ.get("BAS_SUDO_PASSWORD", ""))
    finally:
        ssh.close()
    status = re.search(r"Status:\s*(\w+)", out)
    state = status.group(1) if status else "unknown"
    if state != "Active":
        raise ValueError(f"agent {agent_id} on {host} is {state}; start WAZUH-MGR first and wait for the agent")
    return f"agent {agent_id} on {host} is Active"


def s1_agent_status(config, host=None):
    """Read-only GET: the S1 console answers over verified HTTPS and lists the endpoint's agent as online."""
    url = config.get("s1_url", "")
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname or parts.path not in ("", "/"):
        raise ValueError("s1_url in config.json must be an https:// server address")
    token = (os.environ.get("BAS_S1_API_TOKEN") or config.get("s1_api_token") or "").strip()
    if not token:
        raise ValueError("no S1 API token was entered")
    if not reachable(parts.hostname, parts.port or 443):   # fail in 3 s, not after a 30 s API timeout
        raise ValueError(f"S1 console {parts.hostname} is not reachable")
    host = host or config["windows_host"]
    short = host.split(".", 1)[0].casefold()
    pages = collect_s1.get_pages(url, token, {"computerName__contains": short, "limit": 100},
                                 "/web/api/v2.1/agents")
    agents = [a for page in pages for a in page if isinstance(a, dict)
              and str(a.get("computerName", "")).split(".", 1)[0].casefold() == short]
    if not agents:
        raise ValueError(f"no S1 agent for {host} in this S1 console")
    online = [a for a in agents if a.get("isActive") and not a.get("isDecommissioned")
              and not a.get("isUninstalled")]
    if not online:
        latest = max(agents, key=lambda a: str(a.get("lastActiveDate") or ""))
        raise ValueError(f"S1 agent on {host} is offline, last active {latest.get('lastActiveDate')}")
    current = max(online, key=lambda a: str(a.get("lastActiveDate") or ""))
    identity = f", UUID {current['uuid']}" if current.get("uuid") else ""
    return f"agent {current.get('agentVersion') or ''} on {host} is online{identity}".replace("  ", " ")


def preflight(scenario=None, full=False, steps=None):
    """Check the first selected agent and the control agents on selected hosts."""
    config = json.loads(CONFIG.read_text(encoding="utf-8-sig"))
    specs = selected_specs(scenario, chained=full, steps=steps) if scenario else [{}]
    initial = specs[0]
    host = initial.get("target_host") or config["windows_host"]
    group = initial.get("target_group") or config.get("caldera_group", "red")
    hosts = list(dict.fromkeys(spec.get("target_host") or config["windows_host"] for spec in specs))
    client = Caldera(config["caldera_url"], os.environ.get("BAS_CALDERA_KEY", ""))

    def caldera():
        client.health()
        return "API reachable"

    def caldera_agent():
        agent = check_target(client.agents(), group, host)
        return f"{agent.get('paw')} on {host}, last seen {agent.get('last_seen')}"
    checks = [check("Caldera", caldera), check("Caldera agent", caldera_agent)]
    for target in hosts:
        suffix = f" ({target})" if len(hosts) > 1 else ""
        checks.append(check(f"Wazuh agent{suffix}",
                            lambda target=target: wazuh_agent_status(config, target)))
        if config.get("s1_url"):
            s1 = check(f"SentinelOne agent{suffix}",
                       lambda target=target: s1_agent_status(config, target))
            s1["optional"] = True
            if not s1["ok"]:
                s1["detail"] += "; a launch still runs and collects Wazuh only"
            checks.append(s1)
    return checks


def valid_scenarios():
    return {s["scenario"] for s in bd.load_scenarios(SCENARIOS) if s.get("scenario")}


def card_path(scenario):
    """A scenario's card file: one from git, or one added on this laptop through Upload."""
    shared, local = (folder / f"{scenario}.json" for folder in bd.card_folders(SCENARIOS))
    return local if local.is_file() and not shared.is_file() else shared


def selected_specs(scenario, chained=False, steps=None):
    """Resolve an ordered APT29 subset or a single ordinary scenario."""
    spec = load_spec(card_path(scenario))
    names = [scenario]
    if chained or steps is not None:
        following = spec.get("chain_steps")
        known = valid_scenarios()
        if (not isinstance(following, list) or not following
                or any(not isinstance(name, str) or name not in known for name in following)
                or len(set(names + following)) != 1 + len(following)):
            raise ValueError(f"No valid APT29 stage sequence configured for {scenario}")
        ordered = names + following
        if steps is not None:
            if (not isinstance(steps, list) or not steps
                    or any(not isinstance(name, str) for name in steps)
                    or steps != [name for name in ordered if name in steps]):
                raise ValueError("Select one or more APT29 stages in order")
            names = steps
        else:
            names = ordered
    return [load_spec(card_path(name)) for name in names]


def scenario_command(scenario, chained=False, steps=None):
    """Build a launch command from validated local scenario specs."""
    specs = selected_specs(scenario, chained=chained, steps=steps)
    command = [sys.executable, str(HERE / "bas.py"), "run-scenario"]
    command.extend(str(card_path(spec["scenario"])) for spec in specs)
    command.extend(("--config", str(CONFIG),
                    "--collect-after-all" if (chained or steps is not None) else "--collect"))
    return command


def run_job(job, scenario, chained=False, steps=None):
    try:
        # No keyboard input: a child that would prompt fails or skips instead of stalling the job.
        # Unbuffered output lets the page show each collector's progress as it happens.
        process = subprocess.Popen(
            scenario_command(scenario, chained, steps),
            cwd=str(HERE), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, env=dict(os.environ, PYTHONUNBUFFERED="1"))
        for line in process.stdout:
            JOBS[job]["log"].append(line.rstrip())
        process.wait()
        JOBS[job]["state"] = "done" if process.returncode == 0 else "error"
    except Exception as error:  # surface any launch failure to the page
        JOBS[job]["log"].append(f"Error: {error}")
        JOBS[job]["state"] = "error"
    finally:
        save_log(job, scenario)


class Handler(BaseHTTPRequestHandler):
    def _send(self, code, body, ctype="application/json"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        route = urlparse(self.path)
        if route.path in ("/", "/index.html"):
            self._send(200, render_page(), "text/html; charset=utf-8")
        elif route.path == "/api/report-files":
            try:
                snapshot = REPORT_INDEX.snapshot(RUNS)
            except OSError:
                return self._send(503, b'{"error":"Cannot read saved reports"}')
            self._send(200, snapshot)
        elif route.path == "/api/status":
            job = parse_qs(route.query).get("job", [""])[0]
            self._send(200, json.dumps(JOBS.get(job, {"state": "unknown", "log": []})).encode())
        elif route.path == "/api/preflight":
            if not CONFIG.is_file():
                return self._send(503, b'{"error":"config.json is missing"}')
            params = parse_qs(route.query)
            scenario = params.get("scenario", [""])[0]
            if scenario and scenario not in valid_scenarios():
                return self._send(400, b'{"error":"unknown scenario"}')
            full = params.get("full", ["0"])[0] == "1"
            steps = params.get("steps")
            try:
                checks = preflight(scenario or None, full=full, steps=steps)
            except (OSError, ValueError) as error:
                return self._send(400, json.dumps({"error": str(error)}).encode())
            self._send(200, json.dumps({"checks": checks}).encode())
        else:
            self._send(404, b'{"error":"not found"}')

    def _from_this_page(self):
        """Whether the dashboard's own page sent this. Any site open in the browser can send a request
        to localhost, but the browser always adds the Origin of the page that sent it."""
        host = self.headers.get("Host", "")
        port = self.server.server_port
        return (host in (f"127.0.0.1:{port}", f"localhost:{port}")
                and self.headers.get("Origin") == f"http://{host}"
                and self.headers.get("Content-Type", "").split(";")[0].strip() == "application/json")

    def _body(self):
        """The request's body, or None when it is too large. It is always read to the end, because
        Windows resets the connection, and loses the answer, when part of a request is left unread."""
        left = int(self.headers.get("Content-Length", 0))
        fits, chunks = left <= 2 * MAX_BYTES, []   # JSON makes the uploaded text longer
        while left > 0 and (chunk := self.rfile.read(min(left, 65536))):
            left -= len(chunk)
            if fits:
                chunks.append(chunk)
        return b"".join(chunks) if fits else None

    def do_POST(self):
        try:
            body = self._body()
        except ValueError:
            return self._send(400, b'{"error":"bad request"}')
        action = {"/api/launch": self._launch,
                  "/api/scenario/preview": self._preview_scenario,
                  "/api/scenario/add": self._add_scenario}.get(urlparse(self.path).path)
        if action is None:
            return self._send(404, b'{"error":"not found"}')
        if not self._from_this_page():
            return self._send(403, b'{"error":"Only the dashboard page itself can do this"}')
        if body is None:
            return self._send(413, b'{"error":"This file is too large for a scenario"}')
        try:
            request = json.loads(body or b"{}")
            if not isinstance(request, dict):
                raise ValueError
        except ValueError:
            return self._send(400, b'{"error":"bad json"}')
        action(request)

    def _uploaded(self, request, use):
        """Read the uploaded YAML, then pass it on with a Caldera client and the current cards."""
        try:
            if not isinstance(request.get("yaml"), str):
                raise ValueError("No file was sent")
            scenario = read_scenario(request["yaml"])
            if not CONFIG.is_file():
                return self._send(503, b'{"error":"config.json is missing; copy and edit config.example.json first"}')
            config = json.loads(CONFIG.read_text(encoding="utf-8-sig"))
            client = Caldera(config["caldera_url"], os.environ.get("BAS_CALDERA_KEY", ""))
            answer = use(client, scenario, bd.load_scenarios(SCENARIOS))
        except (OSError, ValueError) as error:
            return self._send(400, json.dumps({"error": str(error)}).encode())
        self._send(200, json.dumps(answer).encode())

    def _preview_scenario(self, request):
        """Reads from Caldera only."""
        self._uploaded(request, lambda *found: {"preview": preview_scenario(*found)})

    def _add_scenario(self, request):
        def add(client, scenario, cards):
            card = add_scenario(client, scenario, bd.card_folders(SCENARIOS)[1], cards)
            return {"added": card["name"], "scenarios": bd.load_scenarios(SCENARIOS)}
        if latest_job(running_only=True):
            return self._send(409, b'{"error":"A scenario is running. Add this one when it has finished"}')
        if not UPLOAD_LOCK.acquire(blocking=False):
            return self._send(409, b'{"error":"Another scenario is being added"}')
        try:
            self._uploaded(request, add)
        finally:
            UPLOAD_LOCK.release()

    def _launch(self, request):
        scenario = request.get("scenario")
        chained = request.get("chained", False)
        steps = request.get("steps")
        if scenario not in valid_scenarios():
            return self._send(400, json.dumps({"error": f"unknown scenario {scenario!r}"}).encode())
        if not isinstance(chained, bool):
            return self._send(400, b'{"error":"chained must be a boolean"}')
        try:
            scenario_command(scenario, chained, steps)
        except (OSError, ValueError) as error:
            return self._send(400, json.dumps({"error": str(error)}).encode())
        if not CONFIG.is_file():
            return self._send(503, b'{"error":"config.json is missing; copy and edit config.example.json first"}')
        with JOB_LOCK:
            active_job = next((job for job, item in reversed(list(JOBS.items()))
                               if item["state"] == "running"), None)
            if active_job:
                return self._send(409, json.dumps({
                    "error": "A scenario is already running; showing its progress",
                    "job": active_job,
                }).encode())
            job = uuid.uuid4().hex[:8]
            label = ("APT29 (" + ", ".join(name.rsplit("-", 1)[-1] for name in steps) + ")"
                     if steps is not None else "Full APT29 (Steps 1-4)" if chained else scenario)
            JOBS[job] = {"state": "running", "log": [f"Launching {label} ..."], "scenario": label,
                         "started": datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")}
        threading.Thread(target=run_job, args=(job, scenario, chained, steps), daemon=True).start()
        self._send(200, json.dumps({"job": job}).encode())

    def log_message(self, *args):
        return  # quiet; job logs are shown in the page


def main():
    global CONFIG, LOGS
    LOGS = HERE / "console-logs"
    if sys.version_info < (3, 11):
        raise SystemExit("Python 3.11+ required.")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=CONFIG,
                        help="Configuration file for the scenario runner and Wazuh collector")
    args = parser.parse_args()
    CONFIG = args.config.expanduser().resolve()
    if not CONFIG.is_file():
        raise SystemExit(f"Configuration file not found: {CONFIG}")
    config = json.loads(CONFIG.read_text(encoding="utf-8-sig"))
    for field in ("caldera_url", "wazuh_host", "wazuh_user", "windows_host", "wazuh_agent_id"):
        if not config.get(field):
            raise SystemExit(f"Missing {field} in {CONFIG}")
    caldera_key = (os.environ.get("BAS_CALDERA_KEY") or
                   config.get("caldera_red_api_key") or "").strip()
    if not caldera_key:
        caldera_key = getpass.getpass("CALDERA red API key: ").strip()
    if not caldera_key:
        raise SystemExit("A CALDERA API key is required")
    os.environ["BAS_CALDERA_KEY"] = caldera_key
    ssh_password = os.environ.get("BAS_SSH_PASSWORD") or config.get("wazuh_password")
    if not ssh_password:
        ssh_password = getpass.getpass(
            f"Wazuh SSH password for {config['wazuh_user']}@{config['wazuh_host']}: ")
    if not ssh_password:
        raise SystemExit("A Wazuh SSH password is required")
    os.environ["BAS_SSH_PASSWORD"] = ssh_password
    sudo_password = (os.environ.get("BAS_SUDO_PASSWORD") or
                     config.get("wazuh_sudo_password") or ssh_password)
    if not sudo_password:
        raise SystemExit("A Wazuh sudo password is required")
    os.environ["BAS_SUDO_PASSWORD"] = sudo_password
    if config.get("s1_url") and not (os.environ.get("BAS_S1_API_TOKEN") or config.get("s1_api_token")):
        # Optional: an empty answer keeps launches working, with S1 recorded as not collected.
        os.environ["BAS_S1_API_TOKEN"] = getpass.getpass(
            "SentinelOne API token (press Enter to launch without S1): ").strip()
    port = int(os.environ.get("BAS_PORT", "8787"))
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"Control console on http://127.0.0.1:{port}  (localhost only; Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("Stopped.")


if __name__ == "__main__":
    main()
