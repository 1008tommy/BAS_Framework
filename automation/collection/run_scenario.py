"""Run one or more lab scenarios through the Caldera v2 API, then collect and score both controls. Python 3.11+.

Each scenario spec (JSON) names an adversary that the portable bundle already installed in Caldera
(see Scenarios/port.py), so this runner wires the existing scenarios to the API
without defining any new techniques or payloads. Guardrails are enforced in code: only the configured
group and host, the plain-text obfuscator only, and cleanup is verified after every run.

Usage:
  python bas.py run-scenario scenarios/discovery.json [more.json ...] [--collect]
"""
import argparse
import getpass
import json
import os
import subprocess
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from collection.caldera_api import Caldera

HERE = Path(__file__).resolve().parents[1]
FINISHED_STATES = {"finished", "out_of_time"}


def parse_time(text):
    if not text:
        return None
    try:
        return datetime.fromisoformat(str(text).replace("Z", "+00:00")).astimezone(timezone.utc)
    except ValueError:
        return None


def validate_spec(spec):
    for key in ("scenario", "name", "adversary_id", "planner"):
        if not spec.get(key):
            raise ValueError(f"Scenario spec is missing required field {key!r}")
    try:
        uuid.UUID(str(spec["adversary_id"]))
    except (ValueError, AttributeError, TypeError):
        raise ValueError("adversary_id must be a UUID") from None
    if spec.get("obfuscator", "plain-text") != "plain-text":
        raise ValueError("Only the plain-text obfuscator is allowed: the goal is to measure detection, not evade it")
    if spec.get("platform", "windows") != "windows":
        raise ValueError("Only the windows platform is supported")
    return spec


def load_spec(path):
    path = Path(path)
    if path.parent.name != "scenarios":
        raise ValueError(f"Scenario specs must live under a scenarios/ directory: {path}")
    return validate_spec(json.loads(path.read_text(encoding="utf-8-sig")))


def check_target(agents, group, host, max_age_seconds=180, now=None):
    """Target allowlist: the group must contain only the configured host, trusted and recently seen."""
    now = now or datetime.now(timezone.utc)
    group_agents = [a for a in (agents or []) if a.get("group") == group]
    if not group_agents:
        raise ValueError(f"No agent in group {group!r}; relaunch the Sandcat agent on {host}")
    hosts = sorted({str(a.get("host")) for a in group_agents})
    if hosts != [host]:
        raise ValueError(f"Group {group!r} must contain only {host!r}; found {hosts}. Refusing to run.")
    for agent in group_agents:
        if not agent.get("trusted"):
            raise ValueError(f"Agent {agent.get('paw')} is not trusted; refusing to run")
        seen = parse_time(agent.get("last_seen"))
        if seen is None or (now - seen).total_seconds() > max_age_seconds:
            raise ValueError(f"Agent {agent.get('paw')} last seen {agent.get('last_seen')}, "
                             f"not within {max_age_seconds}s; let it settle or relaunch it")
    return group_agents[0]


def operation_fields(spec, planner_id, source_id, group):
    return {
        "name": f"{spec['scenario']}-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}",
        "adversary": {"adversary_id": spec["adversary_id"]},
        "planner": {"id": planner_id},
        "source": {"id": source_id},
        "group": group,
        "autonomous": 1,
        "auto_close": True,
        "state": "running",
        "obfuscator": "plain-text",
        "jitter": spec.get("jitter", "2/8"),
        "visibility": 51,
        "use_learning_parsers": True,
    }


def cleanup_status(links):
    """Return (ok, cleanup_links, failed_links). Every cleanup link must have status 0."""
    cleanup = [l for l in (links or []) if l.get("cleanup")]
    failed = [l for l in cleanup if str(l.get("status")) != "0"]
    return (not failed), cleanup, failed


def resolve_source(client, spec):
    """Resolve a visible fact source before CALDERA can silently fall back to basic."""
    sources = client.get("sources") or []
    source_id = spec.get("source")
    source_name = spec.get("source_name") or ("basic" if not source_id else None)
    matches = [s for s in sources if s.get("id") == source_id] if source_id else []
    if not matches and source_name:
        matches = [s for s in sources if s.get("name") == source_name]
    if len(matches) != 1:
        label = source_name or source_id
        raise ValueError(f"Fact source {label!r} was not found uniquely in CALDERA; check the installed source before launching")
    source = matches[0]
    if source_name and source.get("name") != source_name:
        raise ValueError(f"Fact source {source_id} is named {source.get('name')!r}, expected {source_name!r}")
    required = spec.get("required_fact_traits", [])
    for trait in required:
        values = [str(f.get("value")) for f in source.get("facts", [])
                  if f.get("trait") == trait and f.get("value")]
        if len(values) != 1:
            raise ValueError(f"Fact source {source.get('name')!r} needs exactly one {trait} fact; found {values}")
        print(f"[{spec['scenario']}] fact source {trait}={values[0]}", flush=True)
    return source["id"]


def wait_for_operation(client, operation_id, timeout_seconds, poll=10, sleeper=time.sleep):
    """Wait for CALDERA's report finish timestamp, which is set after cleanup."""
    deadline = time.monotonic() + timeout_seconds
    while True:
        op = client.operation(operation_id)
        state = op.get("state")
        if state in FINISHED_STATES and client.operation_report(operation_id).get("finish"):
            return op, state
        if time.monotonic() >= deadline:
            raise TimeoutError(f"Operation {operation_id} is not fully closed after {timeout_seconds}s "
                               f"(state {state!r}); check CALDERA cleanup before collecting or launching another scenario")
        sleeper(poll)


def run_one(client, spec, group, host, config):
    validate_spec(spec)
    if not client.adversary(spec["adversary_id"]):
        raise ValueError(f"Adversary {spec['adversary_id']} not found; run install_bundle.py on Caldera first")
    planner_id = client.planner_id(spec["planner"])
    source_id = resolve_source(client, spec)
    fields = operation_fields(spec, planner_id, source_id, group)
    print(f"[{spec['scenario']}] starting operation {fields['name']} (adversary {spec['adversary_id']})", flush=True)
    created = client.create_operation(fields)
    operation_id = created.get("id")
    if not operation_id:
        raise ValueError(f"Caldera did not return an operation id: {created}")
    actual = created.get("source") or client.operation(operation_id).get("source") or {}
    if actual.get("id") != source_id:
        raise ValueError(f"Operation {operation_id} selected fact source {actual.get('name')!r} "
                         f"({actual.get('id')!r}), expected {source_id!r}; inspect this operation before another launch")
    timeout = int(config.get("operation_timeout_seconds", 600))
    op, state = wait_for_operation(client, operation_id, timeout)
    print(f"[{spec['scenario']}] operation {operation_id} fully closed in state {state}", flush=True)
    ok, cleanup, failed = cleanup_status(client.operation_links(operation_id))
    if not ok:
        print(f"[{spec['scenario']}] CLEANUP FAILED on {len(failed)} link(s); "
              f"revert {host} to its snapshot before the next scenario", flush=True)
    else:
        print(f"[{spec['scenario']}] cleanup verified ({len(cleanup)} link(s) succeeded)", flush=True)
    return operation_id, state, ok


def run(args):
    config = json.loads(args.config.read_text(encoding="utf-8-sig"))
    url = config["caldera_url"]
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname or parts.username or parts.query or parts.fragment:
        raise ValueError("Invalid CALDERA URL in config")
    group = config.get("caldera_group", "red")
    host = config["windows_host"]
    specs = [load_spec(p) for p in args.specs]
    key = (os.environ.get("BAS_CALDERA_KEY") or getpass.getpass("CALDERA red API key (not dashboard password): ")).strip()
    if not key:
        raise ValueError("An API key is required")
    client = Caldera(url, key)
    if not client.health():
        raise ValueError("Caldera health check failed")
    check_target(client.agents(), group, host)   # refuses any host other than the configured one
    for spec in specs:
        operation_id, state, ok = run_one(client, spec, group, host, config)
        problems = []
        if state != "finished":
            problems.append(f"operation {operation_id} ended in state {state!r}")
        if not ok:
            problems.append(f"cleanup failed for operation {operation_id}; revert {host} before another run")
        if args.collect:
            # One collection for the same operation: Wazuh and SentinelOne land in the same run folder.
            print(f"[{spec['scenario']}] collecting Wazuh and SentinelOne for operation {operation_id}...", flush=True)
            collected = subprocess.run([sys.executable, str(HERE / "bas.py"), "collect",
                                        "--config", str(args.config.resolve()), "--operation", operation_id],
                                       cwd=str(HERE))
            if collected.returncode == 0:
                built = subprocess.run([sys.executable, str(HERE / "bas.py"), "build-dashboard"], cwd=str(HERE))
                if built.returncode:
                    problems.append("dashboard rebuild failed")
            else:
                problems.append(f"collection and scoring failed for operation {operation_id}")
        else:
            print(f"[{spec['scenario']}] next: python bas.py collect --operation {operation_id}", flush=True)
        if problems:
            raise ValueError("; ".join(problems))


def main():
    if sys.version_info < (3, 11):
        raise SystemExit("Python 3.11+ required.")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("specs", nargs="+", type=Path, help="Scenario spec JSON files under scenarios/")
    parser.add_argument("--config", type=Path, default=HERE / "config.json")
    parser.add_argument("--collect", action="store_true",
                        help="After each run, collect and score Wazuh and SentinelOne, then rebuild the dashboard")
    args = parser.parse_args()
    try:
        run(args)
    except KeyboardInterrupt:
        raise SystemExit("Cancelled")
    except Exception as error:
        raise SystemExit(f"ERROR: {error}")


if __name__ == "__main__":
    main()
