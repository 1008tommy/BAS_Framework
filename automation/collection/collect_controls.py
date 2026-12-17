"""Collect a finished CALDERA operation from reachable Wazuh and S1 managers.

Each manager is checked independently. An unreachable manager is skipped; a
reachable manager with a collection error is reported as failed.
"""

import argparse
import getpass
import json
import os
import re
import socket
import subprocess
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from collection.collect_operation import api as caldera_request, operation_hosts, operation_report


HERE = Path(__file__).resolve().parents[1]


def reachable(host, port, timeout=3):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def credential(config, env_name, config_name, prompt):
    value = (os.environ.get(env_name) or config.get(config_name) or "").strip()
    if not value:
        value = getpass.getpass(prompt).strip()
    if not value:
        raise ValueError(f"{config_name} is required")
    return value


def s1_credential(config):
    """Return the S1 API token, or None to skip S1.

    Prompt only at a terminal: a dashboard launch has no keyboard, so a prompt there would stall the job.
    """
    token = (os.environ.get("BAS_S1_API_TOKEN") or config.get("s1_api_token") or "").strip()
    if not token and sys.stdin is not None and sys.stdin.isatty():
        token = getpass.getpass("SentinelOne API token (press Enter to skip S1): ").strip()
    return token or None


def command(subcommand, *args, env):
    return subprocess.run([sys.executable, str(HERE / "bas.py"), subcommand, *map(str, args)],
                          env=env, check=False).returncode


def s1_evidence_summary(run_dir):
    """Summarize evidence scope separately from whether the API call succeeded."""
    fields = {}
    for filename, mappings in (
        ("s1-threats.json", (("threat_count", "s1_new_threat_count"),)),
        ("s1-explore-events.json", (("event_count", "s1_explore_event_count"),
                                    ("coverage_status", "s1_explore_coverage_status"),
                                    ("known_host_threat_count", "s1_known_threat_count"))),
        ("s1-agent-status.json", (("observation", "s1_agent_observation_at_collection"),))
    ):
        path = run_dir / filename
        if not path.is_file():
            continue
        payload = json.loads(path.read_text(encoding="utf-8-sig"))
        for source, destination in mappings:
            if source in payload:
                fields[destination] = payload[source]
    return fields


def list_operations(args):
    config = json.loads(args.config.read_text(encoding="utf-8-sig"))
    caldera_key = credential(config, "BAS_CALDERA_KEY", "caldera_red_api_key",
                             "CALDERA red API key (not dashboard password): ")
    operations = caldera_request(config["caldera_url"], caldera_key, "operations")
    if not isinstance(operations, list):
        raise ValueError("Unexpected CALDERA operation listing format")
    for operation in operations:
        print(operation.get("id"), "|", operation.get("name"), "|", operation.get("state"))
    return 0


def collect(args):
    operation_id = str(uuid.UUID(args.operation))
    config_path = args.config.resolve()
    config = json.loads(config_path.read_text(encoding="utf-8-sig"))
    s1_url = args.s1_url or config.get("s1_url") or "https://s1.apt29.test"
    s1_parts = urlsplit(s1_url)
    if (s1_parts.scheme != "https" or not s1_parts.hostname or s1_parts.username or
            s1_parts.password or s1_parts.path not in ("", "/") or s1_parts.query or
            s1_parts.fragment):
        raise ValueError("S1 URL must be an HTTPS server address without a path or credentials")

    caldera_key = credential(config, "BAS_CALDERA_KEY", "caldera_red_api_key",
                             "CALDERA red API key (not dashboard password): ")
    report = operation_report(config["caldera_url"], caldera_key, operation_id)
    hosts = operation_hosts(report)
    if args.host:
        hosts = [host for host in hosts if host.casefold() == args.host.casefold()]
        if not hosts:
            raise ValueError(f"Host {args.host!r} has no scored steps in this operation")

    wazuh_online = reachable(config["wazuh_host"], int(config.get("wazuh_port", 22)))
    s1_online = reachable(s1_parts.hostname, s1_parts.port or 443)
    print(f"Wazuh SSH: {'reachable' if wazuh_online else 'unreachable; skipping'}")
    print(f"S1 HTTPS: {'reachable' if s1_online else 'unreachable; skipping'}")
    s1_token = s1_credential(config) if s1_online else None
    s1_skip = ("skipped_unreachable" if not s1_online else
               "skipped_no_token" if not s1_token else None)
    if s1_skip == "skipped_no_token":
        print("S1 API token: not provided; skipping")

    env = os.environ.copy()
    env["BAS_CALDERA_KEY"] = caldera_key
    if s1_token:
        env["BAS_S1_API_TOKEN"] = s1_token
    runs = HERE / "runs"
    runs.mkdir(exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    summary = {"operation_id": operation_id,
               "collected_at": datetime.now(timezone.utc).isoformat(), "hosts": []}
    for host in hosts:
        slug = re.sub(r"[^a-z0-9]+", "-", host.casefold()).strip("-") or "host"
        run_dir = runs / f"{stamp}-{operation_id[:8]}-{slug}"
        row = {"host": host, "wazuh": "skipped_unreachable" if not wazuh_online else "pending",
               "s1": s1_skip or "pending"}
        summary["hosts"].append(row)
        if wazuh_online:
            print(f"Collecting Wazuh for {host}...")
            code = command("collect-wazuh", "--config", config_path,
                           "--operation", operation_id, "--host", host,
                           "--out", run_dir, env=env)
            row["wazuh"] = "success" if code == 0 else "failed"
            row["wazuh_exit_code"] = code
            if run_dir.is_dir():
                row["wazuh_run"] = str(run_dir)
        if s1_token:
            if row["wazuh"] == "success":
                s1_args = ("--run", run_dir)
                destination = run_dir
            else:
                destination = runs / f"s1-{operation_id}-{slug}-{stamp}"
                s1_args = ("--operation", operation_id, "--host", host,
                           "--out", destination)
            print(f"Collecting S1 for {host}...")
            code = command("collect-s1", "--config", config_path, "--url", s1_url,
                           *s1_args, env=env)
            row["s1"] = "success" if code == 0 else "failed"
            row["s1_exit_code"] = code
            if destination.is_dir():
                row["s1_run"] = str(destination)
            if code == 0:
                try:
                    row.update(s1_evidence_summary(destination))
                except (OSError, ValueError) as error:
                    row["s1"] = "failed"
                    row["s1_evidence_summary_error"] = str(error)
                if row.get("s1_explore_coverage_status") == "no_known_threat_stories":
                    print(f"{host}: S1 API succeeded, but no threat story was available "
                          "for Explore evidence; ability detection is not assessable there.")
        elif row["wazuh"] == "success":
            from collection.correlate_s1 import mark_s1_not_collected
            mark_s1_not_collected(run_dir, s1_skip)
        print(f"{host}: Wazuh {row['wazuh']}; S1 {row['s1']}")

    statuses = [row[source] for row in summary["hosts"] for source in ("wazuh", "s1")]
    if any(status != "success" for status in statuses):
        summary_path = runs / f"{stamp}-{operation_id[:8]}-collection-summary.json"
        with summary_path.open("x", encoding="utf-8") as output:
            json.dump(summary, output, indent=2)
        print("Collection summary:", summary_path)
    return 0 if "success" in statuses and "failed" not in statuses else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--operation", help="Finished CALDERA operation UUID")
    action.add_argument("--list", action="store_true", help="List CALDERA operations without collecting")
    parser.add_argument("--config", type=Path, default=HERE / "config.json")
    parser.add_argument("--host", help="Collect only one operation host")
    parser.add_argument("--s1-url", help="Override the S1 management URL from config")
    args = parser.parse_args()
    try:
        return list_operations(args) if args.list else collect(args)
    except (OSError, KeyError, ValueError, json.JSONDecodeError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
