"""Retrieve CALDERA report and Wazuh alerts, select time window, and correlate."""
import argparse
import base64
import getpass
import hashlib
import json
import os
import re
import shlex
import subprocess
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit, quote
from collection.caldera_api import Caldera
from collection.match_results import collection_complete as assess_collection_complete, correlate, time_value

HERE = Path(__file__).resolve().parents[1]

def api(base, key, path, body=None):
    """GET, or POST when there is a body, through the shared CALDERA client (no proxy, no redirects)."""
    client = Caldera(base, key)
    return client.get(path) if body is None else client.post(path, body)


def operation_report(base, key, operation):
    """Use CALDERA's output-free report if malformed agent output breaks report()."""
    path = f"operations/{quote(operation)}/report"
    report = api(base, key, path, {"enable_agent_output": True})
    if isinstance(report, dict):
        report["caldera_agent_output_available"] = True
        return report
    report = api(base, key, path, {"enable_agent_output": False})
    if not isinstance(report, dict):
        raise ValueError("CALDERA returned no report even with agent output disabled; inspect the CALDERA server traceback")
    report["caldera_agent_output_available"] = False
    print("CALDERA could not include agent output; collecting the report without it. "
          "Steps without matching evidence will not be scored as missed.", flush=True)
    return report


def archive_snapshot(client, command, sudo_password, agent, start, end):
    for attempt in range(3):
        try:
            snapshot = json.loads(remote(client, command + " --source archives", sudo_password))
        except (ValueError, OSError, EOFError) as error:
            return {
                "collection_status": "error", "agent_id": str(agent),
                "start": start.isoformat(), "end": end.isoformat(),
                "source": "/var/ossec/logs/archives", "event_count": 0, "events": [],
                "files_scanned": [], "error": str(error),
                "collected_at": datetime.now(timezone.utc).isoformat()
            }
        if snapshot.get("collection_status") != "partial" or attempt == 2:
            return snapshot
        if attempt == 0:
            print("Archive snapshot is partial; retrying after the active write settles.", flush=True)
        time.sleep(1)


def past_window(watermark, end):
    return bool(watermark and time_value(watermark) >= end)


def matching_evidence_signatures(report, alerts, archives, agent_id, host):
    """Identify scenario evidence; unrelated agent events must not reset the quiet timer."""
    matched = correlate(report, alerts, str(agent_id), host_filter=host, archives=archives)
    signatures = set()
    for row in matched["results"]:
        for source, field in (("alerts", "evidence"), ("archives", "archive_evidence")):
            for item in row[field]:
                # Indices can change when a late record is inserted earlier in event-time order.
                stable = {key: value for key, value in item.items()
                          if key not in {"alert_index", "event_index"}}
                signatures.add((source, row["link_id"], json.dumps(stable, sort_keys=True)))
    return signatures

def select_window(report, host, before=30, after=90):
    if not report.get("finish"):
        raise ValueError("Operation is still open. After all abilities finish, finish the operation in CALDERA and retry.")
    finish = time_value(report["finish"])
    paws = {h["paw"] for h in report["host_group"] if h.get("host", "").casefold() == host.casefold()}
    steps = [s for paw, group in report["steps"].items() if paw in paws for s in group["steps"]]
    if not steps:
        raise ValueError("No operation steps found for the configured Windows hostname")
    starts, ends = [], []
    for step in steps:
        if not step.get("run"):
            raise ValueError("A step has no completion timestamp; this pilot cannot finalize its collection")
        # In CALDERA 5.3.0 report(), run is link.finish, not its start.
        end = time_value(step["run"])
        start = time_value(step.get("delegated") or step.get("agent_reported_time") or step["run"])
        if end < start:
            raise ValueError("Step timestamps are reversed; check VM clocks")
        starts.append(start)
        ends.append(end)
    if max(ends) > finish:
        raise ValueError("Step finishes after operation finish; review timestamps")
    start, end = min(starts)-timedelta(seconds=before), max(ends)+timedelta(seconds=after)
    if (end-start).total_seconds() > 86400:
        raise ValueError("Operation window exceeds this pilot's one-day limit")
    return start, end, steps

def operation_hosts(report):
    """Return hosts with scored steps, in the order they appear in the report."""
    paw_hosts = {item["paw"]: item["host"] for item in report.get("host_group", [])
                 if item.get("paw") and item.get("host")}
    hosts = {}
    for paw, group in report.get("steps", {}).items():
        if not group.get("steps"):
            continue
        host = paw_hosts.get(paw)
        if not host:
            raise ValueError(f"No CALDERA hostname for agent {paw}; cannot select a Wazuh agent")
        hosts.setdefault(host.casefold(), host)
    if not hosts:
        raise ValueError("Operation has no scored steps")
    return list(hosts.values())

def collection_targets(report, config, selected_host=None):
    """Pair each operation host with its Wazuh agent ID, refusing unknown hosts."""
    hosts = operation_hosts(report)
    if selected_host:
        hosts = [host for host in hosts if host.casefold() == selected_host.casefold()]
        if not hosts:
            raise ValueError(f"Host {selected_host!r} has no steps in this operation")
    mapping = config.get("wazuh_agent_ids")
    if mapping is None:
        default_host = config["windows_host"]
        hosts = [host for host in hosts if host.casefold() == default_host.casefold()]
        if not hosts:
            raise ValueError(f"No operation steps found for configured Windows host {default_host!r}")
        return [(hosts[0], str(config["wazuh_agent_id"]))]
    if not isinstance(mapping, dict) or not mapping:
        raise ValueError("wazuh_agent_ids must be a nonempty host-to-agent-ID object")
    by_host = {}
    for host, agent_id in mapping.items():
        if not isinstance(host, str) or not host.strip() or not isinstance(agent_id, str) or not agent_id.isdigit():
            raise ValueError("wazuh_agent_ids needs hostnames and quoted numeric agent IDs")
        folded = host.casefold()
        if folded in by_host:
            raise ValueError(f"Duplicate hostname in wazuh_agent_ids: {host}")
        by_host[folded] = agent_id
    targets = []
    for host in hosts:
        agent_id = by_host.get(host.casefold())
        if agent_id is None and host.casefold() == config.get("windows_host", "").casefold():
            agent_id = str(config["wazuh_agent_id"])
        if agent_id is None:
            raise ValueError(f"No Wazuh agent ID configured for operation host {host!r}")
        targets.append((host, agent_id))
    return targets

def output_dir(base, host, agent_id, multiple):
    if not multiple:
        return base
    slug = re.sub(r"[^a-z0-9]+", "-", host.casefold()).strip("-") or "host"
    return base.with_name(f"{base.name}-{slug}-{agent_id}")


def ubuntu_password(config, purpose):
    """Resolve SSH/sudo passwords without putting them in commands or evidence."""
    if purpose == "ssh":
        value = (os.environ.get("BAS_SSH_PASSWORD") or
                 config.get("wazuh_password"))
        prompt = f"Ubuntu SSH password for {config['wazuh_user']}@{config['wazuh_host']}: "
    elif purpose == "sudo":
        value = (os.environ.get("BAS_SUDO_PASSWORD") or
                 config.get("wazuh_sudo_password") or
                 config.get("wazuh_password"))
        prompt = "Ubuntu sudo password (normally the same Ubuntu password): "
    else:
        raise ValueError("Unknown Ubuntu password purpose")
    if value is None or value == "":
        value = getpass.getpass(prompt)
    if not isinstance(value, str) or not value:
        raise ValueError("Ubuntu password must be a nonempty string")
    return value

def connect(config):
    try:
        import paramiko
    except ImportError:
        raise ValueError("Install dependency first: python -m pip install -r requirements.txt")
    known = Path(config.get("known_hosts", "~/.ssh/known_hosts")).expanduser()
    if not known.is_file():
        raise ValueError("No SSH known_hosts file. First connect using Windows ssh and verify the server fingerprint.")
    client = paramiko.SSHClient()
    client.load_host_keys(str(known))
    client.set_missing_host_key_policy(paramiko.RejectPolicy())
    password = ubuntu_password(config, "ssh")
    try:
        client.connect(config["wazuh_host"], port=config.get("wazuh_port",22),
                       username=config["wazuh_user"], password=password,
                       allow_agent=False, look_for_keys=False, timeout=15, auth_timeout=20)
    except Exception:
        client.close()
        raise
    return client

def remote(client, command, password=None):
    stdin, stdout, stderr = client.exec_command(command, timeout=120)
    if password is not None:
        stdin.write(password + "\n")
        stdin.flush()
    stdin.channel.shutdown_write()
    # Drain both streams so a long response cannot deadlock on a full SSH window.
    out, err = bytearray(), bytearray()
    channel = stdout.channel
    deadline = time.monotonic() + 120
    while True:
        if channel.recv_ready():
            out.extend(channel.recv(65536))
        if channel.recv_stderr_ready():
            err.extend(channel.recv_stderr(65536))
        if channel.exit_status_ready() and not channel.recv_ready() and not channel.recv_stderr_ready():
            break
        if time.monotonic() > deadline:
            channel.close()
            raise TimeoutError("SSH collection timed out")
        time.sleep(0.02)
    code = channel.recv_exit_status()
    if code:
        raise ValueError("Remote collection failed: " + err.decode(errors="replace")[-2000:])
    return out.decode("utf-8")

def save(path, data):
    with path.open("x", encoding="utf-8") as f:
        json.dump(data, f, indent=2)

def run(args):
    config = json.loads(args.config.read_text(encoding="utf-8-sig"))
    url = config["caldera_url"]
    parts = urlsplit(url)
    if parts.scheme not in ("http","https") or not parts.hostname or parts.username or parts.query or parts.fragment:
        raise ValueError("Invalid CALDERA URL")
    key = (os.environ.get("BAS_CALDERA_KEY") or config.get("caldera_red_api_key") or
           getpass.getpass("CALDERA red API key (not dashboard password): ")).strip()
    if not key:
        raise ValueError("An API key is required")
    if args.list:
        operations = api(url, key, "operations")
        if not isinstance(operations, list):
            raise ValueError("Unexpected operation listing format")
        for op in operations:
            print(op.get("id"), "|", op.get("name"), "|", op.get("state"))
        return
    if not args.operation:
        raise ValueError("Supply --operation ID or --list")
    operation = str(uuid.UUID(args.operation))
    report = operation_report(url, key, operation)
    original_steps = json.dumps(report.get("steps"), sort_keys=True)   # snapshot before P5 filtering
    # P5: fetch the links, drop cleanup links from scoring, prefer link.collect as the step start.
    links = api(url, key, f"operations/{quote(operation)}/links")
    cleanup_link_ids, collect_times = set(), {}
    if isinstance(links, list):
        for link in links:
            if not isinstance(link, dict):
                continue
            lid = str(link.get("id"))
            if link.get("cleanup"):
                cleanup_link_ids.add(lid)
            if link.get("collect"):
                collect_times[lid] = link.get("collect")
        for group in report.get("steps", {}).values():
            group["steps"] = [s for s in group["steps"] if str(s.get("link_id")) not in cleanup_link_ids]
            for s in group["steps"]:
                if collect_times.get(str(s.get("link_id"))):
                    s["collect"] = collect_times[str(s.get("link_id"))]
    targets = collection_targets(report, config, getattr(args, "host", None))
    base = args.out or Path("runs") / (datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")+"-"+operation[:8])
    for host, agent_id in targets:
        target_config = dict(config, windows_host=host, wazuh_agent_id=agent_id)
        target_args = argparse.Namespace(config=args.config,
            out=output_dir(base, host, agent_id, len(targets) > 1))
        print(f"Collecting {host} with Wazuh agent {agent_id}", flush=True)
        collect_target(target_args, target_config, url, key, operation, report, links,
                       original_steps, cleanup_link_ids)

def collect_target(args, config, url, key, operation, report, links, original_steps, cleanup_link_ids):
    before, after = int(config.get("before_seconds",30)), int(config.get("after_seconds",90))
    grace = int(config.get("ingestion_grace_seconds",30))
    if min(before, after, grace) < 0:
        raise ValueError("Window settings must be nonnegative")
    start, end, steps = select_window(report, config["windows_host"], before, after)
    print("Config:", args.config.resolve())
    print("Wazuh:", config["wazuh_host"], "agent:", config["wazuh_agent_id"])
    print("Operation:", report["name"])
    print("Collection window (UTC):", start.isoformat(), "to", end.isoformat())
    wait = (end + timedelta(seconds=grace)-datetime.now(timezone.utc)).total_seconds()
    if wait > 600:
        raise ValueError("Window is more than 10 minutes in the future; check clocks")
    while wait > 0:
        print(f"Waiting {int(wait)+1}s for the window and ingestion allowance...", flush=True)
        time.sleep(min(wait,15))
        wait = (end + timedelta(seconds=grace)-datetime.now(timezone.utc)).total_seconds()

    client = connect(config)
    try:
        clock = float(remote(client, "date -u +%s").strip())
        if abs(clock-datetime.now(timezone.utc).timestamp()) > 30:
            raise ValueError("Wazuh and this computer differ by over 30 seconds; synchronize clocks")
        sudo_password = ubuntu_password(config, "sudo")
        program = Path(__file__).with_name("remote_collect.py").read_bytes()
        encoded = base64.b64encode(program).decode("ascii")
        # Only trusted bundled collector code is executed, never content from reports.
        bootstrap = f"import base64;exec(compile(base64.b64decode('{encoded}'),'<collector>','exec'))"
        command = shlex.join(["sudo", "-k", "-S", "-p", "", "--", "python3", "-c", bootstrap,
                              "--agent", str(config["wazuh_agent_id"]),
                              "--start", start.isoformat(), "--end", end.isoformat()])
        # Wait for scenario-matched evidence to settle. Unrelated agent activity
        # does not reset the timer; completeness scoring remains a separate
        # alert-watermark heuristic that can be advanced by unrelated alerts.
        max_wait = int(config.get("max_ingest_wait_seconds", 300))
        if max_wait < 0:
            raise ValueError("max_ingest_wait_seconds must be nonnegative")
        quiet_seconds = int(config.get("collection_quiet_seconds", 90))
        if quiet_seconds < 0:
            raise ValueError("collection_quiet_seconds must be nonnegative")
        poll = max(15, int(config.get("watermark_poll_seconds", 15)))
        deadline = time.monotonic() + max_wait
        last_relevant_change = time.monotonic()
        seen_evidence = set()
        while True:
            collected = json.loads(remote(client, command, sudo_password))
            watermark = collected.get("agent_watermark")
            caught_up = past_window(watermark, end)
            archives = archive_snapshot(client, command, sudo_password,
                                        config["wazuh_agent_id"], start, end)
            archive_watermark = archives.get("agent_watermark")
            evidence = matching_evidence_signatures(report, collected, archives,
                                                     config["wazuh_agent_id"], config["windows_host"])
            new_evidence = evidence - seen_evidence
            if new_evidence:
                seen_evidence.update(new_evidence)
                last_relevant_change = time.monotonic()
                print(f"Observed {len(new_evidence)} new scenario-matched record(s); "
                      "quiet timer reset.", flush=True)
            now = time.monotonic()
            if now - last_relevant_change >= quiet_seconds:
                stop_reason = "quiet_period"
                break
            if now >= deadline:
                stop_reason = "timeout"
                break
            remaining = max(0, deadline - now)
            quiet_remaining = max(0, quiet_seconds - (now - last_relevant_change))
            delay = min(poll, remaining, quiet_remaining)
            print(f"Waiting {int(delay)+1}s for scenario evidence to settle "
                  f"({int(quiet_remaining)+1}s quiet period, {int(remaining)+1}s maximum remain); "
                  f"alert watermark {watermark}; archive watermark {archive_watermark}.", flush=True)
            time.sleep(delay)
        print("Collected alerts:", collected.get("alert_count"),
              "| watermark:", collected.get("agent_watermark"),
              "| watermark past window:", caught_up, flush=True)
        if collected.get("queue_alert_rule_ids"):
            print("Agent-queue saturation rules in window (telemetry may be incomplete):",
                  ";".join(collected["queue_alert_rule_ids"]), flush=True)
        print("Archive collection:", archives.get("collection_status"),
              "events:", archives.get("event_count"), flush=True)
        if archives.get("incomplete_tail_files"):
            print("Archive snapshot skipped an unfinished trailing record in:",
                  ", ".join(archives["incomplete_tail_files"]), flush=True)
        if archives.get("collection_status") != "success":
            print("Archive evidence unavailable:", archives.get("error", "unknown reason"))
        complete = (assess_collection_complete(collected, archives, end)
                    and report["caldera_agent_output_available"])
        print("Collection complete:", complete, "| stop reason:", stop_reason, flush=True)
    finally:
        client.close()
    if collected.get("collection_status") != "success":
        raise ValueError("Remote collection did not succeed")
    # Refetch: refuse to correlate a report that changed during collection.
    latest = api(url, key, f"operations/{quote(operation)}/report",
                 {"enable_agent_output": report["caldera_agent_output_available"]})
    if not isinstance(latest, dict):
        raise ValueError("CALDERA report became unavailable while collecting; retry once it is finalized")
    if original_steps != json.dumps(latest.get("steps"), sort_keys=True) or report.get("finish") != latest.get("finish"):
        raise ValueError("Operation changed while collecting; retry once it is finalized")

    root = args.out
    root.mkdir(parents=True, exist_ok=False)
    save(root/"caldera-report.json", report)
    save(root/"caldera-links.json", links if isinstance(links, list) else [])
    save(root/"wazuh-alerts.json", collected)
    save(root/"wazuh-archives.json", archives)
    save(root/"run-metadata.json", {
        "operation_id": operation, "caldera_url": url,
        "windows_host": config["windows_host"], "wazuh_agent_id": str(config["wazuh_agent_id"]),
        "window_start": start.isoformat(), "window_end": end.isoformat(),
        "before_seconds": before, "after_seconds": after, "ingestion_grace_seconds": grace,
        "collection_quiet_seconds": quiet_seconds,
        "agent_watermark": collected.get("agent_watermark"),
        "archive_watermark": archives.get("agent_watermark"),
        "collection_stop_reason": stop_reason,
        "collection_complete": complete,
        "caldera_agent_output_available": report["caldera_agent_output_available"],
        "queue_alert_rule_ids": collected.get("queue_alert_rule_ids", []),
        "cleanup_link_ids": sorted(cleanup_link_ids),
        "collected_at": collected.get("collected_at"),
        "collection_method": "CALDERA v2 report API and read-only Wazuh SSH collector",
        "limitations": ["Ingestion allowance is not proof of complete telemetry.",
                        "Available alert and archive files only; absent evidence does not establish a miss.",
                        "Only configured endpoint is evaluated; all raw report steps are preserved."],
        "archive_collection_status": archives.get("collection_status"),
        "archive_incomplete_tail_files": archives.get("incomplete_tail_files", []),
        "archive_malformed_record_count": archives.get("malformed_record_count", 0),
        "archive_malformed_records": archives.get("malformed_records", []),
        "wazuh_host": config["wazuh_host"],
        "config_path": str(args.config.resolve()),
        "collector_sha256": hashlib.sha256(program).hexdigest(),
    })
    completed = subprocess.run([sys.executable, str(Path(__file__).with_name("match_results.py")),
        "--caldera", str(root/"caldera-report.json"), "--wazuh", str(root/"wazuh-alerts.json"),
        "--archives", str(root/"wazuh-archives.json"),
        "--agent", str(config["wazuh_agent_id"]), "--host", config["windows_host"],
        "--out", str(root/"results")])
    if completed.returncode:
        raise ValueError(f"Exports saved in {root}, but matching failed; inspect the error above")
    print("Finished. Evidence and results:", root.resolve())

def main():
    if sys.version_info < (3, 11):
        raise SystemExit("Python 3.11+ required: Wazuh +0800 offsets and 7-digit fractions do not parse on 3.10.")
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--config", type=Path, default=HERE/"config.json")
    p.add_argument("--list", action="store_true", help="List operation IDs without changing them")
    p.add_argument("--operation")
    p.add_argument("--out", type=Path)
    p.add_argument("--host", help="Collect only this operation host when several hosts are present")
    args = p.parse_args()
    try:
        run(args)
    except KeyboardInterrupt:
        raise SystemExit("Cancelled")
    except Exception as e:
        raise SystemExit(f"ERROR: {e}")

if __name__ == "__main__":
    main()
