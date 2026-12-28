"""Save S1 evidence and correlate Explore events with CALDERA steps.

The --operation mode uses CALDERA directly and does not contact Wazuh.
Correlation is heuristic, not a definitive per-ability detection score.
"""

import argparse
import getpass
import json
import os
import ssl
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, ProxyHandler, Request, build_opener


HERE = Path(__file__).resolve().parents[1]


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, new_url):
        raise ValueError("Unexpected S1 API redirect; check the management URL")


def parse_time(value):
    if not isinstance(value, str):
        raise ValueError("Missing timestamp")
    stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if stamp.tzinfo is None:
        raise ValueError(f"Timestamp has no timezone: {value}")
    return stamp.astimezone(timezone.utc)


def parse_event_time(value):
    if isinstance(value, (int, float)):
        seconds = value / 1000 if value > 1_000_000_000_000 else value
        return datetime.fromtimestamp(seconds, timezone.utc)
    return parse_time(value)


def matched_event_time(event, start, end):
    for field in ("createdAt", "processStartTime"):
        value = event.get(field)
        if value is None:
            continue
        try:
            stamp = parse_event_time(value)
        except (ValueError, OverflowError, OSError):
            continue
        if start <= stamp <= end:
            return field, stamp
    return None, None


def utc_api_time(stamp):
    return stamp.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def get_json(base, token, params, path="/web/api/v2.1/threats"):
    url = base.rstrip("/") + path + "?" + urlencode(params)
    request = Request(url, headers={"Authorization": "ApiToken " + token,
                                    "Accept": "application/json"})
    opener = build_opener(ProxyHandler({}), HTTPSHandler(context=ssl.create_default_context()), _NoRedirect())
    try:
        with opener.open(request, timeout=30) as response:
            return json.load(response)
    except HTTPError as error:
        detail = error.read(500).decode("utf-8", errors="replace")
        raise ValueError(f"S1 API returned HTTP {error.code}: {detail}") from error
    except URLError as error:
        raise ValueError(f"S1 connection failed: {error.reason}") from error


def get_pages(base, token, params, path="/web/api/v2.1/threats"):
    """Read every cursor page without silently truncating an evidence export."""
    query = dict(params)
    seen_cursors = set()
    for _ in range(250):
        response = get_json(base, token, query, path)
        page = response.get("data")
        if not isinstance(page, list):
            raise ValueError(f"S1 API response has no list at {path}")
        yield page
        cursor = (response.get("pagination") or {}).get("nextCursor")
        if not cursor:
            return
        if cursor in seen_cursors:
            raise ValueError(f"S1 API repeated a pagination cursor at {path}")
        seen_cursors.add(cursor)
        query["cursor"] = cursor
    raise ValueError(f"S1 API returned over 250 pages at {path}; export is incomplete")


def threat_host(threat):
    for section in ("agentDetectionInfo", "agentRealtimeInfo"):
        value = threat.get(section, {}).get("agentComputerName")
        if value:
            return value
    return None


def agent_status_snapshot(base, token, host, start, end, operation_id):
    """Capture current agent health; it is not a historical status timeline."""
    short_name = host.split(".", 1)[0].casefold()
    agents = []
    seen_ids = set()
    error = None
    try:
        pages = get_pages(base, token,
                          {"computerName__contains": short_name, "limit": 100},
                          "/web/api/v2.1/agents")
        for page in pages:
            for item in page:
                if not isinstance(item, dict):
                    continue
                name = item.get("computerName")
                if not isinstance(name, str) or name.split(".", 1)[0].casefold() != short_name:
                    continue
                identifier = str(item.get("id") or "")
                if identifier and identifier in seen_ids:
                    continue
                seen_ids.add(identifier)
                agents.append({field: item.get(field) for field in (
                    "id", "uuid", "computerName", "siteName", "agentVersion",
                    "isActive", "isDecommissioned", "isUninstalled", "infected",
                    "networkStatus", "lastActiveDate", "registeredAt", "lastIpToMgmt",
                    "operationalState")})
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        error = str(exc)
    observation = ("unavailable" if error else "not_found" if not agents else
                   "found" if len(agents) == 1 else "multiple_matches")
    return {
        "source": "SentinelOne Management API v2.1 /agents",
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "operation_id": operation_id, "windows_host": host,
        "window_start": start.isoformat(), "window_end": end.isoformat(),
        "collection_status": "error" if error else "success",
        "observation": observation, "match_count": len(agents),
        "agents": agents, "error": error,
        "limitations": [
            "This is an agent inventory snapshot at collection time, not agent state throughout the operation window.",
            "An uninfected agent can still record activity; infected is not an endpoint telemetry count.",
            "A missing threat story cannot establish that an ability was not observed by the endpoint agent."
        ],
    }


def operation_window(operation_id, config_path, selected_host):
    """Derive an S1 window from CALDERA alone; Wazuh is not contacted."""
    from collection.caldera_api import Caldera

    config = json.loads(config_path.read_text(encoding="utf-8-sig"))
    key = (os.environ.get("BAS_CALDERA_KEY") or config.get("caldera_red_api_key") or
           getpass.getpass("CALDERA red API key: "))
    if not key.strip():
        raise ValueError("CALDERA red API key is required")
    client = Caldera(config["caldera_url"], key.strip())
    operation = client.operation(operation_id)
    report = client.operation_report(operation_id)
    links = client.operation_links(operation_id)
    if not isinstance(operation, dict) or not isinstance(report, dict):
        raise ValueError("CALDERA did not return the operation and its report")
    cleanup_ids = {str(link.get("id")) for link in links or []
                   if isinstance(link, dict) and link.get("cleanup")}
    paw_hosts = {item["paw"]: item["host"] for item in report.get("host_group", [])
                 if item.get("paw") and item.get("host")}
    by_host = {}
    for paw, group in report.get("steps", {}).items():
        host = paw_hosts.get(paw)
        if not host:
            continue
        steps = [step for step in group.get("steps", [])
                 if str(step.get("link_id")) not in cleanup_ids and step.get("run")]
        if steps:
            by_host.setdefault(host.casefold(), (host, []))[1].extend(steps)
    if not by_host:
        raise ValueError("No completed non-cleanup steps in the CALDERA report yet")
    if selected_host:
        choice = by_host.get(selected_host.casefold())
        if not choice:
            raise ValueError(f"Host {selected_host!r} has no completed steps in this operation")
    else:
        default = config.get("windows_host", "").casefold()
        choice = by_host.get(default) or (next(iter(by_host.values())) if len(by_host) == 1 else None)
        if choice is None:
            raise ValueError("Operation has multiple hosts; choose one with --host")
    host, steps = choice
    before, after = int(config.get("before_seconds", 30)), int(config.get("after_seconds", 90))
    if min(before, after) < 0:
        raise ValueError("Window settings must be nonnegative")
    starts = [parse_time(step.get("delegated") or step.get("agent_reported_time") or step["run"])
              for step in steps]
    ends = [parse_time(step["run"]) for step in steps]
    start, end = min(starts) - timedelta(seconds=before), max(ends) + timedelta(seconds=after)
    state = operation.get("state", "unknown")
    return host, start, end, state, bool(report.get("finish")), report, links


def collect_window(run_dir, base, token, host, start, end, operation_id=None,
                   operation_state=None, window_finalized=True):
    if start > end:
        raise ValueError("Run window start is after end")

    params = {"createdAt__gte": utc_api_time(start),
              "createdAt__lte": utc_api_time(end), "limit": 100}
    threats = []
    seen_threat_ids = set()
    skipped = {"other_host": 0, "outside_window": 0, "missing_time_or_host": 0}
    for page in get_pages(base, token, params):
        for threat in page:
            if not isinstance(threat, dict):
                continue
            name = threat_host(threat)
            when = threat.get("threatInfo", {}).get("createdAt")
            if not name or not when:
                skipped["missing_time_or_host"] += 1
                continue
            if name.split(".", 1)[0].casefold() != host.split(".", 1)[0].casefold():
                skipped["other_host"] += 1
                continue
            try:
                created = parse_time(when)
            except ValueError:
                skipped["missing_time_or_host"] += 1
                continue
            if not start <= created <= end:
                skipped["outside_window"] += 1
                continue
            threat_id = str(threat.get("id") or "")
            if threat_id and threat_id in seen_threat_ids:
                continue
            if threat_id:
                seen_threat_ids.add(threat_id)
            threats.append(threat)
    result = {
        "source": "SentinelOne Management API v2.1 /threats",
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "operation_id": operation_id,
        "operation_state_at_collection": operation_state,
        "window_finalized": window_finalized,
        "windows_host": host,
        "window_start": start.isoformat(),
        "window_end": end.isoformat(),
        "collection_status": "success",
        "threat_count": len(threats),
        "skipped": skipped,
        "threats": threats,
        # Full records too: an older threat can gain evidence in this run, and
        # only the full record says which techniques S1 names for it.
        "threats_outside_window": [],
        "limitations": [
            "threats holds only S1 threats first created in the operation window; the host's other threats are in threats_outside_window.",
            "An older threat can gain indicators after a VM restore without creating a new threat record.",
            "Threat-associated events are saved separately; no per-ability detection score is calculated."
        ],
    }

    # An old threat can be reused after a VM snapshot restore. Scan threat events
    # for the host, then retain only records created during this operation window.
    related_threats = []
    in_window_events = []
    event_errors = []
    missing_event_time = 0
    explore_events = []
    explore_errors = []
    explore_scanned = 0
    explore_unmatched_time = 0
    seen_host_threats = set()
    for page in get_pages(base, token, {"limit": 100}):
        for threat in page:
            if not isinstance(threat, dict):
                continue
            name = threat_host(threat)
            if not name or name.split(".", 1)[0].casefold() != host.split(".", 1)[0].casefold():
                continue
            threat_id = str(threat.get("id") or "")
            if not threat_id or threat_id in seen_host_threats:
                continue
            seen_host_threats.add(threat_id)
            if threat_id not in seen_threat_ids:
                result["threats_outside_window"].append(threat)
            info = threat.get("threatInfo", {})
            summary = {"id": threat_id, "created_at": info.get("createdAt"),
                       "name": info.get("threatName"),
                       # Kept for older threats too: s1-threats.json only holds the new ones.
                       "classification": info.get("classification"),
                       "confidence": info.get("confidenceLevel"),
                       "in_window_event_count": 0}
            related_threats.append(summary)
            path = f"/web/api/v2.1/threats/{quote(threat_id, safe='')}/explore/events"
            try:
                for events_page in get_pages(base, token, {"limit": 100}, path):
                    for event in events_page:
                        if not isinstance(event, dict):
                            continue
                        try:
                            created = parse_time(event.get("createdAt"))
                        except ValueError:
                            missing_event_time += 1
                            continue
                        if start <= created <= end:
                            in_window_events.append({"threat_id": threat_id, "event": event})
                            summary["in_window_event_count"] += 1
            except ValueError as error:
                event_errors.append({"threat_id": threat_id, "error": str(error)})

            # This enriched Explore feed contains the process tree shown by the
            # UI. Keep it separate from threat events and new threat records.
            explore_path = f"/web/api/v2.1/private/threats/{quote(threat_id, safe='')}/explore/all-events"
            try:
                for explore_page in get_pages(base, token, {"limit": 100}, explore_path):
                    for event in explore_page:
                        if not isinstance(event, dict):
                            continue
                        explore_scanned += 1
                        field, stamp = matched_event_time(event, start, end)
                        if field is None:
                            explore_unmatched_time += 1
                            continue
                        explore_events.append({"threat_id": threat_id,
                                               "matched_time_field": field,
                                               "matched_time_utc": stamp.isoformat(),
                                               "event": event})
            except ValueError as error:
                explore_errors.append({"threat_id": threat_id, "error": str(error)})

    events_result = {
        "source": "SentinelOne Management API v2.1 /threats/{id}/explore/events",
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "operation_id": operation_id,
        "operation_state_at_collection": operation_state,
        "window_finalized": window_finalized,
        "windows_host": host,
        "window_start": start.isoformat(),
        "window_end": end.isoformat(),
        "collection_status": "partial" if event_errors else "success",
        "known_host_threat_count": len(seen_host_threats),
        "threats_scanned": related_threats,
        "event_count": len(in_window_events),
        "events_missing_created_at": missing_event_time,
        "errors": event_errors,
        "events": in_window_events,
        "limitations": [
            "These are events associated with S1 threat records, including older threats; they are not a complete endpoint log.",
            "The createdAt field is the S1 event timestamp and may differ from endpoint execution time.",
            "An in-window event does not by itself establish which CALDERA ability triggered it."
        ],
    }
    explore_result = {
        "source": "SentinelOne Management API v2.1 /private/threats/{id}/explore/all-events",
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "operation_id": operation_id,
        "operation_state_at_collection": operation_state,
        "window_finalized": window_finalized,
        "windows_host": host,
        "window_start": start.isoformat(),
        "window_end": end.isoformat(),
        "collection_status": "partial" if explore_errors else "success",
        "coverage_status": ("known_threat_stories_only" if seen_host_threats
                            else "no_known_threat_stories"),
        "known_host_threat_count": len(seen_host_threats),
        "threat_ids_scanned": sorted(seen_host_threats),
        "records_scanned": explore_scanned,
        "event_count": len(explore_events),
        "records_outside_window_or_without_time": explore_unmatched_time,
        "errors": explore_errors,
        "events": explore_events,
        "limitations": [
            "Explore records come from known S1 threats and do not represent all endpoint telemetry.",
            "A process in Explore establishes visibility, not a new threat alert or per-ability detection.",
            "Events are matched using createdAt or processStartTime; verify process path and command before attribution."
        ],
    }
    agent_status = agent_status_snapshot(base, token, host, start, end, operation_id)
    run_dir.mkdir(parents=True, exist_ok=True)
    for filename, payload in (("s1-threats.json", result),
                              ("s1-threat-events.json", events_result),
                              ("s1-explore-events.json", explore_result),
                              ("s1-agent-status.json", agent_status)):
        destination = run_dir / filename
        temporary = run_dir / (filename + ".tmp")
        with temporary.open("w", encoding="utf-8") as output:
            json.dump(payload, output, indent=2)
        temporary.replace(destination)
    print(f"Saved {len(threats)} new threat(s), {len(in_window_events)} threat event(s), "
          f"and {len(explore_events)} Explore record(s) in the window for {host} to {run_dir}")
    if not seen_host_threats:
        print(f"No known S1 threat story for {host}; Explore cannot assess endpoint activity "
              "outside threat stories.")
    print(f"S1 agent inventory: {agent_status['observation']} at collection time")
    if any(skipped.values()):
        print("Skipped records:", skipped)
    if event_errors:
        print(f"Threat-event export partial: {len(event_errors)} threat(s) could not be fully read")
    if explore_errors:
        print(f"Explore export partial: {len(explore_errors)} threat(s) could not be fully read")


def collect(run_dir, base, token):
    metadata = json.loads((run_dir / "run-metadata.json").read_text(encoding="utf-8-sig"))
    collect_window(run_dir, base, token, metadata["windows_host"],
                   parse_time(metadata["window_start"]), parse_time(metadata["window_end"]),
                   operation_id=metadata.get("operation_id"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--run", type=Path, help="Existing Wazuh run folder")
    target.add_argument("--operation", help="CALDERA operation ID; Wazuh need not be running")
    parser.add_argument("--config", type=Path, default=HERE / "config.json")
    parser.add_argument("--host", help="Windows host for a multiple-host operation")
    parser.add_argument("--url", help="S1 Management HTTPS URL (otherwise use config.json)")
    parser.add_argument("--out", type=Path, help="S1-only output folder (with --operation)")
    args = parser.parse_args()
    config = json.loads(args.config.read_text(encoding="utf-8-sig"))
    args.url = args.url or config.get("s1_url") or "https://s1.apt29.test"
    if args.out and not args.operation:
        parser.error("--out is only valid with --operation")
    if args.run and not (args.run / "run-metadata.json").is_file():
        parser.error(f"No run-metadata.json in {args.run}. Use an existing run folder printed by 'python bas.py collect-wazuh'.")
    parts = urlsplit(args.url)
    if parts.scheme != "https" or not parts.hostname or parts.username or parts.password or parts.path not in ("", "/") or parts.query or parts.fragment:
        parser.error("--url must be an HTTPS server address, without a path or credentials")
    try:
        if args.operation:
            operation_id = str(uuid.UUID(args.operation))
            host, start, end, state, finalized, report, links = operation_window(operation_id, args.config, args.host)
            print(f"CALDERA operation {operation_id}: {state}; host {host}; window {start.isoformat()} to {end.isoformat()}")
            if not finalized:
                print("Operation has not finished; this S1 export is provisional. Recollect after CALDERA finishes.")
            destination = args.out or HERE / "runs" / f"s1-{operation_id}-{host.casefold()}"
        else:
            destination = args.run
        token = (os.environ.get("BAS_S1_API_TOKEN") or config.get("s1_api_token") or
                 getpass.getpass("SentinelOne API token: "))
        if not token.strip():
            raise ValueError("An S1 API token is required")
        if args.operation:
            collect_window(destination, args.url, token.strip(), host, start, end,
                           operation_id=operation_id, operation_state=state, window_finalized=finalized)
            # Keep the exact report used to derive the window beside the S1
            # evidence. Runs are gitignored because CALDERA commands can hold
            # lab credentials.
            for filename, payload in (("caldera-report.json", report), ("caldera-links.json", links)):
                temporary = destination / (filename + ".tmp")
                with temporary.open("w", encoding="utf-8") as output:
                    json.dump(payload, output, indent=2)
                temporary.replace(destination / filename)
        else:
            collect(destination, args.url, token.strip())
        if (destination / "caldera-report.json").is_file():
            from collection.correlate_s1 import write_results
            write_results(destination)
        else:
            print("No caldera-report.json in the run; skipping per-ability S1 correlation")
    except (OSError, KeyError, ValueError, json.JSONDecodeError) as error:
        raise SystemExit(f"ERROR: {error}") from error


if __name__ == "__main__":
    main()
