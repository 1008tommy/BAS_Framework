"""Read-only Wazuh JSON collector; executed over SSH by collect_operation.py."""
import argparse
import gzip
import json
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

def stamp(text):
    dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        raise ValueError("Timezone required")
    return dt.astimezone(timezone.utc)

def event_time(record):
    """Real event time (Windows systemTime). The manager timestamp is processing time and lags it while the agent cannot reach the manager."""
    system = record.get("data", {}).get("win", {}).get("system", {})
    text = system.get("systemTime") or record.get("timestamp")
    if not text:
        raise ValueError("Record has neither systemTime nor timestamp")
    return stamp(text)


def finish_active_line(stream, raw, timeout=1.5):
    """Finish only the line cut by the initial file-size snapshot.

    The live JSONL file may grow while it is read. Stop at the first newline,
    so later writes do not move the snapshot boundary or create a new tail.
    """
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        suffix = stream.readline()
        if suffix:
            raw += suffix
            if raw.endswith(b"\n"):
                break
        time.sleep(0.05)
    return raw

def collect(root, agent, start, end, source="alerts"):
    if end <= start:
        raise ValueError("Invalid collection interval")
    if end > datetime.now(timezone.utc):
        raise ValueError("Collection end is in the future on Wazuh; check clocks")
    # Wazuh standard daily JSON archives plus current alerts.json.
    paths = [root / ("alerts.json" if source == "alerts" else "archives.json")]
    prefix = "ossec-alerts" if source == "alerts" else "ossec-archive"
    # Dated files use the Wazuh manager's local calendar day. A file from
    # before the window's local day cannot contain an event from the window
    # when endpoint and manager clocks are synchronized. Keep the following
    # day to allow for delayed ingestion across midnight.
    day = start.astimezone().date()
    last = (end + timedelta(days=1)).astimezone().date()
    months = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
    while day <= last:
        base = root / str(day.year) / months[day.month-1] / f"{prefix}-{day.day:02}.json"
        paths.extend([base, Path(str(base) + ".gz")])
        day += timedelta(days=1)
    matches, seen, scanned, incomplete_tail_files = [], set(), [], []
    malformed_records, malformed_record_count = [], 0
    watermark, queue_alert_rule_ids = None, []

    def invalid_record(path, number, error):
        nonlocal malformed_record_count
        message = f"Cannot parse {path}, line {number}; retry collection: {error}"
        if source != "archives":
            raise ValueError(message) from error
        malformed_record_count += 1
        if len(malformed_records) < 20:
            malformed_records.append({"file": str(path), "line": number, "error": str(error)})

    for path in paths:
        if not path.exists():
            continue
        # Bound current-file reads to the size at open time; avoid chasing a writer.
        opener = gzip.open if path.suffix == ".gz" else open
        with opener(path, "rb") as stream:
            if path.suffix != ".gz":
                # Size the file descriptor we opened, even if rotation swaps
                # the path while the manager is writing.
                stream.seek(0, 2)
                remaining = stream.tell()
                stream.seek(0)
            else:
                remaining = None
            complete_lines = 0
            for number in range(1, 1000000000):
                raw = stream.readline() if remaining is None else stream.readline(remaining)
                if not raw:
                    break
                if remaining is not None:
                    remaining -= len(raw)
                if not raw.strip():
                    continue
                if remaining == 0 and path == paths[0] and not raw.endswith(b"\n"):
                    # If the bounded snapshot cut through the writer's active
                    # line, allow that same line to finish. Do not read a later
                    # line: it was outside the original snapshot.
                    try:
                        json.loads(raw)
                    except (ValueError, TypeError):
                        raw = finish_active_line(stream, raw)
                try:
                    record = json.loads(raw)
                except (ValueError, TypeError) as error:
                    # A live JSONL file may be snapshotted midway through its
                    # last write. Retain complete records and flag the gap.
                    if (remaining == 0 and not raw.endswith(b"\n")
                            and (path == paths[0] or source == "archives")
                            and (complete_lines or source == "archives")):
                        incomplete_tail_files.append(str(path))
                        break
                    invalid_record(path, number, error)
                    continue
                try:
                    if not isinstance(record, dict):
                        raise TypeError("JSON record is not an object")
                    stamp(record["timestamp"])      # validate the manager time is present and parseable
                    occurred = event_time(record)    # but correlate on the event time, not the lagged manager time
                except (ValueError, KeyError, TypeError, AttributeError) as error:
                    invalid_record(path, number, error)
                    continue
                complete_lines += 1
                if str(record.get("agent", {}).get("id")) != agent:
                    continue
                # Newest agent event time seen anywhere in the files, so the orchestrator can
                # tell whether ingestion has caught up to the window end before scoring (P2/P10).
                if watermark is None or occurred > watermark:
                    watermark = occurred
                if (source == "alerts" and start <= occurred <= end
                        and str(record.get("rule", {}).get("id", "")) in {"202", "203", "204"}):
                    queue_alert_rule_ids.append(str(record["rule"]["id"]))
                if not start <= occurred <= end:
                    continue
                # Wazuh IDs can be shared by distinct events in the same second.
                # Only collapse identical records duplicated across current/rotated files.
                identity = json.dumps(record, sort_keys=True, separators=(",", ":"))
                if identity not in seen:
                    seen.add(identity)
                    matches.append(record)
        scanned.append(str(path))
    if not scanned:
        raise FileNotFoundError("No Wazuh JSON files found for requested source")
    matches.sort(key=event_time)
    partial = source == "archives" and (malformed_record_count or incomplete_tail_files)
    result = {
        "collection_status": "partial" if partial else "success", "agent_id": agent,
        "start": start.isoformat(), "end": end.isoformat(),
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "source": str(root), "files_scanned": scanned,
        "completeness": ("partial; malformed_or_unfinished_records_skipped; absence cannot be established"
                         if partial else
                         "available_files_only; unfinished_trailing_line_skipped; "
                         "retention and telemetry health not independently verified"
                         if incomplete_tail_files else
                         "available_files_only; retention and telemetry health not independently verified"),
        "incomplete_tail_files": incomplete_tail_files,
        "malformed_record_count": malformed_record_count,
        "malformed_records": malformed_records,
        "agent_watermark": watermark.isoformat() if watermark else None,
        "queue_alert_rule_ids": queue_alert_rule_ids,
        ("alert_count" if source == "alerts" else "event_count"): len(matches),
        ("alerts" if source == "alerts" else "events"): matches,
    }
    if partial:
        result["error"] = (f"Skipped {malformed_record_count} malformed archive record(s)"
                           + (f"; first at {malformed_records[0]['file']}, line {malformed_records[0]['line']}"
                              if malformed_records else "")
                           + ("; unfinished current-file tail" if incomplete_tail_files else ""))
    return result

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--agent", required=True)
    p.add_argument("--start", required=True)
    p.add_argument("--end", required=True)
    p.add_argument("--source", choices=["alerts", "archives"], default="alerts")
    a = p.parse_args()
    start, end = stamp(a.start), stamp(a.end)
    if (end-start).total_seconds() > 86400:
        p.error("Pilot collector supports a maximum one-day window")
    for attempt in range(3):
        try:
            result = collect(Path("/var/ossec/logs") / a.source, a.agent, start, end, a.source)
            print(json.dumps(result))
            return
        except (OSError, ValueError) as error:
            if attempt == 2:
                if a.source == "archives":
                    print(json.dumps({
                        "collection_status": "unavailable" if isinstance(error, FileNotFoundError) else "error",
                        "agent_id": a.agent, "start": start.isoformat(), "end": end.isoformat(),
                        "collected_at": datetime.now(timezone.utc).isoformat(),
                        "source": "/var/ossec/logs/archives", "files_scanned": [],
                        "event_count": 0, "events": [], "error": str(error),
                        "completeness": "not_established; any partial scan discarded"
                    }))
                    return
                raise SystemExit(str(error))
            time.sleep(1)

if __name__ == "__main__":
    main()
