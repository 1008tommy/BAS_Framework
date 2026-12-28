"""Conservatively link CALDERA steps to timestamped SentinelOne Explore events.

Usage: python bas.py correlate-s1 --run runs/s1-<operation-id>-<host>
The run must contain caldera-report.json and s1-explore-events.json.
"""

import argparse
import csv
import json
import os
import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from difflib import SequenceMatcher
from pathlib import Path

if __package__:
    from . import s1_outcome, wazuh_outcome
    from .match_results import technique_match_kind
else:
    from __init__ import s1_outcome, wazuh_outcome
    from match_results import technique_match_kind


FILE_RE = re.compile(r"(?<![\w.*])([a-z0-9_.-]+\.(?:exe|dll|ps1|scr|bat|cmd|vbs|js|py|zip|docx?|png|jpg))\b", re.I)
WORD_RE = re.compile(r"[a-z][a-z0-9_.-]{6,}", re.I)
GENERIC_FILES = {"powershell.exe", "pwsh.exe", "cmd.exe", "conhost.exe", "python.exe", "rundll32.exe"}
GENERIC_WORDS = {
    "powershell.exe", "pwsh.exe", "cmd.exe", "conhost.exe", "python.exe",
    "windows", "program", "process", "server", "command", "public", "users",
    "apt29lab", "http", "https", "localhost", "noprofile", "noninteractive",
    "erroractionpreference", "start-process", "write-output", "test-path",
}
# S1 links these to nearly every PowerShell step, so they never count as a detection, tagged or not.
GENERIC_INDICATORS = {"remote memory allocation", "remote memory free"}
TECHNIQUE_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
TECHNIQUE_LINK_RE = re.compile(r"techniques/(T\d{4})(?:/(\d{3}))?")
INDIRECT_LINEAGE_GRACE_SECONDS = 10


def timestamp(value):
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value / 1000 if value > 1e12 else value, timezone.utc)
    if not isinstance(value, str):
        raise ValueError("missing timestamp")
    result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if result.tzinfo is None:
        raise ValueError("timestamp has no UTC offset")
    return result.astimezone(timezone.utc)


def scrub_passwords(value):
    # PsExec exposes its -p argument in process command lines. Never repeat it
    # in correlation artifacts, and do not use it as a matching fingerprint.
    return re.sub(r"(?i)(?<!\w)(-p(?:assword)?\s+)(?:\S+)", r"\1[redacted]", value)


def words(value):
    return {w.casefold() for w in WORD_RE.findall(scrub_passwords(value))
            if w.casefold() not in GENERIC_WORDS and not w.isdigit()
            and not re.fullmatch(r"\d+(?:\.\d+)+", w)}


def files(value):
    return {f.casefold() for f in FILE_RE.findall(scrub_passwords(value))
            if f.casefold() not in GENERIC_FILES}


def normalized_command(value):
    return re.sub(r"\s+", " ", scrub_passwords(value)).strip().casefold()


def command_correspondence(step, event, basis):
    """Corroborate an assigned process with its CALDERA command, without exporting it."""
    command = step["_command"]
    observed = event.get("processCmd")
    if not process_creation(event) or not command or not isinstance(observed, str) or not observed.strip():
        return None
    expected_text, observed_text = normalized_command(command), normalized_command(observed)
    if not expected_text or not observed_text:
        return None
    similarity = SequenceMatcher(None, expected_text, observed_text).ratio()
    expected_terms, observed_terms = step["_words"], words(observed)
    shared_terms = len(expected_terms & observed_terms)
    term_coverage = (shared_terms / min(len(expected_terms), len(observed_terms))
                     if expected_terms and observed_terms else 0.0)
    same_pid = bool(step["pid"] and str(event.get("pid") or "") == step["pid"])
    # Long S1 command lines can be truncated. In that case, shared distinctive
    # terms plus the same executor PID provide stronger evidence than a full
    # string-similarity score alone.
    matched = ((same_pid and (similarity >= 0.75 or
                              (shared_terms >= 3 and term_coverage >= 0.6) or
                              (len(expected_text) >= 8 and expected_text in observed_text))) or
               (basis in {"command_terms", "distinctive_file"} and
                similarity >= 0.85 and shared_terms >= 3))
    return {"matched": matched, "pid_matches": same_pid,
            "similarity": round(similarity, 3), "shared_terms": shared_terms,
            "term_coverage": round(term_coverage, 3),
            "caldera_command_length": len(expected_text),
            "s1_command_length": len(observed_text)}


def short_host(value):
    return str(value or "").split(".", 1)[0].casefold()


def steps_for_host(report, links, host):
    hosts = {a.get("paw"): short_host(a.get("host"))
             for a in report.get("host_group", []) if isinstance(a, dict)}
    by_id = {str(x.get("id")): x for x in links if isinstance(x, dict)}
    result = []
    for paw, group in report.get("steps", {}).items():
        if hosts.get(paw) != short_host(host):
            continue
        for step in group.get("steps", []):
            if not isinstance(step, dict) or not step.get("run"):
                continue
            link_id = str(step.get("link_id") or "")
            link = by_id.get(link_id, {})
            if link.get("cleanup"):
                continue
            start = timestamp(step.get("delegated") or step.get("agent_reported_time") or step["run"])
            end = timestamp(step["run"])
            if end < start:
                raise ValueError(f"CALDERA step {link_id} has reversed timestamps")
            command = step.get("command") or step.get("plaintext_command") or link.get("plaintext_command") or ""
            result.append({
                "link_id": link_id,
                "ability_id": step.get("ability_id") or (link.get("ability") or {}).get("ability_id"),
                "ability_name": step.get("name") or (link.get("ability") or {}).get("name"),
                "technique_id": ((step.get("attack") or {}).get("technique_id")
                                 or (link.get("ability") or {}).get("technique_id")),
                "caldera_status": step.get("status"),
                "caldera_start_utc": start.isoformat(),
                "caldera_end_utc": end.isoformat(),
                "pid": str(step.get("pid") or ""),
                "_start": start,
                "_end": end,
                "_command": command,
                "_files": files(command),
                "_words": words(command),
            })
    return sorted(result, key=lambda x: (x["_start"], x["link_id"]))


def event_text(event):
    fields = ("processName", "processDisplayName", "processImagePath", "processCmd",
              "fileFullName", "taskName", "taskPath", "registryPath", "networkUrl",
              "dnsRequest", "dstIp", "dstPort")
    return " ".join(str(event.get(k) or "") for k in fields)


def indicator_name(event):
    name = event.get("indicatorName")
    if isinstance(name, str) and name.strip():
        return name.strip()
    if "indicator" not in str(event.get("eventType") or "").casefold():
        return None
    description = event.get("indicatorDescription")
    if isinstance(description, str) and description.strip():
        return description.strip()
    if event.get("indicatorCategory"):
        return "S1 indicator (name unavailable)"
    return None


def indicator_text(value):
    """An indicator's wording without its ATT&CK tag, so the two S1 exports can be compared."""
    return re.sub(r"\s+", " ", str(value or "").partition("MITRE")[0]).strip(" .").casefold()


def event_techniques(event):
    """Techniques in an indicator event's own text, such as "... MITRE: Credential Access {T1003.001}".

    Only that form counts. A service or task that a step creates can have a technique ID in its name."""
    found = set()
    for field in ("indicatorDescription", "indicatorMetadata"):
        tag = str(event.get(field) or "").partition("MITRE")[2]
        found.update(re.findall(r"\{(" + TECHNIQUE_RE.pattern + r")\}", tag))
    return found


def threat_techniques(threat):
    """{indicator wording: techniques} from one full S1 threat record; parts with another shape are skipped."""
    def items(parent, key):
        value = parent.get(key)
        return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []

    named = defaultdict(set)
    for indicator in items(threat, "indicators"):
        for tactic in items(indicator, "tactics"):
            for technique in items(tactic, "techniques"):
                name = TECHNIQUE_RE.search(str(technique.get("name") or ""))
                link = TECHNIQUE_LINK_RE.search(str(technique.get("link") or ""))
                if name or link:
                    named[indicator_text(indicator.get("description"))].add(
                        name.group() if name else ".".join(filter(None, link.groups())))
    return dict(named)


def process_key(threat_id, event):
    unique = event.get("processUniqueKey")
    return (str(threat_id), str(unique)) if unique and str(unique) != "0" else None


def parent_process_key(threat_id, event):
    unique = event.get("parentProcessUniqueKey")
    return (str(threat_id), str(unique)) if unique and str(unique) != "0" else None


def process_creation(event):
    event_type = str(event.get("eventType") or "").casefold()
    return "process creation" in event_type or "process start" in event_type


def correlate(report, links, explore, threats=()):
    """Link S1 events to steps. threats are the full threat records, which say what S1 calls each indicator."""
    named = {str(threat.get("id")): threat_techniques(threat) for threat in threats}
    host = explore.get("windows_host")
    if not host:
        raise ValueError("S1 Explore export has no windows_host")
    if explore.get("operation_id") and report.get("id") and explore["operation_id"] != report["id"]:
        raise ValueError("CALDERA and S1 operation IDs differ")
    steps = steps_for_host(report, links, host)
    if not steps:
        raise ValueError(f"CALDERA report has no completed steps for {host}")
    if not isinstance(explore.get("events"), list):
        raise ValueError("S1 Explore export has no events list")
    term_counts = Counter(w for step in steps for w in step["_words"])
    file_counts = Counter(f for step in steps for f in step["_files"])
    coverage_ok = explore.get("collection_status") == "success" and explore.get("window_finalized") is not False
    before, after = timedelta(seconds=30), timedelta(seconds=90)
    lineage_after = timedelta(seconds=INDIRECT_LINEAGE_GRACE_SECONDS)
    assigned = defaultdict(list)
    ambiguous = defaultdict(list)
    normalized = []

    for index, item in enumerate(explore["events"]):
        if not isinstance(item, dict):
            continue
        event = item.get("event") if isinstance(item.get("event"), dict) else item
        event_host = event.get("agentName") or event.get("agentComputerName")
        if event_host and short_host(event_host) != short_host(host):
            continue
        try:
            when = timestamp(item.get("matched_time_utc") or event.get("createdAt") or event.get("processStartTime"))
        except (ValueError, OverflowError, OSError):
            continue
        if explore.get("window_start") and when < timestamp(explore["window_start"]):
            continue
        if explore.get("window_end") and when > timestamp(explore["window_end"]):
            continue
        threat_id = item.get("threat_id") or event.get("tid") or ""
        wordings = {indicator_text(event.get(field)) for field in ("indicatorName", "indicatorDescription")} - {""}
        text = event_text(event)
        event_files = files(text)
        event_words = words(text)
        event_pid = str(event.get("pid") or "")
        candidates = []
        for i, step in enumerate(steps):
            if not step["_start"] - before <= when <= step["_end"] + after:
                continue
            pid_match = bool(event_pid and step["pid"] and event_pid == step["pid"])
            rare_files = {f for f in event_files & step["_files"] if file_counts[f] == 1}
            rare_words = {w for w in event_words & step["_words"] if term_counts[w] == 1}
            # A hostname, shared agent name, or coincidental timestamp is not
            # enough. Require a PID, a distinctive file, or two rare words.
            score = (10 if pid_match else 0) + 5 * len(rare_files) + min(len(rare_words), 4)
            strong = pid_match or bool(rare_files) or len(rare_words) >= 2
            if strong:
                candidates.append((score, i, "pid" if pid_match else "distinctive_file" if rare_files else "command_terms"))
            elif indicator_name(event):
                # Only an unlinked indicator needs manual attribution review.
                # Ordinary events in a busy operation do not make every step
                # ambiguous merely because their timestamps overlap.
                ambiguous[i].append(index)
        entry = {
            "source_event_index": index,
            "s1_threat_id": str(threat_id),
            "event_time_utc": when.isoformat(),
            "event_id": str(event.get("id") or ""),
            "process_name": str(event.get("processName") or event.get("processDisplayName") or ""),
            "event_type": str(event.get("eventType") or ""),
            "indicator": indicator_name(event),
            # A threat covers a whole run, so its techniques count only through an
            # indicator event with the same wording. That event is what gets linked to a step.
            "indicator_techniques": sorted(event_techniques(event).union(
                *(named.get(str(threat_id), {}).get(wording, ()) for wording in wordings))),
            "process_key": process_key(threat_id, event),
            "parent_process_key": parent_process_key(threat_id, event),
            "is_process_creation": process_creation(event),
        }
        normalized.append(entry)
        if candidates:
            best = max(x[0] for x in candidates)
            winners = [x for x in candidates if x[0] == best]
            if len(winners) == 1:
                _, step_index, basis = winners[0]
                assigned[step_index].append((entry, basis))
            else:
                for _, step_index, _ in winners:
                    ambiguous[step_index].append(index)

    # Anchor only on directly matched process creation records. A file or
    # indicator event can carry the Sandcat agent's process key; using it as
    # a root would incorrectly attribute all later agent activity to a step.
    root_claims = defaultdict(set)
    for step_index, matches in assigned.items():
        for entry, _ in matches:
            if entry["is_process_creation"] and entry["process_key"]:
                root_claims[entry["process_key"]].add(step_index)

    children = defaultdict(list)
    for entry in normalized:
        child, parent = entry["process_key"], entry["parent_process_key"]
        if entry["is_process_creation"] and child and parent and child != parent:
            children[parent].append((child, timestamp(entry["event_time_utc"])))

    # A process may be reached from two overlapping abilities. Keep its
    # events unassigned until a single owner can be established.
    claims = defaultdict(set)
    depths = {}
    queue = [(key, next(iter(owners)), 0)
             for key, owners in root_claims.items() if len(owners) == 1]
    while queue:
        key, owner, depth = queue.pop()
        if owner in claims[key]:
            continue
        claims[key].add(owner)
        depths[(key, owner)] = depth
        for child, created in children.get(key, []):
            if child in root_claims and root_claims[child] != {owner}:
                continue
            # An agent's process tree can outlive the ability that started it.
            # A long indirect claim can absorb the next operation on the same
            # host. Keep the 90-second tail only for direct PID/command matches.
            if steps[owner]["_start"] - before <= created <= steps[owner]["_end"] + lineage_after:
                queue.append((child, owner, depth + 1))
    key_owner = {key: next(iter(owners)) for key, owners in claims.items() if len(owners) == 1}

    directly_assigned = {e["source_event_index"] for rows in assigned.values() for e, _ in rows}
    for entry in normalized:
        if entry["source_event_index"] in directly_assigned:
            continue
        process_owner = key_owner.get(entry["process_key"])
        parent_owner = key_owner.get(entry["parent_process_key"]) if entry["indicator"] else None
        owners = {owner for owner in (process_owner, parent_owner) if owner is not None}
        if len(owners) != 1:
            continue
        owner = next(iter(owners))
        event_time = timestamp(entry["event_time_utc"])
        if not steps[owner]["_start"] - before <= event_time <= steps[owner]["_end"] + lineage_after:
            continue
        if process_owner is not None:
            basis = ("descendant_process" if depths.get((entry["process_key"], owner), 0) > 0
                     else "same_s1_process")
        else:
            basis = "responsible_parent_process"
        assigned[owner].append((entry, basis))

    linked_indices = {entry["source_event_index"] for matches in assigned.values()
                      for entry, _ in matches}
    for step_index in ambiguous:
        ambiguous[step_index] = [index for index in ambiguous[step_index]
                                 if index not in linked_indices]

    rows = []
    for i, step in enumerate(steps):
        evidence = []
        command_evidence = []
        for entry, basis in sorted(assigned[i], key=lambda x: (x[0]["event_time_utc"], x[0]["source_event_index"])):
            record = {k: v for k, v in entry.items()
                      if k not in ("process_key", "parent_process_key", "is_process_creation")}
            record["match_basis"] = basis
            source = explore["events"][entry["source_event_index"]]
            source_event = source.get("event") if isinstance(source.get("event"), dict) else source
            comparison = command_correspondence(step, source_event, basis)
            if comparison is not None:
                record["caldera_command_comparison"] = comparison
                if comparison["matched"]:
                    command_evidence.append({"event_id": entry["event_id"], **comparison})
            evidence.append(record)
        indicators = sorted({e["indicator"] for e in evidence if e["indicator"]})
        specific = [name for name in indicators if name.casefold() not in GENERIC_INDICATORS]
        generic = [name for name in indicators if name.casefold() in GENERIC_INDICATORS]
        specific_event_ids = [e["event_id"] for e in evidence
                              if e["indicator"] in specific and e["event_id"]]
        tagged = [e for e in evidence if e["indicator"] in specific and e["indicator_techniques"]]
        techniques = sorted({technique for e in tagged for technique in e["indicator_techniques"]})
        technique_match = technique_match_kind(step["technique_id"], techniques)
        technique_event_ids = [e["event_id"] for e in tagged if e["event_id"] and
                               technique_match_kind(step["technique_id"], e["indicator_techniques"])
                               in ("exact", "related")]
        if technique_match in ("exact", "related"):
            assessment = "s1_technique_indicator_observed"
        elif specific:
            assessment = "s1_specific_indicator_observed"
        elif generic:
            assessment = "s1_generic_indicator_only"
        elif evidence:
            assessment = "s1_process_observed"
        elif ambiguous[i]:
            assessment = "ambiguous"
        elif not coverage_ok or not normalized:
            assessment = "not_assessable"
        else:
            assessment = "no_matched_explore_evidence"
        command_status = ("matched" if command_evidence else
                          "not_assessable" if not coverage_ok or not normalized else
                          "no_match_in_explore")
        rows.append({
            "link_id": step["link_id"], "ability_id": step["ability_id"],
            "ability_name": step["ability_name"], "technique_id": step["technique_id"],
            "windows_host": host,
            "caldera_status": step["caldera_status"],
            "caldera_start_utc": step["caldera_start_utc"],
            "caldera_end_utc": step["caldera_end_utc"],
            "s1_assessment": assessment,
            "s1_outcome": s1_outcome(assessment),
            "matched_indicator_count": len(indicators), "matched_indicators": indicators,
            "matched_specific_indicators": specific,
            "matched_specific_indicator_event_ids": specific_event_ids,
            "matched_generic_indicators": generic,
            "indicator_techniques": techniques, "technique_match": technique_match,
            "technique_indicator_event_ids": technique_event_ids,
            "matched_event_count": len(evidence), "matched_events": evidence,
            "command_evidence_status": command_status,
            "matched_command_process_event_ids": list(dict.fromkeys(
                item["event_id"] for item in command_evidence if item["event_id"])),
            "matched_command_process_count": len(command_evidence),
            "best_command_similarity": (max(item["similarity"] for item in command_evidence)
                                        if command_evidence else None),
            "matched_descendant_event_count": sum(e["match_basis"] == "descendant_process"
                                                  for e in evidence),
            "ambiguous_event_indices": sorted(set(ambiguous[i])),
        })
    return {
        "operation_id": explore.get("operation_id"),
        "windows_host": host,
        "s1_explore_collection_status": explore.get("collection_status"),
        "window_finalized": explore.get("window_finalized"),
        "explore_event_count": explore.get("event_count"),
        "indirect_lineage_grace_seconds": INDIRECT_LINEAGE_GRACE_SECONDS,
        "correlation_method": "host + UTC step interval (-30/+90 sec) + distinctive command/artifact or PID; follow uniquely owned S1 process creation keys through descendants only through step end +10 sec; indicators stay linked to their responsible process",
        "limitations": [
            "S1 Explore is limited to known threat stories and does not contain all endpoint activity.",
            "A missing match is not proof an ability was undetected.",
            "Common Remote Memory Allocation/Free events are separated from specific behavioral indicators; neither alone proves a new S1 threat verdict.",
            "Threat-level indicators from the S1 Overview have no per-ability timestamps in this export. Their techniques count only when an indicator event with the same wording is linked to the step.",
            "Matching is heuristic; review event IDs and commands in the source exports before final scoring.",
            "Process-tree attribution starts from a distinct matched process creation event; shared agent ancestors are not treated as ability evidence.",
            "Indirect process-tree matches after step end +10 seconds are not assigned; direct PID/command matches retain the 90-second window.",
            "Raw exports from overlapping operation windows can share event IDs; deduplicate IDs before aggregating run-level counts.",
            "Matching an S1 process command to a CALDERA ability proves process visibility, not a new S1 threat alert or technique-specific detection.",
        ],
        "results": rows,
    }


def write_results(run_dir):
    report = json.loads((run_dir / "caldera-report.json").read_text(encoding="utf-8-sig"))
    links_path = run_dir / "caldera-links.json"
    links = json.loads(links_path.read_text(encoding="utf-8-sig")) if links_path.exists() else []
    explore = json.loads((run_dir / "s1-explore-events.json").read_text(encoding="utf-8-sig"))
    threats_path = run_dir / "s1-threats.json"
    threats = json.loads(threats_path.read_text(encoding="utf-8-sig")) if threats_path.exists() else {}
    output = correlate(report, links, explore,
                       threats.get("threats", []) + threats.get("threats_outside_window", []))
    known_stories = explore.get("threat_ids_scanned")
    output["s1_explore_coverage_status"] = explore.get("coverage_status") or (
        "no_known_threat_stories" if known_stories == [] else
        "known_threat_stories_only" if isinstance(known_stories, list) else "unknown")
    agent_path = run_dir / "s1-agent-status.json"
    if agent_path.exists():
        agent = json.loads(agent_path.read_text(encoding="utf-8-sig"))
        output["s1_agent_observation_at_collection"] = agent.get("observation")
        output["s1_agent_status_collected_at"] = agent.get("collected_at")
    else:
        output["s1_agent_observation_at_collection"] = "not_collected"
    if threats:
        output["new_threat_count"] = threats.get("threat_count")
    destination = run_dir / "s1-ability-correlation.json"
    backup = run_dir / "s1-ability-correlation.before-process-tree.json"
    if destination.exists() and not backup.exists():
        backup.write_bytes(destination.read_bytes())
    temp = destination.with_suffix(".json.tmp")
    temp.write_text(json.dumps(output, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    temp.replace(destination)
    csv_path = run_dir / "s1-ability-correlation.csv"
    csv_backup = run_dir / "s1-ability-correlation.before-process-tree.csv"
    if (run_dir / "results" / "results.csv").is_file():
        merge_run_csv(run_dir, output)
        csv_path.unlink(missing_ok=True)
        csv_backup.unlink(missing_ok=True)
        print(f"Linked {len(output['results'])} CALDERA step(s) to S1 Explore: {destination}")
        return output
    if csv_path.exists() and not csv_backup.exists():
        csv_backup.write_bytes(csv_path.read_bytes())
    temp_csv = csv_path.with_suffix(".csv.tmp")
    with temp_csv.open("w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.writer(handle)
        writer.writerow(("link_id", "ability_id", "ability_name", "windows_host", "caldera_start_utc",
                         "caldera_end_utc", "caldera_status", "s1_explore_collection_status",
                         "s1_explore_coverage_status", "s1_agent_observation_at_collection",
                         "window_finalized", "s1_assessment", "s1_outcome", "matched_event_count",
                         "matched_descendant_event_count", "matched_indicator_count",
                         "matched_indicators", "matched_specific_indicators",
                         "matched_specific_indicator_event_ids", "indicator_techniques",
                         "technique_match", "command_evidence_status",
                         "matched_command_process_count", "matched_command_process_event_ids",
                         "best_command_similarity"))
        for row in output["results"]:
            writer.writerow((row["link_id"], row["ability_id"], row["ability_name"], row["windows_host"],
                             row["caldera_start_utc"], row["caldera_end_utc"], row["caldera_status"],
                             output["s1_explore_collection_status"],
                             output["s1_explore_coverage_status"],
                             output["s1_agent_observation_at_collection"], output["window_finalized"],
                             row["s1_assessment"], row["s1_outcome"], row["matched_event_count"],
                             row["matched_descendant_event_count"], row["matched_indicator_count"],
                             "; ".join(row["matched_indicators"]),
                             "; ".join(row["matched_specific_indicators"]),
                             "; ".join(row["matched_specific_indicator_event_ids"]),
                             "; ".join(row["indicator_techniques"]), row["technique_match"],
                             row["command_evidence_status"], row["matched_command_process_count"],
                             "; ".join(row["matched_command_process_event_ids"]),
                             row["best_command_similarity"] if row["best_command_similarity"] is not None else ""))
    temp_csv.replace(csv_path)
    print(f"Linked {len(output['results'])} CALDERA step(s) to S1 Explore: {destination}")
    return output


S1_COLUMNS = (
    "s1_explore_collection_status", "s1_explore_coverage_status",
    "s1_agent_observation_at_collection", "s1_window_finalized",
    "s1_operation_new_threat_count", "s1_assessment", "s1_outcome",
    "s1_matched_event_count", "s1_matched_indicator_count",
    "s1_specific_indicators", "s1_generic_indicators",
    "s1_indicator_techniques", "s1_technique_match", "s1_evidence_event_ids", "s1_specific_indicator_event_ids",
    "s1_command_evidence_status", "s1_matched_command_process_count",
    "s1_matched_command_process_event_ids", "s1_best_command_similarity",
)


def joined(values):
    return "; ".join(str(value) for value in values if value is not None and str(value))


def unique_ids(events):
    return joined(dict.fromkeys(event.get("event_id") for event in events
                              if isinstance(event, dict) and event.get("event_id")))


def merge_run_csv(run_dir, correlation=None):
    run_dir = Path(run_dir)
    result_dir = run_dir / "results"
    destination = result_dir / "results.csv"
    if not destination.is_file():
        return None  # S1-only runs already have s1-ability-correlation.csv.
    metadata = json.loads((run_dir / "run-metadata.json").read_text(encoding="utf-8-sig"))
    if correlation is None:
        correlation = json.loads((run_dir / "s1-ability-correlation.json").read_text(encoding="utf-8-sig"))
    if correlation.get("operation_id") != metadata.get("operation_id"):
        raise ValueError("CALDERA operation IDs differ between Wazuh and S1; refusing CSV merge")
    if str(correlation.get("windows_host", "")).casefold() != str(metadata.get("windows_host", "")).casefold():
        raise ValueError("Endpoint hosts differ between Wazuh and S1; refusing CSV merge")

    with destination.open(newline="", encoding="utf-8-sig") as handle:
        reader = csv.DictReader(handle)
        columns = reader.fieldnames or []
        if "link_id" not in columns:
            raise ValueError("Wazuh results.csv has no CALDERA link_id")
        wazuh_rows = list(reader)
    s1_rows = correlation.get("results")
    if not isinstance(s1_rows, list):
        raise ValueError("S1 correlation has no ability results")
    wazuh_ids = [row.get("link_id") for row in wazuh_rows]
    s1_ids = [row.get("link_id") for row in s1_rows]
    if (not wazuh_rows or not all(wazuh_ids) or not all(s1_ids) or
            len(set(wazuh_ids)) != len(wazuh_ids) or
            len(set(s1_ids)) != len(s1_ids) or set(wazuh_ids) != set(s1_ids)):
        raise ValueError("Wazuh and S1 ability link IDs differ; refusing CSV merge")
    for row in wazuh_rows:
        if str(row.get("host", "")).casefold() != str(metadata["windows_host"]).casefold():
            raise ValueError("Wazuh CSV contains an unexpected endpoint host")

    s1_by_link = {row["link_id"]: row for row in s1_rows}
    coverage = correlation.get("s1_explore_coverage_status")
    if not coverage:
        explore = json.loads((run_dir / "s1-explore-events.json").read_text(encoding="utf-8-sig"))
        stories = explore.get("threat_ids_scanned")
        coverage = explore.get("coverage_status") or (
            "no_known_threat_stories" if stories == [] else
            "known_threat_stories_only" if isinstance(stories, list) else "unknown")
    observation = correlation.get("s1_agent_observation_at_collection", "not_collected")
    merged = []
    for wazuh in wazuh_rows:
        s1 = s1_by_link[wazuh["link_id"]]
        row = dict(wazuh)
        row["wazuh_outcome"] = wazuh_outcome(row["outcome"])
        row.update({
            "s1_explore_collection_status": correlation.get("s1_explore_collection_status", ""),
            "s1_explore_coverage_status": coverage,
            "s1_agent_observation_at_collection": observation,
            "s1_window_finalized": correlation.get("window_finalized", ""),
            "s1_operation_new_threat_count": correlation.get("new_threat_count", ""),
            "s1_assessment": s1.get("s1_assessment", ""),
            "s1_outcome": s1_outcome(s1.get("s1_assessment")),
            "s1_matched_event_count": s1.get("matched_event_count", ""),
            "s1_matched_indicator_count": s1.get("matched_indicator_count", ""),
            "s1_specific_indicators": joined(s1.get("matched_specific_indicators") or []),
            "s1_generic_indicators": joined(s1.get("matched_generic_indicators") or []),
            "s1_indicator_techniques": joined(s1.get("indicator_techniques") or []),
            "s1_technique_match": s1.get("technique_match", ""),
            "s1_evidence_event_ids": unique_ids(s1.get("matched_events") or []),
            "s1_specific_indicator_event_ids": joined(s1.get("matched_specific_indicator_event_ids") or []),
            "s1_command_evidence_status": s1.get("command_evidence_status", ""),
            "s1_matched_command_process_count": s1.get("matched_command_process_count", ""),
            "s1_matched_command_process_event_ids": joined(s1.get("matched_command_process_event_ids") or []),
            "s1_best_command_similarity": (s1.get("best_command_similarity")
                                           if s1.get("best_command_similarity") is not None else ""),
        })
        merged.append(row)

    temporary = destination.with_suffix(".csv.tmp")
    try:
        with temporary.open("w", newline="", encoding="utf-8-sig") as handle:
            writer = csv.DictWriter(handle,
                                    fieldnames=[field for field in columns if field not in S1_COLUMNS and field != "wazuh_outcome"]
                                               + ["wazuh_outcome", "s1_outcome"]
                                               + [field for field in S1_COLUMNS if field != "s1_outcome"],
                                    extrasaction="ignore")
            writer.writeheader()
            writer.writerows(merged)
        os.replace(temporary, destination)
    finally:
        temporary.unlink(missing_ok=True)
    print(f"Combined Wazuh and S1 evidence for {len(merged)} abilities: {destination}")
    return destination


def mark_s1_not_collected(run_dir, reason):
    """Keep S1 columns explicit when a combined run could not contact S1."""
    run_dir = Path(run_dir)
    destination = run_dir / "results" / "results.csv"
    if not destination.is_file():
        return None
    with destination.open(newline="", encoding="utf-8-sig") as handle:
        links = [row.get("link_id") for row in csv.DictReader(handle)]
    metadata = json.loads((run_dir / "run-metadata.json").read_text(encoding="utf-8-sig"))
    placeholder = {
        "operation_id": metadata["operation_id"],
        "windows_host": metadata["windows_host"],
        "s1_explore_collection_status": reason,
        "s1_explore_coverage_status": "not_collected",
        "s1_agent_observation_at_collection": "not_collected",
        "results": [{"link_id": link, "s1_assessment": "not_collected",
                     "command_evidence_status": "not_collected"} for link in links],
    }
    return merge_run_csv(run_dir, placeholder)


def merge_main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=Path, required=True)
    args = parser.parse_args()
    try:
        if merge_run_csv(args.run) is None:
            parser.error("Run has no Wazuh results/results.csv")
    except (OSError, KeyError, ValueError, TypeError, json.JSONDecodeError) as error:
        parser.exit(1, f"ERROR: {error}\n")

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", required=True, type=Path, help="Run folder with CALDERA report and S1 Explore export")
    args = parser.parse_args()
    try:
        write_results(args.run)
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(1, f"ERROR: {error}\n")


if __name__ == "__main__":
    main()
