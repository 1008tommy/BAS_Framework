"""Add SentinelOne evidence columns to a Wazuh run's results/results.csv.

The join uses CALDERA link IDs, never time proximity. Later merges refresh the
S1 columns in place without duplicating them.
"""

import argparse
import csv
import json
import os
from pathlib import Path


S1_COLUMNS = (
    "s1_explore_collection_status", "s1_explore_coverage_status",
    "s1_agent_observation_at_collection", "s1_window_finalized",
    "s1_operation_new_threat_count", "s1_assessment",
    "s1_matched_event_count", "s1_matched_indicator_count",
    "s1_specific_indicators", "s1_generic_indicators",
    "s1_evidence_event_ids", "s1_specific_indicator_event_ids",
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
        row.update({
            "s1_explore_collection_status": correlation.get("s1_explore_collection_status", ""),
            "s1_explore_coverage_status": coverage,
            "s1_agent_observation_at_collection": observation,
            "s1_window_finalized": correlation.get("window_finalized", ""),
            "s1_operation_new_threat_count": correlation.get("new_threat_count", ""),
            "s1_assessment": s1.get("s1_assessment", ""),
            "s1_matched_event_count": s1.get("matched_event_count", ""),
            "s1_matched_indicator_count": s1.get("matched_indicator_count", ""),
            "s1_specific_indicators": joined(s1.get("matched_specific_indicators") or []),
            "s1_generic_indicators": joined(s1.get("matched_generic_indicators") or []),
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
                                    fieldnames=[field for field in columns if field not in S1_COLUMNS] + list(S1_COLUMNS),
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=Path, required=True)
    args = parser.parse_args()
    try:
        if merge_run_csv(args.run) is None:
            parser.error("Run has no Wazuh results/results.csv")
    except (OSError, KeyError, ValueError, TypeError, json.JSONDecodeError) as error:
        parser.exit(1, f"ERROR: {error}\n")


if __name__ == "__main__":
    main()
