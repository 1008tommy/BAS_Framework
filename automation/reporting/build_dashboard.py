"""Build a self-contained BAS dashboard from saved Wazuh and S1 runs. Python 3.11+.

Reads every <runs>/*/results/results.json (plus the sibling run-metadata.json and, when S1 was
collected, s1-ability-correlation.json) and writes:
  <out>/index.html            one self-contained page (inline CSS/JS, data embedded, no network)
  <out>/navigator-wazuh.json  an ATT&CK Navigator layer for Wazuh (enterprise-attack)
  <out>/navigator-s1.json     an ATT&CK Navigator layer for SentinelOne (steps without S1 data left out)

The same page is served live by `python bas.py serve-dashboard`, where the Launch view can start scenarios;
opened as a file it stays a static, air-gapped report and the Launch view shows the exact command.
The page is vanilla JS with no external fetches, so it opens with a double-click offline. PyYAML
(in requirements.txt) reads each scenario's ATT&CK tactics from the CALDERA adversary exports.
"""
import argparse
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

import reporting
from collection import s1_outcome, wazuh_outcome
from collection.correlate_s1 import threat_techniques

try:
    import yaml   # only the scenario tactics need it; the rest of the report builds without it
except ImportError:
    yaml = None

HERE = Path(__file__).resolve().parents[1]
EXPORTS = HERE.parent / "Scenarios" / "exports"   # CALDERA adversary exports, one YAML per scenario

NAV_SCORE = {"detected_labelled": 100, "detected_unlabelled": 75,
             "telemetry_only": 40, "missed": 0, "not_assessable": 0}
# The shared scale used for SentinelOne. S1 never scores a miss, so 0 means "not assessable" there.
COMMON_NAV_SCORE = {"specific_detection": 100, "generic_detection": 75, "telemetry_only": 40,
                    "no_detection_observed": 0, "not_assessable": 0}
# Run-level S1 collection facts shown under Evidence collection (no event content).
S1_RUN_FIELDS = ("s1_explore_collection_status", "s1_explore_coverage_status",
                 "s1_agent_observation_at_collection", "window_finalized",
                 "explore_event_count", "new_threat_count")
OUTCOME_ORDER = ["detected_labelled", "detected_unlabelled",
                 "telemetry_only", "missed", "not_assessable"]
TACTIC_ORDER = ["reconnaissance", "resource-development", "initial-access", "execution",
                "persistence", "privilege-escalation", "defense-evasion", "credential-access",
                "discovery", "lateral-movement", "collection", "command-and-control",
                "exfiltration", "impact"]


def norm_tactic(value):
    return (value or "").strip().lower().replace(" ", "-").replace("_", "-")


def time_value(text):
    if not text:
        return None
    try:
        return datetime.fromisoformat(str(text).replace("Z", "+00:00")).astimezone(timezone.utc)
    except ValueError:
        return None


def time_to_alert_seconds(row):
    best = None
    for ev in row.get("evidence", []):
        alert_t, event_t = time_value(ev.get("alert_time_utc")), time_value(ev.get("event_time_utc"))
        if alert_t and event_t:
            delta = (alert_t - event_t).total_seconds()
            best = delta if best is None else min(best, delta)
    return best


def saved_cleanup(run_dir, meta):
    """Read explicit cleanup links only. An ability ID or name can also belong to a scored step."""
    known = {str(i): None for i in (meta.get("cleanup_link_ids") or []) if i}
    try:
        links = json.loads((run_dir / "caldera-links.json").read_text(encoding="utf-8-sig"))
    except (ValueError, OSError):
        links = None
    for link in links if isinstance(links, list) else []:
        if not isinstance(link, dict) or not link.get("id"):
            continue
        lid = str(link["id"])
        if link.get("cleanup") not in (True, 1, "1", "true") and lid not in known:
            continue
        ability = link.get("ability")
        name = ability.get("name") if isinstance(ability, dict) else None
        status = link.get("status")
        known[lid] = {"name": name, "status": str(status) if status is not None else None}
    return {"recorded": isinstance(links, list) or isinstance(meta.get("cleanup_link_ids"), list),
            "steps": [{"id": lid, **(value or {"name": None, "status": None})}
                      for lid, value in known.items()]}


def load_s1_threats(run_dir, linked_ids=(), explore_events=0, agent=None):
    """Say whether S1 had a threat for this run, and list the threats that matter to it.

    status is one of:
      new      S1 created a threat inside the run window
      earlier  no new threat, but the run's S1 evidence belongs to a threat from before the window
      later    the same, but that threat was created after the window closed
      none     no new threat, and no older threat gained evidence in the window
      unknown  the saved files cannot support any of these
    linked_ids are threats tied to a step; explore_events is the run's Explore record count;
    agent is what the collector saw when it looked for the endpoint's S1 agent.
    techniques is what S1 names anywhere on the threat, or None when its full record was not saved.
    It describes the threat and never scores a step.
    Only name, classification, confidence, techniques and times are read, never event content."""
    try:
        new = json.loads((run_dir / "s1-threats.json").read_text(encoding="utf-8-sig"))
        known = json.loads((run_dir / "s1-threat-events.json").read_text(encoding="utf-8-sig"))
        records, summaries = new["threats"], known["threats_scanned"]
        start, end = time_value(new.get("window_start")), time_value(new.get("window_end"))
        threats = {str(item["id"]): {
            "id": str(item["id"]), "name": item.get("name"), "created_at": item.get("created_at"),
            "classification": item.get("classification"), "confidence": item.get("confidence"),
            "event_count": item.get("in_window_event_count") or 0, "techniques": None} for item in summaries}
        for record in records:
            info, threat_id = record.get("threatInfo") or {}, str(record["id"])
            threats[threat_id] = {
                "id": threat_id, "name": info.get("threatName"), "created_at": info.get("createdAt"),
                "classification": info.get("classification"), "confidence": info.get("confidenceLevel"),
                "event_count": threats.get(threat_id, {}).get("event_count", 0), "techniques": None}
        for record in [*records, *new.get("threats_outside_window", [])]:
            if str(record["id"]) in threats:
                threats[str(record["id"])]["techniques"] = sorted(set().union(*threat_techniques(record).values()))
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return {"status": "unknown", "threats": []}
    new_ids, linked = {str(record["id"]) for record in records}, set(linked_ids)
    for threat in threats.values():
        created = time_value(threat["created_at"])
        threat["timing"] = ("new" if threat["id"] in new_ids else
                            "unknown" if not (created and start and end) else
                            "earlier" if created < start else "later" if created > end else "new")
    # An older threat on the same endpoint matters only if this run added evidence to it.
    relevant = sorted((t for t in threats.values()
                       if t["timing"] == "new" or t["event_count"] or t["id"] in linked),
                      key=lambda t: str(t["created_at"] or ""))
    timings = {threat["timing"] for threat in relevant}
    status = next((name for name in ("new", "earlier", "later") if name in timings), None)
    if status is None:
        # "No threat" needs an S1 agent, a finished window and a complete read, or it would be a guess.
        complete = (known.get("collection_status") == "success" and new.get("window_finalized") is not False
                    and agent in ("found", "multiple_matches"))
        status = "none" if complete and not relevant and not explore_events else "unknown"
    return {"status": status, "threats": relevant}


def load_runs(runs_dir):
    runs = []
    for results_file in sorted(Path(runs_dir).glob("*/results/results.json")):
        run_dir = results_file.parent.parent
        try:
            result = json.loads(results_file.read_text(encoding="utf-8-sig"))
            rows = result.get("results") if isinstance(result, dict) else None
            if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
                raise ValueError("Expected a results array of objects")
        except (OSError, ValueError, RecursionError) as error:
            print(f"Skipping {results_file}: {error}", file=sys.stderr)
            continue
        meta, identity = reporting.saved_identity(run_dir)
        s1_by_link, s1_summary = {}, None
        try:
            s1 = json.loads((run_dir / "s1-ability-correlation.json").read_text(encoding="utf-8-sig"))
            s1_rows = s1.get("results", []) if isinstance(s1, dict) else []
            link_ids = {str(row.get("link_id")) for row in rows}
            s1_ids = {str(row.get("link_id")) for row in s1_rows}
            if (not isinstance(s1, dict) or not isinstance(s1_rows, list)
                    or not all(isinstance(row, dict) for row in s1_rows)
                    or len(link_ids) != len(rows) or len(s1_ids) != len(s1_rows)
                    or link_ids != s1_ids
                    or s1.get("operation_id") != meta.get("operation_id")
                    or str(s1.get("windows_host", "")).casefold() != str(meta.get("windows_host", "")).casefold()):
                raise ValueError("S1 and Wazuh run identities or ability links differ")
            s1_by_link = {str(row["link_id"]): row for row in s1_rows}
            s1_summary = {key: s1.get(key) for key in S1_RUN_FIELDS}
            linked = {str(event["s1_threat_id"]) for row in s1_rows for event in row.get("matched_events") or []
                      if isinstance(event, dict) and event.get("s1_threat_id")}
            s1_summary["threat"] = load_s1_threats(run_dir, linked, s1.get("explore_event_count") or 0,
                                                   s1.get("s1_agent_observation_at_collection"))
        except FileNotFoundError:
            pass
        except (OSError, ValueError, TypeError, KeyError) as error:
            print(f"Ignoring S1 comparison in {run_dir}: {error}", file=sys.stderr)
        runs.append({"run_id": run_dir.name, "profile": identity, "result": result, "meta": meta,
                     "cleanup": saved_cleanup(run_dir, meta), "s1_by_link": s1_by_link,
                     "s1_summary": s1_summary})
    return runs


def load_tactics(exports_dir):
    """Map each adversary ID to its ATT&CK tactics, read from the CALDERA adversary exports.

    Tactics follow the step order in atomic_ordering, and a tactic used by several steps appears
    once, so Thief-Lab gives ["collection", "exfiltration"]."""
    if yaml is None:
        print("PyYAML is not installed, so the scenario cards show no tactics: "
              "python -m pip install -r requirements.txt", file=sys.stderr)
        return {}
    tactics = {}
    for path in sorted(Path(exports_dir).glob("*.yaml")):
        try:
            export = yaml.safe_load(path.read_text(encoding="utf-8-sig"))
            abilities = export["abilities"]
            steps = [norm_tactic(abilities[ability_id]["tactic"]) for ability_id in export["atomic_ordering"]]
            tactics[export["id"]] = list(dict.fromkeys(t for t in steps if t))
        except (OSError, yaml.YAMLError, KeyError, TypeError) as error:
            print(f"Skipping {path.name}: {error!r}", file=sys.stderr)
    return tactics


def card_folders(scenarios_dir):
    """The cards shared in git, then the ones added on this laptop through Upload (gitignored)."""
    scenarios_dir = Path(scenarios_dir)
    return scenarios_dir, scenarios_dir.parent / "local" / "scenarios"


def load_scenarios(scenarios_dir, exports_dir=EXPORTS):
    tactics = load_tactics(exports_dir)
    specs, taken = [], set()
    shared, local = card_folders(scenarios_dir)
    for path in [*sorted(shared.glob("*.json")), *sorted(local.glob("*.json"))]:
        try:
            spec = json.loads(path.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError):
            continue
        is_local = path.parent == local
        keys = {("name", spec.get("scenario")), ("adversary", spec.get("adversary_id"))}
        if is_local and keys & taken:
            continue   # the same scenario has since arrived through git; that card wins
        taken |= keys
        specs.append({"scenario": spec.get("scenario"), "name": spec.get("name"),
                      "adversary_id": spec.get("adversary_id"),
                      "tactics": tactics.get(spec.get("adversary_id")) or spec.get("tactics") or [],
                      "local": is_local,
                      "evaluation_objective": spec.get("evaluation_objective"),
                      "expected_techniques": spec.get("expected_techniques", []),
                      "target_host": spec.get("target_host"),
                      "target_group": spec.get("target_group"),
                      "chain_steps": spec.get("chain_steps", []),
                      "launch_note": spec.get("launch_note"),
                      "file": f"{'local/' if is_local else ''}scenarios/{path.name}"})
    return specs


def comparison_metadata(run, scenarios):
    """Identify known scenarios and order executions by event time, not collection time."""
    result, meta = run["result"], run["meta"]
    steps = result.get("results", [])
    operation = (steps[0].get("operation_name") if steps else None) or ""
    name = meta.get("scenario") or operation
    key = next((sp["scenario"] for sp in scenarios if name in (sp["scenario"], sp.get("name"))
                or re.fullmatch(re.escape(sp["scenario"]) + r"-\d{8}T\d{6}Z", name)), None)
    times = [t for row in steps if (t := time_value(row.get("run_utc")))]
    start = min(times) if times else time_value(meta.get("window_start") or
                                              (result.get("collection_window") or {}).get("start"))
    hosts = {str(row["host"]).strip().lower() for row in steps if row.get("host")}
    if meta.get("windows_host"):
        hosts.add(str(meta["windows_host"]).strip().lower())
    return {"compare_scenario": key, "execution_time": start.isoformat() if start else None,
            "operation_id": meta.get("operation_id"), "hosts": sorted(hosts),
            "partial_archive": bool(meta.get("archive_incomplete_tail_files"))}


def latest_runs(runs):
    """Use the newest collection of each operation and host for dashboard scoring.

    Older folders remain on disk. Runs without a reliable operation/host identity
    stay separate rather than risking the loss of a distinct execution.
    """
    selected = {}
    for run in runs:
        meta = run.get("meta") or {}
        operation = str(meta.get("operation_id") or "").strip()
        hosts = {str(row.get("host")).strip().casefold()
                 for row in (run.get("result") or {}).get("results", []) if row.get("host")}
        host = str(meta.get("windows_host") or "").strip().casefold()
        if not host and len(hosts) == 1:
            host = next(iter(hosts))
        identity = (operation, host) if operation and host else ("run", run["run_id"])
        previous = selected.get(identity)
        if previous is None:
            selected[identity] = run
            continue
        def collection_order(item):
            collected = time_value((item.get("meta") or {}).get("collected_at"))
            return (collected or datetime.min.replace(tzinfo=timezone.utc), item["run_id"])
        if collection_order(run) > collection_order(previous):
            selected[identity] = run
    return sorted(selected.values(), key=lambda run: run["run_id"])


def build_data(runs, scenarios, *, runs_dir=None):
    runs = latest_runs(runs)
    rows, run_summaries = [], []
    for run in runs:
        result, meta = run["result"], run["meta"]
        first = result.get("results", [{}])
        operation = first[0].get("operation_name") if first else None
        scenario = meta.get("scenario") or operation or run["run_id"]
        cleanup = run.get("cleanup", {"recorded": False, "steps": []})
        cleanup_ids = {step["id"] for step in cleanup["steps"]}
        for row in result.get("results", []):
            if str(row.get("link_id")) in cleanup_ids:
                continue
            flat = dict(row)
            # Preserve original evidence, but do not reuse an old prevention inference.
            if flat.get("outcome") == "prevented":
                flat["legacy_outcome"] = "prevented"
                flat["outcome"] = "not_assessable"
                flat["notes"] = list(flat.get("notes", [])) + [
                    "Legacy prevention inference withdrawn; reprocess evidence for detection outcomes."
                ]
            flat["wazuh_outcome"] = wazuh_outcome(flat.get("outcome") or "not_assessable")
            s1_row = run.get("s1_by_link", {}).get(str(row.get("link_id")))
            flat["s1_assessment"] = (s1_row.get("s1_assessment") or "not_assessable") if s1_row else "not_collected"
            flat["s1_outcome"] = s1_outcome(flat["s1_assessment"])
            flat["s1_specific_indicators"] = (s1_row.get("matched_specific_indicators") or []) if s1_row else []
            flat["s1_generic_indicators"] = (s1_row.get("matched_generic_indicators") or []) if s1_row else []
            flat["s1_indicator_techniques"] = (s1_row.get("indicator_techniques") or []) if s1_row else []
            flat["s1_technique_match"] = (s1_row.get("technique_match") or "none") if s1_row else ""
            s1_events = [event for event in (s1_row.get("matched_events") or [])
                         if isinstance(event, dict)] if s1_row else []
            flat["s1_evidence_event_ids"] = [event["event_id"] for event in s1_events if event.get("event_id")]
            flat["s1_threat_ids"] = sorted({str(event["s1_threat_id"]) for event in s1_events
                                            if event.get("s1_threat_id")})
            flat["s1_command_evidence"] = s1_row.get("command_evidence_status") if s1_row else None
            flat["run_id"] = run["run_id"]
            flat["scenario"] = scenario
            flat["tactic_norm"] = norm_tactic(row.get("tactic"))
            flat["time_to_alert_s"] = time_to_alert_seconds(row)
            rows.append(flat)
        window = result.get("collection_window", {})
        run_summaries.append({
            "run_id": run["run_id"], "scenario": scenario, "profile": run.get("profile", {}),
            **comparison_metadata(run, scenarios),
            "cleanup": cleanup,
            "window_start": window.get("start") or meta.get("window_start"),
            "window_end": window.get("end") or meta.get("window_end"),
            "agent_watermark": meta.get("agent_watermark"),
            "archive_watermark": meta.get("archive_watermark"),
            "collection_stop_reason": meta.get("collection_stop_reason"),
            "collection_complete": meta.get("collection_complete"),
            "queue_alert_rule_ids": meta.get("queue_alert_rule_ids", []),
            "archive_collection_status": result.get("archive_collection_status") or meta.get("archive_collection_status"),
            "harness_rule_ids": result.get("harness_rule_ids", []),
            "s1": run.get("s1_summary"),   # None when S1 was not collected for this run
        })
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "control": "Wazuh and SentinelOne",
        "report_files": reporting.catalog(runs_dir, runs) if runs_dir is not None else [],
        "report_paths": reporting.FILES,
        "rows": rows, "runs": run_summaries, "scenarios": scenarios,
        "outcome_order": OUTCOME_ORDER, "tactic_order": TACTIC_ORDER,
    }


def navigator_layer(rows):
    best = {}
    for row in rows:
        tech = row.get("technique_id")
        if not tech:
            continue
        score = NAV_SCORE.get(row.get("outcome"), 0)
        if tech not in best or score > best[tech]["score"]:
            best[tech] = {"score": score, "rules": row.get("rule_ids", ""), "outcome": row.get("outcome")}
    techniques = [{"techniqueID": tech, "score": info["score"], "enabled": True,
                   "comment": f'{info["outcome"]}; rules: {info["rules"] or "none"}'}
                  for tech, info in sorted(best.items())]
    return {"name": "Wazuh BAS coverage", "domain": "enterprise-attack",
            "versions": {"layer": "4.5", "navigator": "4.9.1", "attack": "15"},
            "description": "Outcome per tested technique. 100 labelled, 75 unlabelled, 40 telemetry only, 0 missed.",
            "gradient": {"colors": ["#d03b3b", "#f0efec", "#2a78d6"], "minValue": 0, "maxValue": 100},
            "techniques": techniques}


def s1_navigator_layer(rows):
    """S1 layer on the shared scale. Steps without S1 data are left out rather than shown as gaps."""
    best = {}
    for row in rows:
        tech = row.get("technique_id")
        if not tech or row.get("s1_assessment") == "not_collected":
            continue
        outcome = row.get("s1_outcome") or "not_assessable"
        score = COMMON_NAV_SCORE.get(outcome, 0)
        if tech not in best or score > best[tech]["score"]:
            best[tech] = {"score": score, "outcome": outcome,
                          "indicators": ", ".join(row.get("s1_specific_indicators") or [])}
    techniques = [{"techniqueID": tech, "score": info["score"], "enabled": True,
                   "comment": f'{info["outcome"]}; S1 indicators: {info["indicators"] or "none"}'}
                  for tech, info in sorted(best.items())]
    return {"name": "SentinelOne BAS coverage", "domain": "enterprise-attack",
            "versions": {"layer": "4.5", "navigator": "4.9.1", "attack": "15"},
            "description": "S1 evidence per tested technique. 100 specific, 75 generic (linked indicator), "
                           "40 telemetry only, 0 not assessable. No S1 match is not scored as a miss.",
            # Grey to blue only: a low S1 score means "not assessable", so no red "missed" end.
            "gradient": {"colors": ["#f0efec", "#86b6ef", "#2a78d6"], "minValue": 0, "maxValue": 100},
            "techniques": techniques}


def _offline_row(row):
    """Leave raw command lines, process output and archive records in the local run files."""
    view = {key: value for key, value in row.items() if key not in {"step_output", "archive_evidence"}}
    view["archive_count"] = len(row.get("archive_evidence") or [])
    view["evidence"] = [{key: value for key, value in ev.items() if key != "command_line"}
                        for ev in row.get("evidence", [])]
    return view


def render_html(data, served=False):
    payload = dict(data, served=served)
    if not served:
        payload["rows"] = [_offline_row(row) for row in data["rows"]]
    # Escape "<" so evidence text such as "</script>" from an endpoint cannot end the script block.
    return reporting.embed(HTML_TEMPLATE).replace("/*__DATA__*/null", json.dumps(payload).replace("<", "\\u003c"))


def main():
    if sys.version_info < (3, 11):
        raise SystemExit("Python 3.11+ required.")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=Path, default=Path("runs"))
    parser.add_argument("--scenarios", type=Path, default=HERE / "scenarios")
    parser.add_argument("--out", type=Path, default=Path("dashboard"))
    parser.add_argument("--watch-reports", nargs="?", const=8788, type=int, metavar="PORT",
                        help="View saved reports on localhost with automatic updates, without writing any files.")
    args = parser.parse_args()
    if args.watch_reports is not None:
        def preview():
            data = build_data(load_runs(args.runs), load_scenarios(args.scenarios), runs_dir=args.runs)
            data["live_reports"] = True
            return render_html(data)

        with reporting.preview_server(args.runs, preview, args.watch_reports) as server:
            print(f"Read-only dashboard at http://127.0.0.1:{server.server_port}/#reports", flush=True)
            try:
                server.serve_forever()
            except KeyboardInterrupt:
                pass
        return
    runs = load_runs(args.runs)
    scenarios = load_scenarios(args.scenarios)
    data = build_data(runs, scenarios, runs_dir=args.runs)
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "index.html").write_text(render_html(data), encoding="utf-8")
    (args.out / "navigator-wazuh.json").write_text(json.dumps(navigator_layer(data["rows"]), indent=2), encoding="utf-8")
    (args.out / "navigator-s1.json").write_text(json.dumps(s1_navigator_layer(data["rows"]), indent=2), encoding="utf-8")
    print(f"Dashboard: {(args.out / 'index.html').resolve()}")
    print(f"Runs: {len(data['runs'])} latest executions from {len(runs)} collections  "
          f"Scored rows: {len(data['rows'])}  Scenarios: {len(scenarios)}")


HTML_TEMPLATE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Security Control Validation</title>
<style>
:root{
  color-scheme:light;
  --page:#ffffff; --side:#fdf2f8; --side-line:#f3e1ea; --wash:#fce7f3;
  --sunken:#faf8f9; --line:#ece7ea; --line2:#f3f0f2;
  --ink:#1f2937; --ink2:#4b5563; --muted:#6b7280;
  --accent:#c0267f; --accent-hover:#a51f6c; --accent-ink:#9d174d;
  /* Outcome colours, chosen for colour-blind readers: blue means Wazuh raised an alert (darker is
     stronger), amber a log but no alert, red missed, grey not assessable. Red against green, the
     pair red-green colour blindness merges, is gone. Every pair of the remaining five stays apart under
     protan, deutan and tritan simulation (dataviz check, all pairs, worst dE 9.1, target 8) and
     under normal vision (worst dE 17.6, floor 15). Each outcome also has its own glyph and a text
     label, so colour is never the only cue. Pink is chrome only and never marks data. */
  --detected_labelled:#2a78d6; --detected_unlabelled:#86b6ef;
  --telemetry_only:#eda100; --missed:#d03b3b; --not_assessable:#898781;
}
*{box-sizing:border-box}
html,body{margin:0}
body{background:var(--page);color:var(--ink);font:14px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;-webkit-font-smoothing:antialiased}
button,select,input{font:inherit}
.app{display:grid;grid-template-columns:232px minmax(0,1fr);min-height:100vh}

/* sidebar */
.side{background:var(--side);border-right:1px solid var(--side-line);padding:0 0 18px;display:flex;flex-direction:column;position:sticky;top:0;height:100vh}
.brand{padding:24px 22px 20px;border-bottom:1px solid var(--side-line)}
.bname{font-weight:650;font-size:16px;line-height:1.25;letter-spacing:-.015em;color:var(--ink)}
.ctx{margin:0;padding:16px 22px;border-bottom:1px solid var(--side-line);display:grid;grid-template-columns:max-content minmax(0,1fr);gap:6px 14px;font-size:12.5px}
.ctx dt{color:var(--muted)}
.ctx dd{margin:0;color:var(--ink);font-weight:500;overflow-wrap:anywhere}
.nav{display:flex;flex-direction:column;gap:2px;padding:16px 12px 0}
.nav a{position:relative;display:flex;align-items:center;gap:10px;padding:8px 10px;border-radius:7px;color:var(--ink2);text-decoration:none;font-weight:500}
.nav a svg{flex:none;color:var(--muted)}
.nav a:hover{background:var(--wash)}
.nav a.on{background:var(--wash);color:var(--accent-ink)}
.nav a.on svg{color:var(--accent)}
.nav a.on::before{content:"";position:absolute;left:-12px;top:7px;bottom:7px;width:3px;border-radius:0 3px 3px 0;background:var(--accent)}
.live{width:7px;height:7px;border-radius:50%;background:var(--accent);margin-left:auto}
.side-foot{margin-top:auto;padding:14px 22px 0;border-top:1px solid var(--side-line);font-size:12px;color:var(--muted);display:flex;flex-direction:column;gap:3px}
.side-foot b{font-weight:600;color:var(--ink2)}

/* page */
.main{padding:28px 36px 64px;min-width:0}
/* content fills the window; only running text is held to a readable line length */
.inner p{max-width:90ch}
.view{display:none}
.view.on{display:block}
.phead{display:flex;align-items:flex-end;justify-content:space-between;gap:16px;flex-wrap:wrap;margin-bottom:16px}
h1{font-size:21px;line-height:1.25;margin:0;font-weight:600;letter-spacing:-.015em}
.sub{margin:4px 0 0;color:var(--muted);font-size:13px}
.actions{display:flex;flex-wrap:wrap;gap:8px}
.filters{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:18px}
select,input{font-size:13px;color:var(--ink2);background:#fff;border:1px solid var(--line);border-radius:7px;padding:7px 10px}
input[type=search]{min-width:250px}
#fTechnique{max-width:min(100%,360px)}
.howto{margin:-6px 0 18px;font-size:12.5px;color:var(--ink2)}
.howto summary{cursor:pointer;width:max-content;color:var(--accent-ink);font-weight:500}
.howto dl{display:grid;grid-template-columns:max-content minmax(0,90ch);gap:7px 18px;margin:10px 0 0}
.howto dt{display:flex;align-items:center;gap:8px;font-weight:600}
.howto dd{margin:0}
select:focus-visible,input:focus-visible,button:focus-visible,a:focus-visible,.seg:focus-visible,tr.row:focus-visible{outline:2px solid var(--accent);outline-offset:1px}
.btn{font-size:13px;font-weight:500;border-radius:7px;padding:7px 14px;cursor:pointer;border:1px solid var(--line);background:#fff;color:var(--ink2)}
.btn:hover{border-color:#d8cfd4;color:var(--ink)}
.btn.pri{background:var(--accent);border-color:var(--accent);color:#fff}
.btn.pri:hover{background:var(--accent-hover);border-color:var(--accent-hover)}
.btn:disabled{opacity:.45;cursor:not-allowed}
.panel{border:1px solid var(--line);border-radius:10px;background:#fff;padding:16px 18px;margin-bottom:18px}
.panel.flush{padding:0}
.ph{display:flex;align-items:baseline;justify-content:space-between;gap:12px;margin-bottom:12px}
.panel.flush .ph{padding:16px 18px 4px;margin:0}
h2{font-size:14px;font-weight:600;margin:0}
.hint,.small,.muted{font-size:12px;color:var(--muted)}
.strong{font-weight:600}
.badge{display:inline-flex;flex:none}
.badge svg{display:block}
.chip{display:inline-flex;align-items:center;gap:7px;white-space:nowrap}
.ico{display:inline-flex;flex:none}

/* stat tiles */
.kpis{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:1px;background:var(--line2);border:1px solid var(--line);border-radius:10px;overflow:hidden;margin-bottom:18px}
.kpi{background:#fff;padding:14px 16px 13px}
.kpi .l{font-size:12px;color:var(--muted)}
.kpi .n{font-size:24px;font-weight:600;letter-spacing:-.02em;line-height:1.25;margin-top:4px}
.kpi .n small{font-size:13px;color:var(--muted);font-weight:500;letter-spacing:0}
.kpi .s{font-size:12px;color:var(--ink2);margin-top:3px}
/* the two controls stacked so the same measure lines up: one row of tiles and one bar each */
.klabel{margin:0 0 6px;font-size:12.5px;font-weight:600;color:var(--ink2)}
#kpis{margin-bottom:14px}
.threats{margin:0 0 8px;font-size:12.5px;color:var(--ink2)}
.threats:empty{display:none}
.threat{display:flex;align-items:center;flex-wrap:wrap;gap:4px 8px}
.threat+.threat{margin-top:4px}
.srow{display:grid;grid-template-columns:96px minmax(0,1fr);gap:12px;align-items:center}
.srow+.srow{margin-top:8px}
.slabel{font-size:13px;font-weight:600;color:var(--ink2)}
.tbar{display:grid;grid-template-columns:40px minmax(0,1fr);gap:6px;align-items:center;font-size:11px;color:var(--muted);margin-top:4px}
.tcard .tname{margin-left:0}
.tctl{display:flex;align-items:flex-start;gap:6px;font-size:11.5px;color:var(--muted);margin-top:5px;line-height:1.35}
.tctl .badge{margin-top:1px}
.fhead{font-size:13px;font-weight:600;margin:0 0 10px;color:var(--ink2)}

/* segmented bars: 2px surface gaps, labels only where they fit */
.split{display:flex;gap:2px;height:28px}
.thin{display:flex;gap:2px;height:8px}
.seg{flex:1 1 0;min-width:4px;border-radius:4px;cursor:default}
.split .seg{display:flex;align-items:center;gap:6px;padding:0 8px;font-size:12px;font-weight:600;color:#fff;white-space:nowrap}
.split .seg.dark{color:#0b0b0b}
.seg.none{background:var(--line2)}
.legend{display:flex;flex-wrap:wrap;gap:10px 22px;margin-top:14px;font-size:13px;color:var(--ink2)}
.legend .li{display:inline-flex;align-items:center;gap:8px}

/* tactic matrix */
.matrix{display:flex;gap:10px;overflow-x:auto;padding-bottom:6px;align-items:flex-start}
.tcol{flex:1 0 212px;border:1px solid var(--line);border-radius:9px;overflow:hidden;background:#fff}
.tcol .th{padding:11px 12px 12px}
.tcol .tt{font-size:12.5px;font-weight:600}
.tcol .ts{font-size:11.5px;color:var(--muted);margin:1px 0 8px}
.untested{margin:10px 0 0;font-size:12px;color:var(--muted)}
.untested:empty{display:none}
/* few tactics means wide columns, so their technique cards sit side by side */
.tcards{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr))}
.tcard{display:flex;flex-direction:column;width:100%;text-align:left;background:#fff;border:0;border-top:1px solid var(--line2);padding:9px 12px 10px;cursor:pointer;color:inherit}
.tcard:hover{background:var(--sunken)}
.tid{display:flex;align-items:center;gap:7px;font-weight:600;font-size:12.5px}
.tid .more{display:inline-flex;gap:3px;margin-left:auto}
.tname{font-size:12px;color:var(--ink2);margin:2px 0 0 23px;line-height:1.35}
.tmeta{font-size:11.5px;color:var(--muted);margin:4px 0 0 23px;line-height:1.35}

.compare-filters label{display:grid;gap:4px;color:var(--ink2);font-weight:500;max-width:100%}
.compare-filters select{max-width:100%}
#cmpPanel th{cursor:auto}
#cmpPanel .small{display:block}
#cmpNotice{color:var(--ink2)}

/* steps table */
.tablewrap{overflow-x:auto}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{text-align:left;padding:10px 14px;border-top:1px solid var(--line2);vertical-align:top}
thead th{border-top:0;font-size:12px;font-weight:500;color:var(--muted);white-space:nowrap;cursor:pointer;user-select:none;padding-top:12px}
thead th:hover{color:var(--ink)}
th .arr{color:var(--accent-ink)}
tr.row{cursor:pointer}
tr.row:hover,tr.row.open{background:var(--sunken)}
tr.det td{background:var(--sunken);border-top:0;padding:4px 14px 16px}
td.empty{color:var(--muted);text-align:center;padding:22px}
td.time{white-space:nowrap}
td.time,td.num{font-variant-numeric:tabular-nums;color:var(--ink2)}
.rule-cell{min-width:220px;max-width:320px;overflow-wrap:anywhere}
.rule-cell .rule-entry+.rule-entry{margin-top:8px}
.rule-cell .small{display:block;line-height:1.35}
.facts{display:grid;grid-template-columns:max-content 1fr;gap:3px 14px;margin:0 0 10px;font-size:12.5px}
.facts dt{color:var(--muted)}
.facts dd{margin:0;color:var(--ink2)}
.evid{white-space:pre-wrap;overflow-wrap:anywhere;font-family:ui-monospace,"Cascadia Mono",Consolas,monospace;font-size:12px;color:var(--ink2);margin:0;background:#fff;border:1px solid var(--line2);border-radius:7px;padding:10px 12px}

/* gaps and evidence collection */
.two{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:18px;align-items:start}
.two .panel{margin-bottom:0}
.item{padding:11px 0;border-top:1px solid var(--line2)}
.item:first-child{border-top:0;padding-top:0}
.itop{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.itext{margin:5px 0 0;font-size:12.5px;color:var(--ink2)}
.item .facts{margin:9px 0 6px}
.health-details{margin-top:10px;font-size:12.5px;color:var(--ink2)}
.health-details summary{cursor:pointer}
.health-details .facts{margin:10px 0 6px}

/* run view */
.crow{display:grid;grid-template-columns:18px 130px minmax(0,1fr);gap:10px;align-items:start;padding:9px 0;border-top:1px solid var(--line2);font-size:13px}
.crow:first-child{border-top:0;padding-top:2px}
.crow .ico{margin-top:2px}
.crow .cname{font-weight:500}
.crow .cdetail{color:var(--ink2);overflow-wrap:anywhere}
.scn{display:grid;grid-template-columns:repeat(auto-fill,minmax(264px,1fr));gap:12px}
.scard{border:1px solid var(--line);border-radius:9px;padding:14px 15px;display:flex;flex-direction:column;gap:9px}
.scard.apt29{grid-column:1/-1}
.apt29 summary{cursor:pointer;font-size:14px;font-weight:600}
.apt29 summary .small{font-weight:400;margin-left:8px}
.scard.apt29:not([open]){display:block}
.apt-stages{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:8px}
.apt-stage{display:flex;align-items:flex-start;gap:9px;padding:10px;border:1px solid var(--line);border-radius:7px;cursor:pointer}
.apt-stage input{margin-top:3px;accent-color:var(--accent)}
.apt-stage>div{min-width:0;flex:1}
.apt-stage strong{display:block;font-size:13px}
.apt-stage small{display:block;color:var(--muted);line-height:1.45}
.apt-stage .thin{width:100%;margin:5px 0 2px}
.scard h3{margin:0;font-size:14px;font-weight:600}
.tags{display:flex;flex-wrap:wrap;gap:5px}
.tag{font-size:12px;font-weight:500;color:var(--ink2);background:var(--line2);border-radius:5px;padding:2px 8px}
.pills{display:flex;flex-wrap:wrap;gap:5px}
.pill{font-family:ui-monospace,"Cascadia Mono",Consolas,monospace;font-size:11.5px;color:var(--ink2);border:1px solid var(--line);border-radius:5px;padding:0 6px}
.last{display:flex;flex-direction:column;gap:6px}
.scard .act{margin-top:auto;padding-top:2px}
.scard .act details{margin-top:8px}
.scard .act summary{cursor:pointer;font-size:12px;color:var(--ink2)}
.scard .act details .btn{margin-top:8px}
.drop{display:block;border:1.5px dashed #d8cfd4;border-radius:9px;padding:20px;text-align:center;color:var(--ink2);cursor:pointer}
.drop:hover,.drop.over{border-color:var(--accent);background:var(--sunken)}
.drop:focus-within{outline:2px solid var(--accent);outline-offset:1px}
.drop b{font-weight:600;color:var(--accent-ink)}
.drop input{position:absolute;width:1px;height:1px;opacity:0;pointer-events:none}
.drop+.small{margin:8px 0 0}
.upline{display:flex;align-items:flex-start;gap:8px;margin:8px 0 0;font-size:13px;color:var(--ink2);overflow-wrap:anywhere}
.upline:empty{display:none}
.upline .ico{margin-top:2px}
#upPreview{margin-top:16px}
#upPreview:empty{display:none}
#upPreview h3{margin:0;font-size:14px;font-weight:600}
#upPreview th{cursor:auto}
#upPreview .tablewrap{margin:12px 0}
#upPreview td:last-child{white-space:nowrap}
#upPreview .actions{margin-top:10px}
#upPreview summary{cursor:pointer;color:var(--accent-ink);width:max-content}
#upPreview .evid{margin:4px 0 8px;max-height:260px;overflow:auto}
.jobstate{display:inline-flex;align-items:center;gap:7px;font-size:13px;color:var(--ink2)}
#log{margin:0;background:var(--sunken);border:1px solid var(--line2);border-radius:8px;padding:12px 14px;max-height:440px;overflow:auto;font-family:ui-monospace,"Cascadia Mono",Consolas,monospace;font-size:12.5px;line-height:1.55;color:var(--ink2);white-space:pre-wrap}
.lognote{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-top:12px;font-size:13px;color:var(--ink2)}
.lognote:empty{display:none}
.guard{font-size:12px;color:var(--muted);margin:0}

#tip{position:fixed;z-index:30;pointer-events:none;background:#fff;border:1px solid var(--line);border-radius:7px;box-shadow:0 4px 14px rgba(31,41,55,.08);padding:6px 10px;font-size:12px;color:var(--ink2);max-width:280px}
#tip b{color:var(--ink);font-size:13px;margin-right:4px}

@media (max-width:1180px){.kpis{grid-template-columns:repeat(3,minmax(0,1fr))}}
@media (max-width:860px){
  .app{grid-template-columns:minmax(0,1fr)}
  .side{position:static;height:auto;flex-direction:row;flex-wrap:wrap;align-items:center;gap:10px 18px;padding:12px 16px;border-right:0;border-bottom:1px solid var(--side-line)}
  .brand{padding:0;border:0}
  .ctx{display:none}
  .nav{flex-direction:row;flex-wrap:wrap;padding:0}
  .nav a.on::before{display:none}
  .side-foot{display:none}
  .main{padding:20px 16px 48px}
  .two{grid-template-columns:1fr}
  .kpis{grid-template-columns:repeat(2,minmax(0,1fr))}
  input[type=search]{min-width:0;flex:1 1 200px}
  .crow{grid-template-columns:18px minmax(0,1fr)}
  .crow .cdetail{grid-column:2}
}
/*__REPORT_STYLE__*/
</style>
</head>
<body>
<div class="app">
  <aside class="side">
    <div class="brand"><div class="bname">Security Control<br>Validation</div></div>
    <dl class="ctx" id="ctx"></dl>
    <nav class="nav" aria-label="Views">
      <a href="#results" data-v="results"><svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M3 13V8M8 13V3M13 13V6"/></svg>Results</a>
      <a href="#reports" data-v="reports"><svg aria-hidden="true" width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M3 1.5h6l4 4v9H3zM9 1.5v4h4M6 8.5h4M6 11.5h4"/></svg>Control reports</a>
      <a href="#compare" data-v="compare"><svg aria-hidden="true" width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6"><path d="M2 4h11m-3-3 3 3-3 3M14 12H3m3-3-3 3 3 3"/></svg>Compare runs</a>
      <a href="#run" data-v="run"><svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"><circle cx="8" cy="8" r="6.2"/><path d="M6.7 5.6l3.6 2.4-3.6 2.4z" fill="currentColor"/></svg>Run a scenario<span class="live" id="liveDot" hidden title="A scenario is running"></span></a>
    </nav>
    <div class="side-foot" id="sideFoot"></div>
  </aside>

  <main class="main"><div class="inner">
    <section class="view" id="view-results" aria-labelledby="h-results">
      <div class="phead">
        <div><h1 id="h-results">Results</h1></div>
        <div class="actions"><button class="btn" id="dlReport" type="button" disabled title="Select one run to export its complete report">Export run report</button><button class="btn" id="dlCsv" type="button">Export CSV</button><button class="btn" id="dlNav" type="button">Navigator: Wazuh</button><button class="btn" id="dlNavS1" type="button">Navigator: S1</button></div>
      </div>
      <div class="filters" role="group" aria-label="Filters">
        <select id="fRun" aria-label="Run"></select><select id="fScenario" aria-label="Scenario"></select>
        <select id="fTactic" aria-label="ATT&amp;CK tactic"></select><select id="fTechnique" aria-label="ATT&amp;CK technique"></select>
        <select id="fOutcome" aria-label="Wazuh outcome"></select><select id="fS1Outcome" aria-label="SentinelOne outcome"></select>
        <input id="search" type="search" placeholder="Search step, rule or indicator" aria-label="Search">
        <button class="btn" id="clearFilters" type="button">Clear filters</button>
      </div>
      <details class="howto"><summary>How to read this</summary><dl id="howto"></dl></details>
      <p class="klabel">Wazuh</p>
      <div class="kpis" id="kpis"></div>
      <p class="klabel">SentinelOne (S1)</p>
      <div class="threats" id="s1Threats"></div>
      <div class="kpis" id="kpisS1"></div>
      <section class="panel">
        <div class="ph"><h2>Outcome split</h2><span class="hint" id="splitHint"></span></div>
        <div id="split"></div><div class="legend" id="legend"></div>
      </section>
      <section class="panel">
        <div class="ph"><h2>ATT&amp;CK coverage by tactic</h2><span class="hint">Select a technique to filter the steps</span></div>
        <div class="matrix" id="map"></div><p class="untested" id="untested"></p>
      </section>
      <section class="panel flush" id="steps">
        <div class="ph"><h2>Steps</h2><span class="hint" id="tblHint"></span></div>
        <div class="tablewrap"><table><thead><tr id="thead"></tr></thead><tbody id="tbody"></tbody></table></div>
      </section>
      <section class="panel"><div class="ph"><h2>Cleanup (unscored)</h2></div>
        <div id="cleanupStatus"></div></section>
      <section class="panel"><div class="ph"><h2>Findings to review</h2></div>
        <div class="two"><div><h3 class="fhead">Wazuh</h3><div id="gaps"></div></div>
          <div><h3 class="fhead">SentinelOne</h3><div id="gapsS1"></div></div></div></section>
      <section class="panel"><div class="ph"><h2>Evidence collection</h2></div><div id="health"></div></section>
    </section>

    /*__REPORT_VIEW__*/
    <section class="view" id="view-compare" aria-labelledby="h-compare">
      <div class="phead"><div><h1 id="h-compare">Compare runs</h1>
        <p class="sub">See what changed between two runs of the same scenario.</p></div></div>
      <div class="filters compare-filters">
        <label>Scenario<select id="cmpScenario"></select></label>
        <label>Earlier run<select id="cmpBase"></select></label>
        <label>Later run<select id="cmpLater"></select></label>
      </div>
      <p id="cmpNotice" role="status"></p>
      <section class="panel flush" id="cmpPanel" hidden>
        <div class="ph"><h2>Step comparison</h2></div>
        <div class="tablewrap"><table><thead><tr><th scope="col">Step</th><th scope="col">Control</th>
          <th scope="col">Earlier evidence</th><th scope="col">Later evidence</th><th scope="col">What changed</th></tr></thead><tbody id="cmpBody"></tbody></table></div>
      </section>
    </section>

    <section class="view" id="view-run" aria-labelledby="h-run">
      <div class="phead"><div><h1 id="h-run">Run a scenario</h1><p class="sub" id="runMode"></p></div></div>
      <section class="panel">
        <div class="ph"><h2>Lab status</h2><span class="hint"><span id="preTime"></span> <button class="btn" id="recheck" type="button">Check again</button></span></div>
        <div id="pre"></div>
      </section>
      <section class="panel">
        <div class="ph"><h2>Scenarios</h2><span class="hint">One scenario at a time</span></div>
        <div class="scn" id="scn"></div>
      </section>
      <section class="panel" id="upPanel" hidden>
        <div class="ph"><h2>Add a scenario</h2></div>
        <label class="drop" id="upDrop"><input type="file" id="upFile" accept=".yaml,.yml"><span><b>Choose a Caldera adversary YAML</b> or drop it here</span></label>
        <p class="small">Any payload files the scenario needs must already be on Caldera.</p>
        <p class="upline" id="upNote" role="status"></p>
        <div id="upPreview"></div>
      </section>
      <section class="panel">
        <div class="ph"><h2>Activity</h2><span class="jobstate" id="jobState"></span></div>
        <pre id="log" hidden></pre>
        <div class="lognote" id="logNote"></div>
      </section>
      <p class="guard">If cleanup fails after a run, revert the endpoint to its VM snapshot.</p>
    </section>
  </div></main>
</div>
<div id="tip" role="tooltip" hidden></div>
<script>
const DATA = /*__DATA__*/null;
const OUT = DATA.outcome_order;
const SERVED = !!DATA.served;
const LABELS = {detected_labelled:"Alert with exact or related tag", detected_unlabelled:"Alert without the tested tag",
  telemetry_only:"Logged without a matched alert", missed:"No matching evidence observed", not_assessable:"Not assessable"};
const COMMON_LABELS = {specific_detection:"Specific detection", generic_detection:"Generic detection",
  telemetry_only:"Telemetry only", no_detection_observed:"No detection observed", not_assessable:"Not assessable"};
const COMMON_BADGE = {specific_detection:"detected_labelled", generic_detection:"detected_unlabelled",
  telemetry_only:"telemetry_only", no_detection_observed:"missed", not_assessable:"not_assessable"};
/* Both controls in the summary use one shared scale: the same five colours, glyphs and names,
   keyed like the Wazuh outcomes (see COMMON_BADGE). Wazuh's detailed wording stays in the step details. */
const SHARED_LABELS = {detected_labelled:"Specific detection", detected_unlabelled:"Generic detection",
  telemetry_only:"Telemetry only", missed:"No detection observed", not_assessable:"Not assessable"};
const S1_LABELS = {...SHARED_LABELS, not_assessable:"Not assessable or not collected"};
/* The whole scale in one place, shown under "How to read this". */
const SCALE_TEXT = {
  detected_labelled: "The alert or behavioural indicator names the ATT&CK technique that was tested, or its parent or sub-technique.",
  detected_unlabelled: "An alert or behavioural indicator fired, but it does not name that technique.",
  telemetry_only: "The activity was recorded, with no alert or specific indicator.",
  missed: "Collection was complete and nothing matched. Only Wazuh can score this.",
  not_assessable: "There is not enough data to judge the step.",
};
const S1_NOTE = "S1 only shows activity that belongs to a threat it raised, so a step without an S1 match is not a miss.";
/* Caldera's saved result for a step, in words. Exports keep the original value. */
const EXECUTION_TEXT = {reported_success: "Ran successfully", nonzero_status_review: "Ended with an error code", unknown: "Result unknown"};
const executionText = r => EXECUTION_TEXT[r.execution] || String(r.execution || "").replaceAll("_", " ");
const S1_TEXT = {
  s1_technique_indicator_observed: "S1 linked a behavioural indicator to this step, and S1 names the tested technique for it (or its parent or sub-technique).",
  s1_specific_indicator_observed: "S1 linked a behavioural indicator to this step, but it does not name the tested technique.",
  s1_generic_indicator_only: "S1 linked only general memory indicators to this step.",
  s1_process_observed: "S1 recorded this step's process, with no indicator.",
  ambiguous: "S1 records overlap more than one step. Review them by hand.",
  no_matched_explore_evidence: "No S1 record matched this step. This is not a miss.",
  not_assessable: "No S1 threat covered this step, so there is nothing to check it against.",
  not_collected: "S1 was not collected for this run.",
};
/* Whether S1 had a threat for a run. A threat covers a whole run, so it never scores a single step. */
const S1_THREAT = {new: "S1 raised a new threat", earlier: "S1 evidence comes from an earlier threat",
  later: "S1 evidence comes from a threat raised after the run", none: "S1 raised no threat",
  unknown: "S1 threat status could not be confirmed"};
const s1ThreatState = s1 => s1 ? s1.threat?.status || "unknown" : "not_collected";
const s1ThreatText = s1 => S1_THREAT[s1ThreatState(s1)] || "S1 was not collected";
const s1Threats = s1 => s1?.threat?.threats || [];
/* what S1 names on the whole threat; blank when the run did not save the full record */
const threatTechniques = t => !t.techniques ? "" : t.techniques.length ? "ATT&CK " + t.techniques.join(", ") : "no ATT&CK technique named";
const threatText = t => [t.name || "Unnamed threat", t.classification || "classification not saved",
  "confidence " + (t.confidence || "not saved"), threatTechniques(t), "raised " + (fmtTime(t.created_at) || "at an unknown time")].filter(Boolean).join(" · ");
const runOf = r => DATA.runs.find(run => run.run_id === r.run_id);
/* one step's S1 reason; a run without a threat says so instead of only "not assessable" */
const s1Reason = r => r.s1_assessment === "not_assessable" && s1ThreatState(runOf(r)?.s1) === "none"
  ? "S1 raised no threat in this run, so there is nothing to check this step against."
  : S1_TEXT[r.s1_assessment] || "Review the saved S1 evidence.";
const ADVICE = {
  detected_unlabelled: r => r.alert_mitre_ids
    ? `An alert fired, but it is tagged ${r.alert_mitre_ids.replaceAll(";", ", ")}, not ${r.technique_id}.`
    : "An alert fired, but it has no ATT&CK tag.",
  telemetry_only: () => "Wazuh logged the activity but raised no alert.",
  missed: () => "Nothing matched. Check that the step ran and was monitored before calling this a miss.",
  not_assessable: () => "Check the process ID, the time window and the collection status.",
};
const ICONS = {
  ok: '<svg width="16" height="16" viewBox="0 0 16 16" aria-hidden="true"><circle cx="8" cy="8" r="7" fill="var(--detected_labelled)"/><path d="M4.8 8.3l2.1 2.1 4.3-4.6" fill="none" stroke="#fff" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/></svg>',
  bad: '<svg width="16" height="16" viewBox="0 0 16 16" aria-hidden="true"><circle cx="8" cy="8" r="7" fill="var(--missed)"/><path d="M5.6 5.6l4.8 4.8M10.4 5.6l-4.8 4.8" stroke="#fff" stroke-width="1.8" stroke-linecap="round"/></svg>',
  warn: '<svg width="16" height="16" viewBox="0 0 16 16" aria-hidden="true"><path d="M8 1.5l6.8 12.3H1.2z" fill="var(--telemetry_only)" stroke="var(--telemetry_only)" stroke-linejoin="round"/><path d="M8 6v3.7" stroke="#0b0b0b" stroke-width="1.6" stroke-linecap="round"/><circle cx="8" cy="11.8" r=".95" fill="#0b0b0b"/></svg>',
  wait: '<svg width="16" height="16" viewBox="0 0 16 16" aria-hidden="true"><circle cx="8" cy="8" r="6.3" fill="none" stroke="var(--not_assessable)" stroke-width="1.6"/><circle cx="8" cy="8" r="2" fill="var(--not_assessable)"/></svg>',
};
const $ = id => document.getElementById(id);
function el(tag, cls, text){ const n = document.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = text; return n; }
const pct = (n, d) => d ? Math.round(100 * n / d) : 0;
const plural = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;
const fmtTime = s => { if (!s) return ""; const d = new Date(s); return isNaN(d) ? String(s) : d.toLocaleString([], {dateStyle: "medium", timeStyle: "short"}); };
const fmtSec = s => { if (!s) return "?"; const d = new Date(s); return isNaN(d) ? String(s) : d.toLocaleTimeString([], {hour: "2-digit", minute: "2-digit", second: "2-digit"}); };
const fmtStamp = s => { const m = /^(\d{4})(\d\d)(\d\d)T(\d\d)(\d\d)(\d\d)Z$/.exec(s || ""); return m ? fmtTime(new Date(Date.UTC(+m[1], m[2] - 1, +m[3], +m[4], +m[5], +m[6])).toISOString()) : (s || ""); };
const tta = v => v == null ? "" : (v >= 90 ? Math.round(v / 60) + " min" : Math.round(v) + " s");
const fmtShort = s => { if (!s) return ""; const d = new Date(s); return isNaN(d) ? String(s) : d.toLocaleString([], {day: "numeric", month: "short", hour: "2-digit", minute: "2-digit"}); };
const isDetected = o => o === "detected_labelled" || o === "detected_unlabelled";
const TACTICS = {"reconnaissance": "Reconnaissance", "resource-development": "Resource Development", "initial-access": "Initial Access",
  "execution": "Execution", "persistence": "Persistence", "privilege-escalation": "Privilege Escalation", "defense-evasion": "Defense Evasion",
  "credential-access": "Credential Access", "discovery": "Discovery", "lateral-movement": "Lateral Movement", "collection": "Collection",
  "command-and-control": "Command and Control", "exfiltration": "Exfiltration", "impact": "Impact"};
const tacticName = t => TACTICS[t] || String(t || "unknown").replace(/-/g, " ");
/* The card a run belongs to: by adversary ID, or by exact name when the run saved no ID.
   Never by the start of a name, or a run of "thief-lab-v2" would also show under "thief-lab". */
const cardOf = run => {
  const id = run.profile?.adversary_id, name = run.profile?.name;
  return DATA.scenarios.find(id ? sp => sp.adversary_id === id
    : sp => sp.scenario === run.compare_scenario || (name && sp.name === name));
};
const runLabel = id => { const m = /^(\d{8}T\d{6})\d*Z-(\w+)(?:-(.+))?$/.exec(id || "");
  return m ? [fmtStamp(m[1] + "Z"), m[2], m[3]].filter(Boolean).join(" · ") : String(id || ""); };
/* Every outcome has a glyph as well as a colour, so no outcome depends on colour alone:
   tick = labelled, ! = unlabelled, eye = telemetry only, cross = missed, ? = not assessable. */
const GLYPHS = {
  detected_labelled: '<path d="M4.7 8.3l2.2 2.2 4.4-4.7"/>',
  detected_unlabelled: '<path d="M8 4.5v4.2"/><circle cx="8" cy="11.5" r=".4"/>',
  telemetry_only: '<path d="M3.2 8c1.3-2 2.9-3 4.8-3s3.5 1 4.8 3c-1.3 2-2.9 3-4.8 3S4.5 10 3.2 8z" stroke-width="1.5"/><circle cx="8" cy="8" r=".6"/>',
  missed: '<path d="M5.5 5.5l5 5M10.5 5.5l-5 5"/>',
  not_assessable: '<path d="M6.1 6.4a1.9 1.9 0 1 1 2.8 1.7c-.6.3-.9.7-.9 1.3v.3"/><circle cx="8" cy="11.7" r=".4"/>',
};
const DARK_INK = ["detected_unlabelled", "telemetry_only"];   // the two light fills take a near-black glyph
function badge(o, size, bare){
  const k = GLYPHS[o] ? o : "not_assessable", ink = DARK_INK.includes(k) ? "#0b0b0b" : "#fff", s = el("span", "badge");
  const disc = bare ? "" : `<circle cx="8" cy="8" r="8" fill="var(--${k})"/>`;
  s.innerHTML = `<svg width="${size}" height="${size}" viewBox="0 0 16 16" aria-hidden="true">${disc}<g fill="none" stroke="${ink}" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">${GLYPHS[k]}</g></svg>`;
  return s;
}
function commonChip(o){ const c = el("span", "chip"); c.append(badge(COMMON_BADGE[o] || "not_assessable", 16),
  document.createTextNode(COMMON_LABELS[o] || "Not assessable")); return c; }
function icon(kind){ const s = el("span", "ico"); s.innerHTML = ICONS[kind]; return s; }

/* one tooltip for every bar segment; labels go in as text, never as markup */
const tip = $("tip");
function attachTip(node, value, label){
  node.tabIndex = 0;
  node.setAttribute("aria-label", `${label}: ${value}`);
  const place = e => {
    const r = node.getBoundingClientRect(), x = e && e.clientX ? e.clientX : r.left + r.width / 2;
    tip.style.left = Math.max(8, Math.min(innerWidth - tip.offsetWidth - 8, x - tip.offsetWidth / 2)) + "px";
    tip.style.top = Math.max(8, r.top - tip.offsetHeight - 8) + "px";
  };
  const show = e => { tip.replaceChildren(el("b", null, value), document.createTextNode(label)); tip.hidden = false; place(e); };
  node.addEventListener("pointerenter", show); node.addEventListener("pointermove", place);
  node.addEventListener("focus", () => show()); ["pointerleave", "blur"].forEach(k => node.addEventListener(k, () => { tip.hidden = true; }));
}
function segBar(rows, tall, control){
  const c = ctl(control), bar = el("div", tall ? "split" : "thin"), n = rows.length;
  if (!n) { bar.append(el("div", "seg none")); return bar; }
  OUT.forEach(o => {
    const k = rows.filter(r => c.key(r) === o).length;
    if (!k) return;
    const s = el("div", "seg"); s.style.flexGrow = k; s.style.background = `var(--${o})`;
    if (tall) { s.append(badge(o, 14, true), el("span", "pc", pct(k, n) + "%")); if (DARK_INK.includes(o)) s.classList.add("dark"); }
    attachTip(s, pct(k, n) + "%", `${c.labels[o]}, ${k} of ${n}`);
    bar.append(s);
  });
  return bar;
}
/* a segment too narrow for its label drops the share first, then the glyph */
function fitLabels(root){ requestAnimationFrame(() => root.querySelectorAll(".split .seg").forEach(s => {
  [".pc", ".badge"].forEach(part => { if (s.scrollWidth > s.clientWidth + 1) s.querySelector(part)?.remove(); });
})); }

/* results view */
function wazuhRules(r, matchedOnly=false){
  const rules = [], seen = new Set(), found = new Set();
  (r.evidence || []).forEach(e => {
    if (matchedOnly && e.ambiguous) return;
    const id = String(e.rule_id || "").trim(), description = String(e.rule_description || "").trim();
    if (!id) return;
    found.add(id);
    const key = JSON.stringify([id, description]);
    if (!seen.has(key)) { rules.push({id, description}); seen.add(key); }
  });
  String(r.rule_ids || "").split(";").map(id => id.trim()).filter(Boolean).forEach(id => {
    if (!found.has(id)) rules.push({id, description: ""});
  });
  return rules;
}
const hasMatchedAlert = r => Number(r.matched_alert_count) > 0 || isDetected(r.outcome);
const hasExactTag = r => hasMatchedAlert(r) && r.technique_match === "exact";
function tagText(r){
  if (!hasMatchedAlert(r)) return "No matched alert recorded";
  if (r.outcome === "not_assessable") return "Tag comparison not assessable";
  return ({exact:"Exact tag", related:"Related tag (parent or sub-technique)", different:"Different tag",
    none:"No tag"})[r.technique_match] || "Tag comparison not recorded";
}
function finding(r){
  if (hasMatchedAlert(r)) return tagText(r) + ". " + (hasExactTag(r) ?
    "Check that the rule describes the tested behaviour." :
    "The alert does not confirm the tested behaviour.");
  return LABELS[r.outcome] || "Not assessable";
}
const state = {run: "", scenario: "", tactic: "", technique: "", outcome: "", s1outcome: "", search: "", sort: "run_utc", dir: -1};
/* The two controls shown together. key() gives the outcome that picks colour and glyph. */
const S1_DETECTED = ["specific_detection", "generic_detection"];
const CONTROL = {
  wazuh: {name: "Wazuh", short: "Wazuh", key: r => r.outcome, labels: SHARED_LABELS, detected: r => hasMatchedAlert(r)},
  s1: {name: "SentinelOne", short: "S1", key: r => COMMON_BADGE[r.s1_outcome] || "not_assessable", labels: S1_LABELS,
       detected: r => S1_DETECTED.includes(r.s1_outcome)},
};
const ctl = control => CONTROL[control] || CONTROL.wazuh;
const s1Collected = r => r.s1_assessment !== "not_collected";
// Resolve both dropdowns from the same per-run identity, not timestamped operation names.
const runGroups = new Map(), groupLabels = new Map();
for (const r of DATA.runs){
  const profile = r.profile || {};
  const spec = cardOf(r);
  const key = spec ? "scenario:" + spec.scenario : profile.adversary_id ? "profile:" + profile.adversary_id : "run:" + r.run_id;
  runGroups.set(r.run_id, key);
  groupLabels.set(key, spec?.name || profile.name || (r.scenario === r.run_id ? r.run_id : r.scenario + " · " + runLabel(r.run_id)));
}
const inScenario = id => !state.scenario || runGroups.get(id) === state.scenario;
const inScope = id => (!state.run || state.run === id) && inScenario(id);
const resultScenarioName = r => groupLabels.get(runGroups.get(r.run_id)) || String(r.scenario || "");
function syncRunFilters({narrowRuns = false} = {}){
  const choices = narrowRuns ? DATA.runs.filter(r => inScenario(r.run_id)) : DATA.runs;
  fill("fRun", "All runs", choices.map(r => r.run_id), runLabel);
  if (state.run && !inScenario(state.run)) state.run = "";
  $("fRun").value = state.run;
  $("fScenario").value = state.scenario;
  updateAttackFilters();
}
function filtered(){
  const q = state.search.toLowerCase();
  return DATA.rows.filter(r => inScope(r.run_id)
    && (!state.tactic || r.tactic_norm === state.tactic) && (!state.technique || r.technique_id === state.technique)
    && (!state.outcome || r.outcome === state.outcome)
    && (!state.s1outcome || (state.s1outcome === "not_collected" ? !s1Collected(r)
      : s1Collected(r) && r.s1_outcome === state.s1outcome))
    && (!q || [r.ability_name, r.technique_id, r.technique_name, r.rule_ids, r.alert_mitre_ids,
      ...wazuhRules(r).map(rule => rule.description), ...(r.s1_specific_indicators || []),
      ...(r.s1_generic_indicators || [])].join(" ").toLowerCase().includes(q)));
}
function renderKpis(rows){
  const n = rows.length, c = o => rows.filter(r => r.outcome === o).length;
  const det = rows.filter(hasMatchedAlert).length, exact = rows.filter(hasExactTag).length;
  const times = rows.map(r => r.time_to_alert_s).filter(v => v != null).sort((a, b) => a - b);
  const med = times.length ? times[Math.floor((times.length - 1) / 2)] : null;
  const runs = new Set(rows.map(r => r.run_id)).size;
  kpiRow("kpis", [
    ["Steps scored", String(n), "", plural(runs, "run")],
    ["Steps with a matched alert", String(det), `/ ${n}`, `${pct(det, n)}% had an alert match`],
    ["Exact ATT&CK tag match", String(exact), `/ ${n}`, "Tag matches the tested technique"],
    ["Telemetry only", String(c("telemetry_only")), `/ ${n}`, "Logged, no alert"],
    ["Median time to alert", med != null ? tta(med) : "n/a", "", med != null && med > 120 ? "late: was the manager up?" : "event to alert"],
  ]);
  /* same steps, so both rows share one denominator; steps from runs without S1 count as not collected */
  const withS1 = rows.filter(s1Collected), s1 = o => withS1.filter(r => r.s1_outcome === o).length;
  const s1Det = withS1.filter(CONTROL.s1.detected).length, missing = n - withS1.length;
  kpiRow("kpisS1", [
    ["Steps with S1 data", String(withS1.length), `/ ${n}`, missing ? `${missing} in runs saved without S1` : "Every step has S1 data"],
    ["Steps with a linked S1 indicator", String(s1Det), `/ ${n}`, `${pct(s1Det, n)}% had a behavioural indicator`],
    ["Specific detection", String(s1("specific_detection")), `/ ${n}`, "S1 names the tested technique"],
    ["Telemetry only", String(s1("telemetry_only")), `/ ${n}`, "Seen, no specific indicator"],
    ["Not assessable", String(s1("not_assessable")), `/ ${n}`, "No S1 threat to check against"],
  ]);
}
/* one line per answer, with the run count when several runs are in view */
function renderS1Threats(rows){
  const box = $("s1Threats"), runs = [...new Set(rows.map(r => r.run_id))].map(id => DATA.runs.find(r => r.run_id === id));
  box.replaceChildren();
  const groups = new Map();
  [...Object.keys(S1_THREAT), "not_collected"].forEach(k => groups.set(k, runs.filter(run => s1ThreatState(run.s1) === k)));
  groups.forEach((list, state) => {
    if (!list.length) return;
    const line = el("div", "threat");
    line.append(icon(state === "new" ? "ok" : "wait"), el("span", "strong", s1ThreatText(list[0].s1)));
    if (runs.length > 1) line.append(el("span", "muted", plural(list.length, "run")));
    else s1Threats(list[0].s1).forEach(t => line.append(el("span", "muted", threatText(t))));
    box.append(line);
  });
}
function kpiRow(id, tiles){
  const w = $(id); w.replaceChildren();
  tiles.forEach(([label, big, of, sub]) => {
    const t = el("div", "kpi"), v = el("div", "n", big);
    if (of) v.append(el("small", null, " " + of));
    t.append(el("div", "l", label), v, el("div", "s", sub)); w.append(t);
  });
}
/* one 100% bar per control over the same steps, so the shares line up; one shared legend */
function renderSplit(rows){
  const box = $("split"); box.replaceChildren();
  ["wazuh", "s1"].forEach(key => {
    const line = el("div", "srow"); line.append(el("span", "slabel", ctl(key).name), segBar(rows, true, key)); box.append(line);
  });
  fitLabels(box);
  const lg = $("legend"); lg.replaceChildren();
  OUT.forEach(o => { const i = el("span", "li"); i.append(badge(o, 20), document.createTextNode(SHARED_LABELS[o])); lg.append(i); });
  const missing = rows.filter(r => !s1Collected(r)).length;
  $("splitHint").textContent = n_steps(rows) + (missing ? ` · S1 not collected for ${missing}` : "");
}
const n_steps = rows => rows.length ? plural(rows.length, "step") : "No steps";
function renderMatrix(rows){
  const m = $("map"); m.replaceChildren();
  const by = {};
  rows.forEach(r => (by[r.tactic_norm] = by[r.tactic_norm] || []).push(r));
  const order = DATA.tactic_order.concat(Object.keys(by).filter(t => t && !DATA.tactic_order.includes(t)));
  const tested = new Set(DATA.rows.map(r => r.tactic_norm));
  const untested = DATA.tactic_order.filter(t => !tested.has(t));
  $("untested").textContent = DATA.rows.length && untested.length ? "No saved tests for: " + untested.map(tacticName).join(", ") : "";
  if (!rows.length) m.append(el("p", "muted", "No steps match the filters."));
  order.filter(t => by[t]).forEach(t => {
    const list = by[t], col = el("div", "tcol"), head = el("div", "th");
    head.append(el("div", "tt", tacticName(t)));
    col.append(head); m.append(col);
    const share = key => pct(list.filter(CONTROL[key].detected).length, list.length);
    head.append(el("div", "ts", `${plural(list.length, "step")} · Wazuh ${share("wazuh")}% alerts · S1 ${share("s1")}% indicators`));
    ["wazuh", "s1"].forEach(key => { const b = el("div", "tbar"); b.append(el("span", null, ctl(key).short), segBar(list, false, key)); head.append(b); });
    const cards = el("div", "tcards"), byTech = {};
    col.append(cards);
    list.forEach(r => (byTech[r.technique_id || "?"] = byTech[r.technique_id || "?"] || []).push(r));
    Object.entries(byTech).forEach(([tech, rs]) => {
      rs.sort((a, b) => String(b.run_utc).localeCompare(String(a.run_utc)));
      const r = rs[0], card = el("button", "tcard"), id = el("div", "tid");
      card.type = "button";
      id.append(document.createTextNode(tech));
      /* the latest step's result for each control, with the evidence that produced it */
      const wazuh = el("div", "tctl"), s1 = el("div", "tctl"), s1key = CONTROL.s1.key(r);
      wazuh.append(badge(r.outcome, 14), document.createTextNode("Wazuh: " + (SHARED_LABELS[r.outcome] || "Not assessable") +
        (r.rule_ids ? " · rules " + r.rule_ids.replace(/;/g, ", ") : "")));
      s1.append(badge(s1key, 14), document.createTextNode("S1: " + (s1Collected(r) ? S1_LABELS[s1key] : "Not collected") +
        ((r.s1_specific_indicators || []).length ? " · " + r.s1_specific_indicators.join(", ") : "")));
      card.append(id, el("div", "tname", r.technique_name || r.ability_name || ""), wazuh, s1);
      card.title = rs.length > 1 ? `Latest of ${rs.length} steps; the step table lists every result` : (r.ability_name || "");
      card.onclick = () => {
        state.tactic = t; updateAttackFilters();
        state.technique = r.technique_id || ""; $("fTechnique").value = state.technique;
        state.search = ""; $("search").value = "";
        render(); $("steps").scrollIntoView({behavior: "smooth", block: "start"});
      };
      cards.append(card);
    });
  });
}
const COLS = [["run_utc", "Time"], ["scenario", "Scenario"], ["ability_name", "Step"], ["technique_id", "Technique"],
  ["wazuh_outcome", "Wazuh"], ["s1_outcome", "SentinelOne"], ["rule_ids", "Wazuh rule"],
  ["alert_mitre_ids", "Alert tag"], ["time_to_alert_s", "Time to alert"]];
const shortList = ids => ids.slice(0, 5).join(", ") + (ids.length > 5 ? ` and ${ids.length - 5} more (all are in the CSV export)` : "");
/* the techniques S1 names for the indicators linked to one step */
const S1_MATCH = {exact: "same as the tested", related: "parent or sub-technique of the tested", different: "not the tested"};
const s1Named = r => !r.s1_indicator_techniques?.length ? "" :
  `${r.s1_indicator_techniques.join(", ")} (${S1_MATCH[r.s1_technique_match] || "tested"} ${r.technique_id || "technique"})`;
function details(r){
  const box = el("div"), facts = el("dl", "facts");
  [["Tactic", tacticName(r.tactic_norm)], ["Execution", executionText(r) + (r.caldera_status != null ? ` (Caldera status ${r.caldera_status})` : "")],
   ["Rule levels", r.rule_levels], ["Response evidence", r.response === "executed" ? "Response-related alert; action not verified" : ""],
   ["S1 evidence", s1Reason(r)],
   ["S1 linked indicators", (r.s1_specific_indicators || []).join(", ")],
   ["S1 generic indicators", (r.s1_generic_indicators || []).join(", ")],
   ["S1 named technique", s1Named(r)],
   ["S1 threat", (r.s1_threat_ids || []).map(id => { const t = s1Threats(runOf(r)?.s1).find(x => x.id === id);
     return (t ? threatText(t) + " · " : "") + "ID " + id; }).join("; ")],
   ["S1 event IDs", shortList(r.s1_evidence_event_ids || [])],
   ["Operation", r.operation_name], ["Run", r.run_id]]
    .forEach(([k, v]) => { if (v == null || v === "") return; facts.append(el("dt", null, k), el("dd", null, String(v))); });
  box.append(el("p", null, finding(r)));
  const lines = (r.evidence || []).flatMap(e => {
    const text = [`Wazuh rule ${e.rule_id} (level ${e.rule_level ?? "?"}): ${e.rule_description || "Description not saved"}`,
      `Alert ATT&CK tag: ${(e.rule_mitre_ids || []).join(", ") || "none"}; match: ${e.relation || "unspecified"}; event: ${e.event_time_utc}; alert: ${e.alert_time_utc}`];
    if (e.command_line) text.push(`Observed command: ${e.command_line}`);
    else if (e.target_filename) text.push(`Observed file: ${e.target_filename}`);
    return text;
  });
  if (r.technique_match === "different" && r.alert_mitre_ids)
    lines.push(`Wazuh tagged ${r.alert_mitre_ids.replaceAll(";", ", ")}, but the step tested ${r.technique_id}.`);
  const archiveCount = r.archive_count ?? (r.archive_evidence || []).length;
  if (archiveCount) lines.push(`${plural(archiveCount, "telemetry event")} matched in the archives`);
  (r.notes || []).forEach(t => lines.push("note: " + t));
  box.append(facts, el("pre", "evid", lines.join("\n") || "No correlated evidence."));
  return box;
}
function renderTable(rows){
  const head = $("thead"); head.replaceChildren();
  COLS.forEach(([k, label]) => {
    const th = el("th", null, label);
    if (state.sort === k) th.append(el("span", "arr", state.dir > 0 ? " ↑" : " ↓"));
    th.onclick = () => { state.dir = state.sort === k ? -state.dir : 1; state.sort = k; render(); };
    head.append(th);
  });
  const tb = $("tbody"); tb.replaceChildren();
  const sorted = [...rows].sort((a, b) => { const x = a[state.sort] ?? "", y = b[state.sort] ?? ""; return (x > y ? 1 : x < y ? -1 : 0) * state.dir; });
  if (!sorted.length) { const tr = el("tr"), td = el("td", "empty", "No steps match the filters."); td.colSpan = COLS.length; tr.append(td); tb.append(tr); }
  sorted.forEach(r => {
    const tr = el("tr", "row"), tech = el("td"), wz = el("td"), s1 = el("td"), rules = el("td", "rule-cell"),
      tag = el("td", "num", (r.alert_mitre_ids || "").replace(/;/g, ", "));
    tr.tabIndex = 0;
    tech.append(el("div", "strong", r.technique_id || ""), el("div", "small", r.technique_name || ""));
    wz.append(commonChip(r.wazuh_outcome));
    s1.append(commonChip(r.s1_outcome));
    if (r.s1_assessment === "not_collected") s1.append(el("div", "small", "Not collected"));
    wazuhRules(r).forEach(rule => {
      const entry = el("div", "rule-entry");
      entry.append(el("div", "strong", rule.id));
      entry.append(el("div", "small", rule.description || "Description not saved"));
      rules.append(entry);
    });
    if (r.alert_mitre_ids && r.technique_match === "different") tag.append(el("div", "small", "tested as " + (r.technique_id || "")));
    tr.append(el("td", "time", fmtShort(r.run_utc)), el("td", null, resultScenarioName(r)), el("td", null, r.ability_name || ""),
      tech, wz, s1, rules, tag, el("td", "num", tta(r.time_to_alert_s)));
    const det = el("tr", "det"), td = el("td");
    det.hidden = true; td.colSpan = COLS.length; td.append(details(r)); det.append(td);
    const toggle = () => { det.hidden = !det.hidden; tr.classList.toggle("open", !det.hidden); };
    tr.onclick = toggle;
    tr.onkeydown = e => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); toggle(); } };
    tb.append(tr, det);
  });
  $("tblHint").textContent = sorted.length ? `${plural(sorted.length, "step")} · select a row for its evidence` : "";
}
/* steps with S1 data but no linked S1 indicator, each with the reason */
function renderS1Gaps(rows){
  const g = $("gapsS1"); g.replaceChildren();
  const withS1 = rows.filter(s1Collected), missing = withS1.filter(r => !CONTROL.s1.detected(r));
  if (!withS1.length) { g.append(el("p", "muted", rows.length ? "No S1 data for these steps." : "No scored steps yet.")); return; }
  if (!missing.length) { g.append(el("p", "muted", "Every step with S1 data has a linked S1 indicator.")); return; }
  missing.forEach(r => {
    const d = el("div", "item"), top = el("div", "itop");
    top.append(commonChip(r.s1_outcome), el("span", "strong", r.technique_id || "?"), el("span", "muted", r.ability_name || ""));
    d.append(top, el("p", "itext", s1Reason(r))); g.append(d);
  });
}
function renderGaps(rows){
  const g = $("gaps"); g.replaceChildren();
  const gaps = rows.filter(r => !hasExactTag(r));
  if (!gaps.length) { g.append(el("p", "muted", rows.length ? "Every step has an alert with the exact tested tag." : "No scored steps yet.")); return; }
  gaps.forEach(r => {
    const d = el("div", "item"), top = el("div", "itop");
    top.append(commonChip(r.wazuh_outcome), el("span", "strong", r.technique_id || "?"), el("span", "muted", r.ability_name || ""));
    d.append(top, el("p", "itext", (ADVICE[r.outcome] || finding)(r))); g.append(d);
  });
}
function renderHealth(){
  const h = $("health"); h.replaceChildren();
  const runs = DATA.runs.filter(r => inScope(r.run_id));
  if (!runs.length) { h.append(el("p", "muted", "No runs yet.")); return; }
  const at = v => v ? fmtSec(v) : "not recorded";
  runs.forEach(r => {
    const d = el("div", "item"), top = el("div", "itop"), facts = el("dl", "facts"), noise = [...new Set(r.harness_rule_ids || [])];
    const steps = DATA.rows.filter(row => row.run_id === r.run_id);
    const observed = steps.filter(row => row.event_collection === "confirmed" ||
      ["detected_labelled", "detected_unlabelled", "telemetry_only"].includes(row.outcome)).length;
    const missing = steps.length - observed;
    const queueIssue = (r.queue_alert_rule_ids || []).length > 0;
    const archiveIssue = !!r.archive_collection_status && r.archive_collection_status !== "success";
    const issue = queueIssue || archiveIssue;
    const headline = steps.length ? `${observed} of ${steps.length} steps have Wazuh evidence` : "No scored steps";
    top.append(icon(issue ? "warn" : !steps.length || missing ? "wait" : "ok"), el("span", "strong", headline), el("span", "muted", resultScenarioName(r)));
    d.append(top);
    if (queueIssue) d.append(el("p", "itext", "The Wazuh agent's queue filled up, so some events may be lost."));
    if (archiveIssue) d.append(el("p", "itext", "The Wazuh archives could not be read in full, so some evidence may be missing."));
    if (!issue && missing) d.append(el("p", "itext", r.collection_complete
      ? `${plural(missing, "step")} had no matching evidence.`
      : `${plural(missing, "step")} without evidence stay not assessable, because collection was not confirmed complete.`));
    d.append(el("p", "itext", s1ThreatText(r.s1) + "."));
    const technical = el("details", "health-details");
    technical.append(el("summary", null, "Collection timing and checks"));
    [["Window", `${at(r.window_start)} to ${at(r.window_end)}`], ["Latest alert event", at(r.agent_watermark)], ["Latest archive event", at(r.archive_watermark)],
     ["Wait ended", r.collection_stop_reason ? r.collection_stop_reason.replaceAll("_", " ") : "not recorded"],
     ["Wazuh agent queue alerts", (r.queue_alert_rule_ids || []).join(", ") || "none"], ["Test-tool rules left out", noise.join(", ") || "none"],
     ["SentinelOne", s1Collection(r.s1)], ["S1 threat", s1Threats(r.s1).map(threatText).join("; ") || "none"]]
      .forEach(([k, v]) => facts.append(el("dt", null, k), el("dd", null, v)));
    technical.append(facts, el("p", "small", r.run_id));
    if (!r.collection_complete) technical.append(el("p", "small",
      !r.agent_watermark || new Date(r.agent_watermark) < new Date(r.window_end)
        ? "No later Wazuh alert proved that the window was fully collected, so steps without evidence are not scored as missed. This is not an error."
        : "A collection check did not pass, so steps without evidence are not scored as missed."));
    d.append(technical);
    h.append(d);
  });
}
/* one line per run: whether S1 had a threat, then what its collection saved; no event content */
function s1Collection(s1){
  if (!s1) return "Not collected";
  const words = v => String(v).replaceAll("_", " "), parts = [s1ThreatText(s1)];
  if (s1.s1_explore_collection_status && s1.s1_explore_collection_status !== "success") parts.push("collection " + words(s1.s1_explore_collection_status));
  if (s1.explore_event_count != null) parts.push(plural(Number(s1.explore_event_count), "S1 record"));
  if (s1.s1_agent_observation_at_collection) parts.push("S1 agent " + words(s1.s1_agent_observation_at_collection) + " at collection");
  return parts.join(" · ");
}
function fill(id, label, values, show){
  const s = $(id); s.replaceChildren(el("option", null, label)); s.firstChild.value = "";
  values.forEach(v => { if (!v) return; const o = el("option", null, show ? show(v) : v); o.value = v; s.append(o); });
}
function updateAttackFilters(){
  const scope = DATA.rows.filter(r => inScope(r.run_id));
  const rank = t => { const n = DATA.tactic_order.indexOf(t); return n < 0 ? DATA.tactic_order.length : n; };
  const tactics = [...new Set(scope.map(r => r.tactic_norm).filter(Boolean))]
    .sort((a, b) => rank(a) - rank(b) || a.localeCompare(b));
  if (state.tactic && !tactics.includes(state.tactic)) state.tactic = "";
  fill("fTactic", "All ATT&CK tactics", tactics, tacticName);
  $("fTactic").value = state.tactic;
  const techniqueRows = scope.filter(r => !state.tactic || r.tactic_norm === state.tactic);
  const names = new Map(techniqueRows.filter(r => r.technique_id).map(r => [r.technique_id, r.technique_name || ""]));
  const techniques = [...names.keys()].sort((a, b) => a.localeCompare(b, undefined, {numeric: true}));
  if (state.technique && !names.has(state.technique)) state.technique = "";
  fill("fTechnique", "All ATT&CK techniques", techniques, id => names.get(id) ? `${id} · ${names.get(id)}` : id);
  $("fTechnique").value = state.technique;
}
function cleanupContent(run){
  const box = el("div");
  if (!run){
    box.append(el("p", "muted", "Select a run to see its cleanup status."));
    return box;
  }
  const steps = run.cleanup?.steps || [];
  if (!steps.length){
    box.append(el("p", "muted", run.cleanup?.recorded ? "No cleanup steps recorded for this run." :
      "Cleanup status unavailable for this saved run."));
    return box;
  }
  box.append(el("p", "small", "Status from Caldera. Cleanup steps are not scored."));
  const list = el("ul");
  for (const step of steps){
    const status = step.status === "0" ? "Reported success" : step.status == null ? "Status unavailable" :
      "Caldera status " + step.status + ", review required";
    list.append(el("li", null, (step.name ? "Cleanup for " + step.name : "Cleanup step") +
      ": " + status + " · Link: " + step.id));
  }
  box.append(list); return box;
}
function render(){
  $("dlReport").disabled = !state.run;
  $("cleanupStatus").replaceChildren(cleanupContent(DATA.runs.find(r => r.run_id === state.run) ||
    (DATA.runs.length === 1 ? DATA.runs[0] : null)));
  const rows = filtered();
  renderKpis(rows); renderS1Threats(rows); renderSplit(rows); renderMatrix(rows); renderTable(rows); renderGaps(rows); renderS1Gaps(rows); renderHealth();
}

/* exports, built from the filtered rows */
function toCsv(rows){
  const cols = ["run_id", "scenario", "technique_id", "technique_name", "tactic", "ability_name",
    "wazuh_outcome", "s1_outcome", "outcome", "s1_assessment", "technique_match", "execution", "caldera_status",
    "rule_ids", "max_rule_level", "alert_mitre_ids", "s1_specific_indicators", "s1_indicator_techniques", "s1_technique_match", "s1_evidence_event_ids",
    "response", "time_to_alert_s", "collection_complete", "harness_alert_rule_ids", "run_utc"];
  const q = v => { v = v == null ? "" : String(v); return /[",\n]/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v; };
  return "﻿" + cols.join(",") + "\n" + rows.map(r => cols.map(c => q(r[c])).join(",")).join("\n");
}
function navLayer(rows, control){
  if (control === "s1"){   /* same rules as s1_navigator_layer in build_dashboard.py */
    const S = {specific_detection: 100, generic_detection: 75, telemetry_only: 40, no_detection_observed: 0, not_assessable: 0}, best = {};
    rows.forEach(r => { if (!r.technique_id || r.s1_assessment === "not_collected") return; const s = S[r.s1_outcome] || 0;
      if (!best[r.technique_id] || s > best[r.technique_id].score) best[r.technique_id] = {score: s,
        comment: (r.s1_outcome || "not_assessable") + "; S1 indicators: " + ((r.s1_specific_indicators || []).join(", ") || "none")}; });
    return JSON.stringify({name: "SentinelOne BAS coverage", domain: "enterprise-attack", versions: {layer: "4.5", navigator: "4.9.1", attack: "15"},
      gradient: {colors: ["#f0efec", "#86b6ef", "#2a78d6"], minValue: 0, maxValue: 100},
      techniques: Object.entries(best).map(([t, i]) => ({techniqueID: t, score: i.score, comment: i.comment, enabled: true}))}, null, 2);
  }
  const S = {detected_labelled: 100, detected_unlabelled: 75, telemetry_only: 40, missed: 0, not_assessable: 0}, best = {};
  rows.forEach(r => { if (!r.technique_id) return; const s = S[r.outcome] || 0;
    if (!best[r.technique_id] || s > best[r.technique_id].score) best[r.technique_id] = {score: s, comment: r.outcome + "; rules " + (r.rule_ids || "none")}; });
  return JSON.stringify({name: "Wazuh BAS coverage", domain: "enterprise-attack", versions: {layer: "4.5", navigator: "4.9.1", attack: "15"},
    gradient: {colors: ["#d03b3b", "#f0efec", "#2a78d6"], minValue: 0, maxValue: 100},
    techniques: Object.entries(best).map(([t, i]) => ({techniqueID: t, score: i.score, comment: i.comment, enabled: true}))}, null, 2);
}
function download(name, text, type){ const u = URL.createObjectURL(new Blob([text], {type})); const a = el("a"); a.href = u; a.download = name; document.body.append(a); a.click(); a.remove(); URL.revokeObjectURL(u); }

/* Build a standalone, printable document for both controls. Run data is inserted only as text nodes. */
function runReport(run){
  const rows = DATA.rows.filter(r => r.run_id === run.run_id);
  const spec = cardOf(run);
  const doc = document.implementation.createHTMLDocument("Run findings: " + run.run_id);
  doc.documentElement.lang = "en";
  const meta = doc.createElement("meta"); meta.setAttribute("charset","utf-8"); doc.head.prepend(meta);
  const add = (parent, tag, value) => {
    const node = doc.createElement(tag); if (value != null) node.textContent = String(value); parent.append(node); return node;
  };
  add(doc.head,"style","body{font:15px/1.5 system-ui,sans-serif;color:#182235;margin:3rem auto;padding:0 1rem;max-width:72rem}h1,h2{line-height:1.2}table{width:100%;border-collapse:collapse}td,th{text-align:left;vertical-align:top;padding:.55rem;border:1px solid #ccd1d8;overflow-wrap:anywhere}dt{font-weight:bold}dd{margin:0 0 .5rem}small{display:block}@media print{@page{size:landscape;margin:12mm}body{margin:0;padding:0;font-size:10pt}thead{display:table-header-group}tr{break-inside:avoid}}");
  const body = doc.body;
  add(body,"h1","Run findings: " + (spec?.name || run.scenario || run.run_id));
  const dl = add(body,"dl");
  for (const [key,value] of [
    ["Scenario objective (current catalogue)",spec?.evaluation_objective],
    ["Controls",run.s1 ? "Wazuh and SentinelOne" : "Wazuh (SentinelOne was not collected)"],["Run",run.run_id],["Operation",run.operation_id],["Endpoint",run.hosts?.join(", ")],
    ["Execution time (UTC)",run.execution_time],["Collection window (UTC)",[run.window_start,run.window_end].filter(Boolean).join(" to ")],
    ["Wazuh archive collection",run.archive_collection_status],
    ["Wazuh collection checks",compareIssues(run).join("; ") || "Saved checks passed; completeness is not guaranteed."],
    ["SentinelOne",s1Collection(run.s1)]
  ]){add(dl,"dt",key);add(dl,"dd",value || "Not recorded");}
  add(body,"h2","Findings");
  add(body,"p","Wazuh: " + plural(rows.length,"scored step") + "; " + rows.filter(hasMatchedAlert).length +
    " with a matched alert; " + rows.filter(hasExactTag).length + " with an exact ATT&CK tag; " +
    rows.filter(r => r.outcome === "telemetry_only").length + " logged without a matched alert.");
  if (run.s1){
    const s1 = o => rows.filter(r => s1Collected(r) && r.s1_outcome === o).length;
    add(body,"p","SentinelOne: " + s1ThreatText(run.s1) + "; " + plural(rows.filter(CONTROL.s1.detected).length,"step") +
      " with a linked indicator; " + s1("telemetry_only") + " seen without a specific indicator; " +
      s1("not_assessable") + " not assessable.");
  }
  if (rows.length){
    const table = add(body,"table"), head = add(add(table,"thead"),"tr"), tbody = add(table,"tbody");
    for (const title of ["Tested step","Execution","Wazuh evidence","SentinelOne evidence","Interpretation"]) add(head,"th",title).scope = "col";
    for (const r of rows){
      const tr = add(tbody,"tr"), step = add(tr,"td",r.ability_name || "Unnamed step");
      add(step,"small",[r.technique_id,r.run_utc].filter(Boolean).join(" · "));
      if (r.link_id) add(step,"small","Caldera link: " + r.link_id);
      add(tr,"td",executionText(r) || "Not recorded");
      const evidence = add(tr,"td"), rules = wazuhRules(r,true);
      if (hasMatchedAlert(r) && rules.length) rules.forEach(x => add(evidence,"div","Rule " + x.id + ": " + (x.description || "Description not saved")));
      else add(evidence,"div",evidenceKind(r));
      if (r.alert_mitre_ids) add(evidence,"small","Alert tags: " + String(r.alert_mitre_ids).replaceAll(";",", "));
      if (r.matched_archive_event_count != null) add(evidence,"small","Matched archive events: " + r.matched_archive_event_count);
      const s1 = add(tr,"td"), meaning = add(tr,"td");
      add(s1,"div",s1EvidenceKind(r));
      const indicators = [...(r.s1_specific_indicators || []), ...(r.s1_generic_indicators || [])];
      if (indicators.length) add(s1,"small","Indicators: " + indicators.join(", "));
      if (s1Named(r)) add(s1,"small","S1 names " + s1Named(r));
      if (r.s1_command_evidence === "matched") add(s1,"small","Process command matched");
      if (r.s1_evidence_event_ids?.length) add(s1,"small","Matched S1 events: " + r.s1_evidence_event_ids.length);
      add(meaning,"div","Wazuh: " + finding(r));
      add(meaning,"div","SentinelOne: " + s1Reason(r));
    }
  } else add(body,"p","No scored steps were saved for this run.");
  if (s1Threats(run.s1).length){
    add(body,"h2","SentinelOne threats");
    add(body,"p","A threat is not tied to one step, and one threat can cover several runs.");
    const table = add(body,"table"), head = add(add(table,"thead"),"tr"), tbody = add(table,"tbody");
    for (const title of ["Threat","Classification","Confidence","ATT&CK techniques named","Raised (UTC)","Raised when","Events in this run"]) add(head,"th",title).scope = "col";
    for (const t of s1Threats(run.s1)){
      const tr = add(tbody,"tr"), name = add(tr,"td",t.name || "Unnamed threat");
      add(name,"small","ID: " + t.id);
      for (const value of [t.classification,t.confidence,t.techniques && (t.techniques.join(", ") || "None"),t.created_at]) add(tr,"td",value || "Not saved");
      add(tr,"td",{new:"During this run",earlier:"Before this run",later:"After this run"}[t.timing] || "Unknown");
      add(tr,"td",t.event_count);
    }
  }
  add(body,"h2","Cleanup (unscored)");
  body.append(doc.importNode(cleanupContent(run),true));
  add(body,"h2","Limitations");
  add(body,"p","An alert or matching ATT&CK tag alone does not confirm the behaviour tested. No match means no matching evidence was found in the collected records. " + S1_NOTE + " This report does not establish prevention or a completed response.");
  return "<!doctype html>" + doc.documentElement.outerHTML;
}

/* run view */
const STATES = {running: ["wait", "Running"], done: ["ok", "Finished"], error: ["bad", "Finished with a problem"], unknown: ["wait", "No record of this run in the console"]};
let polling = null;
function setJob(kind, label, text){
  $("jobState").replaceChildren(icon(kind), document.createTextNode(label));
  const log = $("log"); log.textContent = text || ""; log.hidden = !text; log.scrollTop = log.scrollHeight;
}
function busy(on){ document.querySelectorAll(".launch").forEach(b => { b.disabled = on; }); $("liveDot").hidden = !on; }
function showJob(j){
  const [kind, label] = STATES[j.state] || ["wait", String(j.state)];
  setJob(kind, label + (j.scenario ? " · " + j.scenario : "") + (j.started ? " · started " + fmtStamp(j.started) : ""), (j.log || []).join("\n"));
  const note = $("logNote"); note.replaceChildren();
  if (j.state === "done") {
    const b = el("button", "btn", "View results"); b.type = "button"; b.onclick = () => { location.hash = "#results"; };
    note.append(el("span", null, "The results now include this run."), b);
  } else if (j.state === "error") note.append(el("span", null, "The run reported a problem; the last lines above say what. Check it before trusting its results."));
}
async function poll(job, live){
  try {
    const r = await fetch("api/status?job=" + encodeURIComponent(job)), j = await r.json();
    showJob(j);
    if (j.state === "running") { busy(true); setTimeout(() => poll(job, true), 2000); return; }
    busy(false); polling = null;
    if (live && j.state === "done") { location.hash = "#run"; setTimeout(() => location.reload(), 1500); }
  } catch (e) { busy(false); polling = null; setJob("bad", "Lost contact with the console", e.message); }
}
function follow(job){ if (polling === job) return; polling = job; poll(job, true); }
let checkedScenario = "", checkedFull = false;
async function preflight(scenario = checkedScenario, full = checkedFull, steps = null){
  checkedScenario = scenario; checkedFull = full;
  const box = $("pre");
  box.replaceChildren(checkRow("wait", "Checking", "Caldera and the endpoint's Caldera, Wazuh and SentinelOne agents"));
  let checks;
  try {
    const params = new URLSearchParams();
    if (scenario) params.set("scenario", scenario);
    if (full) params.set("full", "1");
    if (steps) steps.forEach(name => params.append("steps", name));
    const query = params.toString();
    const r = await fetch("api/preflight" + (query ? "?" + query : "")), j = await r.json();
    if (!r.ok) throw new Error(j.error || "HTTP " + r.status);
    checks = j.checks;
  }
  catch (e) { checks = [{name: "Lab check", ok: false, detail: e.message}]; }
  /* an optional check (SentinelOne) warns but never blocks a launch */
  box.replaceChildren(...checks.map(c => checkRow(c.ok ? "ok" : c.optional ? "warn" : "bad", c.name, c.detail)));
  $("preTime").textContent = "Checked " + new Date().toLocaleTimeString([], {hour: "2-digit", minute: "2-digit"});
  return checks;
}
function checkRow(kind, name, detail){ const row = el("div", "crow"); row.append(icon(kind), el("span", "cname", name), el("span", "cdetail", detail)); return row; }
async function launch(sp, chained = false, steps = null){
  const host = sp.target_host || DATA.default_host || "the configured Windows host";
  const group = sp.target_group || DATA.default_group || "the configured group";
  if (steps && !steps.length) { setJob("bad", "Select a stage", "Choose at least one APT29 stage."); return; }
  const label = steps ? `APT29 stages ${steps.map(name => name.split("-").pop()).join(", ")}` : chained ? "the full APT29 sequence (stages 1 to 4)" : (sp.name || sp.scenario);
  const selectedSpecs = steps?.map(name => DATA.scenarios.find(item => item.scenario === name)) || [];
  const target = steps ? [...new Set(selectedSpecs.map(item => item?.target_host).filter(Boolean))].join(" and ") : chained ? "SCRANTON and NASHUA" : `${host} (Caldera group ${group})`;
  const note = steps ? "Selected stages run in order. Stage 4 may reboot SCRANTON." : sp.launch_note || "This runs the scenario in the lab.";
  if (!confirm(`Launch ${label} on ${target}?\n\n${note}`)) return;
  setJob("wait", "Checking the lab before launch", "");
  const failed = (await preflight(sp.scenario, chained, steps)).filter(c => !c.ok && !c.optional);
  if (failed.length) { setJob("bad", "Not launched", failed.map(c => `${c.name}: ${c.detail}`).join("\n")); return; }
  try {
    const r = await fetch("api/launch", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({scenario: sp.scenario, chained, ...(steps ? {steps} : {})})});
    const j = await r.json();
    if (r.status === 409 && j.job) { follow(j.job); return; }
    if (!r.ok) throw new Error(j.error || "HTTP " + r.status);
    follow(j.job);
  } catch (e) { setJob("bad", "Launch failed", e.message); }
}
function showCmd(sp, chained = false, steps = null){
  if (steps && !steps.length) { setJob("bad", "Select a stage", "Choose at least one APT29 stage."); return; }
  const files = steps ? steps.map(name => `scenarios/${name}.json`).join(" ")
    : sp.file + (chained ? (sp.chain_steps || []).map(name => ` scenarios/${name}.json`).join("") : "");
  const flag = chained || steps ? "--collect-after-all" : "--collect";
  setJob("wait", "Command for " + (sp.name || sp.scenario), `Run in the collector folder on the lab laptop:\n\n    python bas.py run-scenario ${files} ${flag}\n\nIt collects Wazuh and SentinelOne for each operation and rebuilds this report.`);
}
function lastRun(sp){
  const runs = DATA.runs.filter(r => cardOf(r) === sp);
  if (!runs.length) return null;
  const latest = runs.map(r => r.run_id).sort().pop();
  const rows = DATA.rows.filter(r => r.run_id === latest);
  return rows.length ? rows : null;
}
function apt29StageLastRun(rows){
  const summary = el("div", "apt-stage-last");
  if (!rows) { summary.append(el("small", null, "Not run yet")); return summary; }
  const n = rows.length, alerts = rows.filter(hasMatchedAlert).length;
  const wazuhTelemetry = rows.filter(row => row.outcome === "telemetry_only").length;
  const commandMatches = rows.filter(row => row.s1_command_evidence === "matched").length;
  const linkedIndicators = rows.filter(CONTROL.s1.detected).length;
  const s1Collected = rows.some(row => row.s1_assessment !== "not_collected");
  const s1Assessable = rows.some(row => row.s1_outcome !== "not_assessable");
  summary.append(el("small", null, `Last run ${fmtTime(rows[0].run_utc)}`),
    segBar(rows, false, "wazuh"),
    el("small", null, `Wazuh: ${alerts} matched alerts; ${wazuhTelemetry} telemetry-only`),
    segBar(rows, false, "s1"),
    el("small", null, !s1Collected ? "S1: not collected" : !s1Assessable
      ? "S1: not assessable for this run"
      : `S1: ${commandMatches} of ${n} process commands matched; ${linkedIndicators} indicator-linked`));
  return summary;
}
function renderApt29Card(root){
  const order = [root.scenario, ...(root.chain_steps || [])];
  const stages = order.map(name => DATA.scenarios.find(item => item.scenario === name)).filter(Boolean);
  const card = el("details", "scard apt29"), title = el("summary", null, "APT29 S1"), choices = el("div", "apt-stages"), act = el("div", "act");
  title.append(el("span", "small", `${plural(stages.length, "stage")} on ${[...new Set(stages.map(s => s.target_host).filter(Boolean))].join(" and ")}`));
  card.append(title);
  stages.forEach((stage, index) => {
    const row = el("label", "apt-stage"), box = el("input"), details = el("div");
    box.type = "checkbox"; box.value = stage.scenario; box.checked = index < 3;
    const previous = lastRun(stage);
    details.append(el("strong", null, `Stage ${index + 1}: ${stage.name.replace(/^APT29 S1 Step [1-4] - /, "")}`),
      el("small", null, `${stage.target_host} · ${stage.target_group}`),
      apt29StageLastRun(previous));
    row.append(box, details); choices.append(row);
  });
  card.append(choices,
    el("p", "small", "Stages run in order. Stage 1 starts the Caldera agent for Stage 2, and Stage 2 starts the one for Stage 3. Stage 4 may reboot SCRANTON."));
  const button = el("button", SERVED ? "btn pri launch" : "btn", SERVED ? "Run selected APT29 stages" : "Show selected command");
  button.type = "button";
  button.onclick = () => {
    const selected = [...choices.querySelectorAll("input:checked")].map(input => input.value);
    return SERVED ? launch(root, false, selected) : showCmd(root, false, selected);
  };
  act.append(button); card.append(act); return card;
}
function renderScenarios(){
  const wrap = $("scn"); wrap.replaceChildren();
  (DATA.scenarios || []).forEach(sp => {
    if (sp.chain_steps?.length) { wrap.append(renderApt29Card(sp)); return; }
    if (/^apt29-s1-step-[2-4]$/.test(sp.scenario || "")) return;
    const card = el("div", "scard"), tags = el("div", "tags"), pills = el("div", "pills"), last = el("div", "last"), act = el("div", "act"), rows = lastRun(sp);
    (sp.tactics || []).forEach(t => tags.append(el("span", "tag", tacticName(t))));   // from the scenario's CALDERA export
    (sp.expected_techniques || []).forEach(t => pills.append(el("span", "pill", t)));
    if (rows) {
      const s1Saved = rows.some(r => r.s1_assessment !== "not_collected");
      last.append(el("div", "small", `Last run ${fmtTime(rows[0].run_utc)}`),
        segBar(rows, false, "wazuh"), el("div", "small", `Wazuh: ${rows.filter(hasMatchedAlert).length} of ${rows.length} steps with a matched alert`),
        segBar(rows, false, "s1"), el("div", "small", s1Saved
          ? `SentinelOne: ${rows.filter(CONTROL.s1.detected).length} of ${rows.length} steps with a linked indicator`
          : "SentinelOne: not collected for this run"));
    }
    else last.append(el("div", "small", "Not run yet"));
    const single = el("button", SERVED ? "btn pri launch" : "btn", SERVED ? "Launch" : "Show command");
    single.type = "button"; single.onclick = () => SERVED ? launch(sp) : showCmd(sp); act.append(single);
    card.append(el("h3", null, sp.name || sp.scenario));
    if (sp.local) card.append(el("div", "small", "Added on this laptop"));
    if (sp.target_host) card.append(el("div", "small", `Endpoint: ${sp.target_host} · Caldera group ${sp.target_group}`));
    if (sp.launch_note) card.append(el("p", "small", sp.launch_note));
    if (tags.childElementCount) card.append(tags);
    card.append(pills, last, act);
    wrap.append(card);
  });
}

/* Upload: preview a Caldera adversary YAML, then add it. The server checks the file both times.
   Everything from the file or from Caldera goes in as text, never as markup. */
let upTurn = 0;   // a newer file replaces an older preview that is still loading
function upNote(kind, text){ $("upNote").replaceChildren(...(text ? [icon(kind), el("span", null, text)] : [])); }
async function postScenario(action, yaml){
  const r = await fetch("api/scenario/" + action, {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({yaml})});
  const j = await r.json();
  if (!r.ok) throw new Error(j.error || "HTTP " + r.status);
  return j;
}
function uploadStep(step, index){
  const row = el("tr"), what = el("td"), tech = el("td", null, step.technique_id || "None"), more = el("details");
  what.append(el("div", "strong", step.name));
  if (step.description) what.append(el("div", "small", step.description));
  more.append(el("summary", "small", "Show command"));
  step.shells.forEach(s => {
    more.append(el("div", "small", `${s.shell} on ${s.platform}${s.timeout ? ` · stops after ${s.timeout} s` : ""}`), el("pre", "evid", s.command));
    if (s.cleanup.length) more.append(el("div", "small", "Cleanup"), el("pre", "evid", s.cleanup.join("\n")));
    else more.append(el("div", "small", "No cleanup command"));
    if (s.payloads.length) more.append(el("div", "small", "Payload files: " + s.payloads.join(", ")));
    const passes = s.parsers.flatMap(p => p.parserconfigs.map(c => c.source));
    if (passes.length) more.append(el("div", "small", "Passes on to later steps: " + passes.join(", ")));
  });
  what.append(more); tech.append(el("div", "small", step.technique_name));
  row.append(el("td", "num", index + 1), what, tech, el("td", null, tacticName(step.tactic)),
    el("td", null, step.on_caldera ? "Already there" : "Will be added"));
  return row;
}
function uploadPreview(found, yaml){
  const box = el("div"), table = el("table"), head = el("tr"), body = el("tbody"), thead = el("thead"), wrap = el("div", "tablewrap"), act = el("div", "actions");
  box.append(el("h3", null, found.name));
  if (found.description) box.append(el("p", "sub", found.description));
  found.warnings.forEach(text => { const line = el("p", "upline"); line.append(icon("warn"), el("span", null, text)); box.append(line); });
  ["#", "Step", "Technique", "Tactic", "On Caldera"].forEach(title => { const th = el("th", null, title); th.scope = "col"; head.append(th); });
  body.append(...found.steps.map(uploadStep));
  thead.append(head); table.append(thead, body); wrap.append(table);
  const add = el("button", "btn pri launch", "Add scenario"), cancel = el("button", "btn", "Cancel");
  add.type = cancel.type = "button"; add.disabled = polling !== null;
  add.onclick = () => addUpload(yaml, add);
  cancel.onclick = () => { upTurn++; upNote(); $("upPreview").replaceChildren(); };
  act.append(add, cancel);
  box.append(wrap, el("p", "sub", "These commands will run on the test PC. Read them before you add the scenario."), act);
  return box;
}
async function previewUpload(file){
  if (!file) return;
  const turn = ++upTurn;
  $("upPreview").replaceChildren();
  if (file.size > 1e6) { upNote("bad", "This file is over 1 MB, which is too large for a scenario"); return; }
  upNote("wait", `Checking ${file.name} against Caldera`);
  try {
    const yaml = await file.text(), {preview} = await postScenario("preview", yaml);
    if (turn !== upTurn) return;
    upNote(); $("upPreview").append(uploadPreview(preview, yaml));
  } catch (e) { if (turn === upTurn) upNote("bad", e.message); }
}
async function addUpload(yaml, button){
  const turn = ++upTurn;
  button.disabled = true; upNote("wait", "Adding the scenario to Caldera");
  try {
    const j = await postScenario("add", yaml);
    DATA.scenarios = j.scenarios; renderScenarios();
    if (turn !== upTurn) return;
    $("upPreview").replaceChildren(); upNote("ok", `${j.added} was added. Its card is in the list above.`);
  } catch (e) { if (turn === upTurn) { upNote("bad", e.message); button.disabled = false; } }
}
function initUpload(){
  const drop = $("upDrop"), input = $("upFile");
  $("upPanel").hidden = false;
  input.onchange = () => { previewUpload(input.files[0]); input.value = ""; };   // so the same file can be chosen again
  drop.ondragover = e => { e.preventDefault(); drop.classList.add("over"); };
  drop.ondragleave = () => drop.classList.remove("over");
  drop.ondrop = e => { e.preventDefault(); drop.classList.remove("over"); previewUpload(e.dataTransfer.files[0]); };
}
function renderRun(){
  if (DATA.live_reports){
    $("runMode").textContent = "Read-only mode: launching is off.";
    $("recheck").hidden = true;
    return;
  }
  $("runMode").textContent = SERVED
    ? "Each launch runs the scenario, then collects Wazuh and SentinelOne."
    : "This is a saved copy. To launch from here, start python bas.py serve-dashboard.";
  renderScenarios();
  if (!SERVED) {
    $("recheck").hidden = true;
    $("pre").replaceChildren(checkRow("wait", "Not connected", "Lab checks only work from serve-dashboard"));
    setJob("wait", "Idle", "");
    return;
  }
  initUpload();
  $("recheck").onclick = () => preflight();
  preflight();
  if (DATA.active_job) follow(DATA.active_job);
  else if (DATA.last_job) poll(DATA.last_job, false);
  else setJob("wait", "Idle", "");
}

/* Compare saved evidence only; no calls to the lab or changes to matcher verdicts. */
function compareOptions(select, entries, preferred){
  select.replaceChildren();
  for (const [value, label] of entries){
    const option = el("option", null, label); option.value = value; select.append(option);
  }
  select.disabled = !entries.length;
  if (entries.some(([value]) => value === preferred)) select.value = preferred;
}
function compareIssues(run){
  const issues = [];
  if (run.archive_collection_status !== "success" || run.partial_archive) issues.push("Wazuh archives not read in full");
  if (run.queue_alert_rule_ids?.length) issues.push("Wazuh agent queue warning");
  if (run.collection_complete !== true) issues.push("collection not confirmed complete");
  return issues;
}
function evidenceKind(row){
  if (hasMatchedAlert(row)) return "Matched alert";
  if (Number(row.matched_archive_event_count) > 0 || row.outcome === "telemetry_only") return "Telemetry only";
  if (!row.outcome || row.outcome === "not_assessable") return "Not assessable";
  return "No matching evidence";
}
function compareSteps(rows, scope){
  const groups = new Map();
  for (const row of rows){
    const key = JSON.stringify([scope, row.ability_id || row.ability_name || null, row.technique_id || null]);
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(row);
  }
  return groups;
}
function compareCell(group){
  const cell = el("td");
  if (!group.length) cell.textContent = "Step not present";
  for (const row of group){
    cell.append(el("strong", null, evidenceKind(row)));
    const parts = [executionText(row),
      row.matched_archive_event_count != null ? plural(Number(row.matched_archive_event_count), "log record") : ""];
    cell.append(el("span", "small", parts.filter(Boolean).join(" · ")));
    wazuhRules(row).forEach(rule => cell.append(el("div", "small", `Rule ${rule.id}: ${rule.description || "description not saved"}`)));
  }
  return cell;
}
function s1EvidenceKind(row){
  return !s1Collected(row) ? "Not collected" : COMMON_LABELS[row.s1_outcome] || "Not assessable";
}
function compareS1Cell(group){
  const cell = el("td");
  if (!group.length) cell.textContent = "Step not present";
  for (const row of group){
    cell.append(el("strong", null, s1EvidenceKind(row)));
    if (!s1Collected(row)) continue;
    const indicators = [...(row.s1_specific_indicators || []), ...(row.s1_generic_indicators || [])];
    if (indicators.length) cell.append(el("span", "small", "Indicators: " + indicators.join(", ")));
    if (s1Named(row)) cell.append(el("span", "small", "S1 names " + s1Named(row)));
    if (row.s1_command_evidence === "matched") cell.append(el("span", "small", "Process command matched"));
    cell.append(el("span", "small", s1Reason(row)));
  }
  return cell;
}
function comparisonChange(a, b, control, issues){
  if (!a.length || !b.length) return a.length ? "Only in earlier run" : "Only in later run";
  if (a.length !== 1 || b.length !== 1) return "Repeated step; review individually";
  if (issues.length || !a[0].ability_id || !b[0].ability_id ||
      [a[0], b[0]].some(r => r.execution !== "reported_success")) return "Comparison limited";
  if (control === "S1"){
    if ([a[0], b[0]].some(r => !s1Collected(r) || r.s1_outcome === "not_assessable"))
      return "Comparison limited";
    if (s1EvidenceKind(a[0]) !== s1EvidenceKind(b[0]))
      return s1EvidenceKind(a[0]) + " → " + s1EvidenceKind(b[0]);
    return "Same evidence category";
  }
  if ([a[0], b[0]].some(r => r.outcome === "not_assessable" || !r.outcome)) return "Comparison limited";
  if (evidenceKind(a[0]) !== evidenceKind(b[0])) return evidenceKind(a[0]) + " → " + evidenceKind(b[0]);
  if (a[0].rule_ids !== b[0].rule_ids) return "Matched rules changed";
  return "Same evidence category";
}
function renderComparison(base, later){
  const body = $("cmpBody"), note = $("cmpNotice");
  body.replaceChildren(); $("cmpPanel").hidden = !(base && later);
  if (!base || !later){
    note.textContent = "Choose two runs. If a scenario has only one run, run it again to compare.";
    return;
  }
  const issues = [];
  for (const [label, run] of [["Earlier run",base],["Later run",later]]){
    const health = compareIssues(run);
    if (health.length) issues.push(label + ": " + health.join(", ") + ".");
  }
  const sameScenario = runGroups.get(base.run_id) === runGroups.get(later.run_id);
  if (!sameScenario) issues.push("These are different scenarios, so their steps are listed but not compared.");
  if (base.hosts.length !== 1 || later.hosts.length !== 1 || base.hosts[0] !== later.hosts[0])
    issues.push("Endpoint differs or is unknown (" + (base.hosts.join(", ") || "unknown") + " / " + (later.hosts.join(", ") || "unknown") + ").");
  note.textContent = issues.length ? issues.join(" ") : "Both runs were on " + base.hosts[0] + ".";
  const left = compareSteps(DATA.rows.filter(r => r.run_id === base.run_id), sameScenario ? "" : base.run_id);
  const right = compareSteps(DATA.rows.filter(r => r.run_id === later.run_id), sameScenario ? "" : later.run_id);
  for (const key of new Set([...left.keys(), ...right.keys()])){
    const a = left.get(key) || [], b = right.get(key) || [], sample = a[0] || b[0];
    const step = el("th", null, sample.ability_name || "Unnamed step"), withS1 = [...a, ...b].some(s1Collected);
    step.scope = "rowgroup"; step.rowSpan = withS1 ? 2 : 1;   // named once for both controls
    step.append(el("span","small",sample.technique_id));
    const wazuh = el("tr");
    wazuh.append(step, el("td", null, "Wazuh"), compareCell(a), compareCell(b),
      el("td", null, comparisonChange(a, b, "Wazuh", issues)));
    body.append(wazuh);
    if (withS1){
      const s1 = el("tr");
      s1.append(el("td", null, "SentinelOne"),
        compareS1Cell(a), compareS1Cell(b), el("td", null, comparisonChange(a, b, "S1", issues)));
      body.append(s1);
    }
  }
  if (!body.children.length) note.textContent += " Neither run contains scored steps.";
}
function initCompare(){
  const scenario = $("cmpScenario"), baseline = $("cmpBase"), later = $("cmpLater");
  const eligible = DATA.runs.filter(r => r.execution_time && r.operation_id)
    .sort((a,b) => Date.parse(a.execution_time) - Date.parse(b.execution_time) || a.run_id.localeCompare(b.run_id));
  const groupKey = run => runGroups.get(run.run_id) || "run:" + run.run_id;
  const runsFor = key => eligible.filter(r => !key || groupKey(r) === key);
  const options = runs => runs.map(r => [r.run_id, [fmtTime(r.execution_time),
    groupLabels.get(groupKey(r)) || r.scenario, r.hosts.join(", "), String(r.operation_id).slice(0, 8)].filter(Boolean).join(" · ")]);
  const laterThan = (a,b) => a.operation_id !== b.operation_id &&
    Date.parse(a.execution_time) > Date.parse(b.execution_time);
  /* what the page picks by itself: a later run of the same scenario, on the same endpoint if there is one */
  const partner = (base, runs) => {
    const same = runs.filter(r => laterThan(r, base) && groupKey(r) === groupKey(base));
    return same.filter(r => r.hosts.join() === base.hosts.join()).at(-1) || same.at(-1);
  };
  const names = [...new Set(eligible.map(groupKey))].sort();
  compareOptions(scenario, [["", "All scenarios"],
    ...names.map(k => [k, groupLabels.get(k) || k])], "");
  function chooseLater(){
    const runs = runsFor(scenario.value), base = runs.find(r => r.run_id === baseline.value);
    const choices = base ? runs.filter(r => laterThan(r,base)) : [];
    const preferred = base && partner(base, choices);
    compareOptions(later, preferred || !choices.length ? options(choices) : [["", "Choose a run"], ...options(choices)], preferred?.run_id);
    later.onchange = () => renderComparison(base, choices.find(r => r.run_id === later.value));
    later.onchange();
  }
  function chooseBase(){
    const runs = runsFor(scenario.value);
    const comparable = runs.filter(base => runs.some(later => laterThan(later, base)));
    const choices = comparable.length ? comparable : runs;
    const onSameEndpoint = base => partner(base, runs)?.hosts.join() === base.hosts.join();
    const paired = choices.filter(base => partner(base, runs));
    compareOptions(baseline, options(choices), (paired.filter(onSameEndpoint).at(-1) || paired.at(-1) || choices.at(-1))?.run_id);
    chooseLater();
  }
  scenario.onchange = chooseBase; baseline.onchange = chooseLater; chooseBase();
}

/*__REPORT_CODE__*/

/* navigation and start-up */
function showView(){
  const requested = location.hash.slice(1);
  const v = ["compare", "run", "reports"].includes(requested) ? requested : "results";
  if (v === "reports") controlReports.show();
  else $("ctx").replaceChildren(...resultsContext);
  document.querySelectorAll(".view").forEach(x => x.classList.toggle("on", x.id === "view-" + v));
  document.querySelectorAll(".nav a").forEach(a => {
    a.classList.toggle("on", a.dataset.v === v);
    if (a.dataset.v === v) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
  });
}
addEventListener("hashchange", showView);
fill("fScenario", "All scenarios", [...groupLabels.keys()].sort((a,b) => groupLabels.get(a).localeCompare(groupLabels.get(b))),
  key => groupLabels.get(key));
syncRunFilters();
/* one outcome filter per control; S1 has no "no detection observed" but can be "not collected" */
fill("fOutcome", "All Wazuh outcomes", OUT, o => "Wazuh: " + SHARED_LABELS[o]);
fill("fS1Outcome", "All S1 outcomes", ["specific_detection", "generic_detection", "telemetry_only", "not_assessable", "not_collected"],
  o => "S1: " + (o === "not_collected" ? "Not collected" : COMMON_LABELS[o]));
$("fS1Outcome").onchange = e => { state.s1outcome = e.target.value; render(); };
$("fRun").onchange = e => {
  state.run = e.target.value;
  if (state.run) state.scenario = runGroups.get(state.run);
  syncRunFilters(); render();
};
$("fScenario").onchange = e => {
  state.scenario = e.target.value;
  if (!state.scenario) state.run = "";
  syncRunFilters({narrowRuns: true}); render();
};
$("fTactic").onchange = e => { state.tactic = e.target.value; updateAttackFilters(); render(); };
$("fTechnique").onchange = e => { state.technique = e.target.value; render(); };
$("fOutcome").onchange = e => { state.outcome = e.target.value; render(); };
$("search").oninput = e => { state.search = e.target.value; render(); };
$("clearFilters").onclick = () => {
  state.run = state.scenario = state.tactic = state.technique = state.outcome = state.s1outcome = state.search = "";
  ["fOutcome", "fS1Outcome", "search"].forEach(id => { $(id).value = ""; });
  syncRunFilters(); render();
};
$("dlReport").onclick = () => {
  const run = DATA.runs.find(x => x.run_id === state.run);
  if (run) download("findings-" + run.run_id.replace(/[^a-zA-Z0-9_.-]/g, "_") + ".html", runReport(run), "text/html;charset=utf-8");
};
$("dlCsv").onclick = () => download("results-combined.csv", toCsv(filtered()), "text/csv");
$("dlNav").onclick = () => download("navigator-wazuh.json", navLayer(filtered(), "wazuh"), "application/json");
$("dlNavS1").onclick = () => download("navigator-s1.json", navLayer(filtered(), "s1"), "application/json");
const hosts = [...new Set(DATA.rows.map(r => r.host).filter(Boolean))];
[["Control", DATA.control], ["Endpoint", hosts.join(", ") || "No runs yet"], ["Scored", `${plural(DATA.rows.length, "step")}, ${plural(DATA.runs.length, "run")}`]]
  .forEach(([k, v]) => $("ctx").append(el("dt", null, k), el("dd", null, v)));
const resultsContext = Array.from($("ctx").children);
const dashboardMode = DATA.live_reports ? "Live reports · Read-only" : SERVED ? "Live console" : "Static report";
$("sideFoot").append(el("b", null, dashboardMode), el("span", null, (DATA.live_reports ? "Opened " : "Updated ") + fmtTime(DATA.generated_at)));
OUT.forEach(o => { const dt = el("dt"); dt.append(badge(o, 16), document.createTextNode(SHARED_LABELS[o])); $("howto").append(dt, el("dd", null, SCALE_TEXT[o])); });
$("howto").append(el("dt", null, "SentinelOne"), el("dd", null, S1_NOTE));
initCompare(); showView(); render(); renderRun();
</script>
</body>
</html>
"""

if __name__ == "__main__":
    main()
