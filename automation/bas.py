"""Single command entry point for collection, scenarios, and reports."""

import importlib
import sys
from pathlib import Path


COMMANDS = {
    "collect": ("collection.collect_controls", "List CALDERA operations or collect Wazuh and S1"),
    "collect-wazuh": ("collection.collect_operation", "Collect Wazuh for a finished operation"),
    "score-wazuh": ("collection.match_results", "Rescore saved Wazuh evidence"),
    "collect-s1": ("collection.collect_s1", "Collect S1 for a finished operation or saved run"),
    "correlate-s1": ("collection.correlate_s1", "Rebuild S1 ability correlation from saved files"),
    "merge-results": ("collection.correlate_s1", "Refresh the combined results CSV"),
    "run-scenario": ("collection.run_scenario", "Launch a small lab scenario"),
    "build-dashboard": ("reporting.build_dashboard", "Build the offline dashboard"),
    "serve-dashboard": ("reporting.serve_dashboard", "Start the local dashboard"),
}


def main(argv=None):
    arguments = list(sys.argv[1:] if argv is None else argv)
    if not arguments or arguments[0] in {"-h", "--help"}:
        print("Usage: python bas.py <command> [options]\n")
        for name, (_, description) in COMMANDS.items():
            print(f"  {name:<17} {description}")
        print("\nRun 'python bas.py <command> --help' for command options.")
        return 0 if arguments else 2
    name = arguments[0]
    if name not in COMMANDS:
        print(f"Unknown command: {name}. Run 'python bas.py --help'.", file=sys.stderr)
        return 2
    module = importlib.import_module(COMMANDS[name][0])
    original_argv = sys.argv
    try:
        sys.argv = [f"{Path(original_argv[0]).name} {name}", *arguments[1:]]
        entrypoint = module.merge_main if name == "merge-results" else module.main
        return entrypoint()
    finally:
        sys.argv = original_argv


if __name__ == "__main__":
    raise SystemExit(main())
