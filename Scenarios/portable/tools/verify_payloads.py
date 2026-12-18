"""Check every payload required by the four APT29 stages on a CALDERA server.

This checks presence and nonempty files. Only the edited upload.ps1 has a
version-specific content check; other payload contents need separate review.
"""

import argparse
from pathlib import Path

from check_apt29 import read_json, validate_local, validate_payloads


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--caldera-root", required=True, type=Path,
                        help="Path to the destination CALDERA checkout")
    args = parser.parse_args()
    try:
        validate_local()  # Confirm the inventory still matches all four stages.
        root = args.caldera_root.expanduser().resolve()
        requirements = read_json("payload-requirements.json")["payloads"]
        failures = validate_payloads(root)
    except (OSError, ValueError, KeyError) as exc:
        parser.exit(1, f"ERROR: {exc}\n")

    print(f"APT29 payload check: {len(requirements)} required")
    for item in requirements:
        location = item["source_path"]
        issue = next((failure for failure in failures if failure.endswith(location)), None)
        print(f"{'FAIL' if issue else 'OK  '} {item['name']}: {issue or location}")
    if failures:
        parser.exit(1, f"{len(failures)} payload requirement(s) failed.\n")
    print("All required payloads are present; only upload.ps1 content was verified.")


if __name__ == "__main__":
    main()
