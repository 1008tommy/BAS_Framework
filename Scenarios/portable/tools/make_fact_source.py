"""Create an importable CALDERA source with this lab's seven required facts."""

import argparse
import getpass
import os
import uuid
from pathlib import Path

import yaml

from check_apt29 import HERE, read_json, validate_local


PASSWORD_TRAITS = ("pivot.auth.password", "profile_user_password")


def make_document(values):
    expected = [item["trait"] for item in read_json("facts.example.json")["facts"]]
    if set(values) != set(expected) or any(not isinstance(values[key], str) or not values[key] for key in expected):
        raise ValueError("All seven fact values must be nonempty strings")
    if not values["user.session.id"].isdigit():
        raise ValueError("user.session.id must be a number from `query user` on VM2")
    if not values["remote.file.share"].startswith("\\\\"):
        raise ValueError("remote.file.share must be a UNC path beginning with two backslashes")
    return {
        "id": str(uuid.uuid4()), "name": "APT29 S1 Lab Facts",
        "facts": [{"trait": trait, "value": values[trait], "score": 1} for trait in expected],
        "rules": [], "relationships": [],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=HERE / "local" / "apt29-s1-lab-facts.yml")
    args = parser.parse_args()
    try:
        validate_local()
        values = {}
        for item in read_json("facts.example.json")["facts"]:
            trait = item["trait"]
            if trait in PASSWORD_TRAITS:
                values[trait] = getpass.getpass(f"{trait}: ")
            else:
                default = item["value"] or ""
                entered = input(f"{trait} [{default}]: ").strip()
                values[trait] = entered or default
        document = make_document(values)
        output = args.output.expanduser().resolve()
        output.parent.mkdir(parents=True, exist_ok=True)
        data = yaml.safe_dump(document, sort_keys=False, allow_unicode=True)
        with os.fdopen(os.open(output, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w", encoding="utf-8") as stream:
            stream.write(data)
        print(f"Created CALDERA fact source: {output}")
        print(f"Source ID: {document['id']}; seven traits written; password values hidden")
    except (OSError, ValueError, EOFError) as exc:
        parser.exit(1, f"ERROR: {exc}\n")


if __name__ == "__main__":
    main()
