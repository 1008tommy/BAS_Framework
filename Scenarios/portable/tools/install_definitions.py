"""Install the reviewed APT29 S1 ability and adversary definitions.

The default is a dry run. --apply copies only 12 custom ability YAML files and
four adversary YAML files. It never copies payloads, facts, or EMU plugin files.
"""

import argparse
import shutil
from pathlib import Path, PurePosixPath

import yaml

from check_apt29 import HERE, PORTABLE, checked_path, read_json, validate_emu, validate_local


def same_profile_with_caldera_id(source, destination):
    expected = yaml.safe_load(source.read_text(encoding="utf-8"))
    current = yaml.safe_load(destination.read_text(encoding="utf-8"))
    if not isinstance(expected, dict) or not isinstance(current, dict):
        return False
    current = dict(current)
    if "adversary_id" in current:
        if current.pop("adversary_id") != expected.get("id"):
            return False
        current.setdefault("id", expected["id"])
    return current == expected


def profile_difference_keys(source, destination):
    expected = yaml.safe_load(source.read_text(encoding="utf-8"))
    current = yaml.safe_load(destination.read_text(encoding="utf-8"))
    if not isinstance(expected, dict) or not isinstance(current, dict):
        return "cannot parse both profiles as mappings"
    return ", ".join(sorted(key for key in set(expected) | set(current)
                             if expected.get(key) != current.get(key))) or "serialization differs"


def transfers(root):
    manifest = read_json("manifest.json")
    sources = read_json("source-files.json")
    items = []
    for record in sources["records"]:
        if record["origin"] != "custom":
            continue
        relative = PurePosixPath(record["source_path"])
        if relative.parts[:2] != ("data", "abilities"):
            raise ValueError(f"Unexpected custom ability path: {relative}")
        destination = checked_path(root, record["source_path"])
        source = checked_path(PORTABLE / "abilities", PurePosixPath(*relative.parts[2:]).as_posix())
        items.append((source, destination))
    for stage in manifest["stages"]:
        filename = stage["adversary_id"] + ".yml"
        items.append((PORTABLE / "adversaries" / filename, root / "data" / "adversaries" / filename))
    return items


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--caldera-root", type=Path, required=True)
    parser.add_argument("--apply", action="store_true", help="Copy definitions after all checks pass")
    args = parser.parse_args()
    root = args.caldera_root.expanduser().resolve()
    if not (root / "app").is_dir():
        parser.error(f"Not a CALDERA checkout: {root}")
    validate_local()
    mismatches = validate_emu(root)
    if mismatches:
        raise SystemExit("EMU plugin does not match the tested source:\n" + "\n".join(mismatches))
    pending = []
    conflicts = []
    already = 0
    for source, destination in transfers(root):
        if not destination.exists():
            pending.append((source, destination))
        elif destination.is_file() and (source.read_bytes() == destination.read_bytes()
                                        or (destination.parent.name == "adversaries"
                                            and same_profile_with_caldera_id(source, destination))):
            already += 1
        else:
            detail = (f" ({profile_difference_keys(source, destination)})"
                      if destination.is_file() and destination.parent.name == "adversaries" else "")
            conflicts.append(f"{destination}{detail}")
    if conflicts:
        raise SystemExit("Existing destination files differ; nothing copied:\n" +
                         "\n".join(str(path) for path in conflicts))
    print(f"Definition check passed: 18 EMU abilities match, {len(pending)} files to copy, {already} already present")
    if args.apply:
        for source, destination in pending:
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, destination)
        print(f"Copied {len(pending)} definition files. Restart CALDERA after completing payload and fact setup.")
    else:
        print("Dry run only. Add --apply to copy the 12 custom abilities and four adversaries.")
    print("Payload bytes and fact values are not included in this definitions installer.")


if __name__ == "__main__":
    main()
