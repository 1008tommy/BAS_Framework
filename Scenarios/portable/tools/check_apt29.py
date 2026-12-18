"""Check the staged APT29 S1 definitions before packaging or installation."""

import argparse
import hashlib
import json
import re
from pathlib import Path, PurePosixPath

import yaml


HERE = Path(__file__).resolve().parent.parent
PORTABLE = HERE
SCENARIOS = HERE.parent
BASE_SHA256 = "5467470f50f17997630e504b5f77e9b0ebb58329c82482ac3bd6e41152573787"
PATCHED_SHA256 = "6c690cc2f0d480de66413b4845dd09d8d918cc766572fc46d93d0fcdf21a8776"


def normalized_text(raw):
    text = raw.decode("utf-8-sig").replace("\r\n", "\n")
    if "\r" in text:
        raise ValueError("Mixed or unsupported line endings")
    return text


def digest(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def read_json(name):
    return json.loads((HERE / "config" / name).read_text(encoding="utf-8"))


def file_sha256(path):
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(block)
    return value.hexdigest()


def source_text_sha256(path):
    """Hash source YAML consistently across LF and Windows CRLF checkouts."""
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def checked_path(base, relative):
    parts = PurePosixPath(relative).parts
    if not parts or ".." in parts or relative.startswith("/"):
        raise ValueError(f"Unsafe bundle path: {relative}")
    path = base.joinpath(*parts)
    if not path.resolve().is_relative_to(base.resolve()):
        raise ValueError(f"Path leaves bundle: {relative}")
    return path


def ability_object(path):
    document = yaml.safe_load(path.read_text(encoding="utf-8"))
    if isinstance(document, list):
        if len(document) != 1:
            raise ValueError(f"Expected one ability in {path}")
        return document[0]
    if isinstance(document, dict):
        return document
    raise ValueError(f"Invalid ability file: {path}")


def validate_local():
    manifest = read_json("manifest.json")
    sources = read_json("source-files.json")
    payloads = read_json("payload-requirements.json")
    stages = manifest["stages"]
    if len(stages) != 4:
        raise ValueError("Expected four adversary stages")
    expected = {}
    fact_traits = set()
    for stage in stages:
        export_path = checked_path(SCENARIOS, stage["export"])
        export_bytes = export_path.read_bytes()
        if source_text_sha256(export_path) != stage["sha256"]:
            raise ValueError(f"UI export hash mismatch: {export_path}")
        exported = yaml.safe_load(export_bytes.decode("utf-8"))
        if exported.get("id") != stage["adversary_id"]:
            raise ValueError(f"UI export adversary ID mismatch: {export_path}")
        fact_traits.update(re.findall(r"#\{([^}]+)\}", export_bytes.decode("utf-8")))
        profile_path = PORTABLE / "adversaries" / f"{stage['adversary_id']}.yml"
        profile = yaml.safe_load(profile_path.read_text(encoding="utf-8"))
        order = [item["id"] for item in stage["abilities"]]
        if (profile.get("id") != stage["adversary_id"]
                or profile.get("name") != stage["name"]
                or profile.get("atomic_ordering") != order
                or exported.get("atomic_ordering") != order):
            raise ValueError(f"Profile differs from manifest: {profile_path}")
        for item in stage["abilities"]:
            if item["id"] in expected:
                raise ValueError(f"Duplicate ability ID: {item['id']}")
            expected[item["id"]] = item["name"]
    records = sources["records"]
    if set(expected) != {item["id"] for item in records} or len(records) != len(expected):
        raise ValueError("Ability source records do not match the 30 ordered steps")
    declared = set()
    counts = {"custom": 0, "emu_plugin": 0}
    for record in records:
        ability_id = record["id"]
        if record["name"] != expected[ability_id]:
            raise ValueError(f"Ability name differs from export: {ability_id}")
        origin = record["origin"]
        counts[origin] += 1
        declared.update(record.get("declared_payloads", []))
        if origin == "custom":
            source_path = PurePosixPath(record["source_path"])
            if source_path.parts[:2] != ("data", "abilities"):
                raise ValueError(f"Unexpected custom ability path: {source_path}")
            relative = PurePosixPath(*source_path.parts[2:]).as_posix()
            path = checked_path(PORTABLE / "abilities", relative)
            if source_text_sha256(path) != record["sha256"]:
                raise ValueError(f"Custom ability hash mismatch: {ability_id}")
            ability = ability_object(path)
            if ability.get("id", ability.get("ability_id")) != ability_id or ability.get("name") != expected[ability_id]:
                raise ValueError(f"Custom ability content mismatch: {ability_id}")
        elif origin == "emu_plugin":
            if PurePosixPath(record["source_path"]).parts[:2] != ("plugins", "emu"):
                raise ValueError(f"Unexpected EMU ability path: {record['source_path']}")
        else:
            raise ValueError(f"Unknown ability origin: {origin}")
    if counts != {"custom": 12, "emu_plugin": 18}:
        raise ValueError(f"Unexpected ability origin counts: {counts}")
    if declared != {item["name"] for item in payloads["payloads"]}:
        raise ValueError("Payload requirements differ from ability declarations")
    for item in payloads["payloads"]:
        source_path = PurePosixPath(item["source_path"])
        if source_path.parts[:2] != ("plugins", "emu") and source_path.parts[:2] != ("plugins", "sandcat"):
            raise ValueError(f"Unexpected payload location: {source_path}")
        if ".." in source_path.parts:
            raise ValueError(f"Unsafe payload location: {source_path}")
        if item["name"] == "upload.ps1":
            if item["base_normalized_sha256"] != BASE_SHA256 or item["patched_normalized_sha256"] != PATCHED_SHA256:
                raise ValueError("Uploader patch hashes differ from the payload manifest")
    fact_template = read_json("facts.example.json")
    if fact_traits - {"server", "paw"} != {item["trait"] for item in fact_template["facts"]}:
        raise ValueError("Fact template differs from exported commands")
    fact_example = yaml.safe_load((HERE / "config" / "facts.example.yml").read_text(encoding="utf-8"))
    example_values = {item["trait"]: item["value"] or "example123"
                      for item in fact_template["facts"]}
    sample_facts = fact_example.get("facts", []) if isinstance(fact_example, dict) else []
    if (len(sample_facts) != len(example_values)
            or {item.get("trait"): item.get("value") for item in sample_facts} != example_values
            or any(item.get("score") != 1 for item in sample_facts)
            or fact_example.get("rules") != []
            or fact_example.get("relationships") != []):
        raise ValueError("Shareable fact source must match lab defaults and use example123 for both passwords")
    return counts, len(expected), len(declared)


def validate_emu(root):
    records = read_json("source-files.json")["records"]
    failures = []
    for record in records:
        if record["origin"] != "emu_plugin":
            continue
        path = checked_path(root, record["source_path"])
        if not path.is_file():
            failures.append(f"missing: {record['source_path']}")
        elif source_text_sha256(path) != record["sha256"]:
            failures.append(f"different hash: {record['source_path']}")
    return failures


def validate_payloads(root):
    failures = []
    for item in read_json("payload-requirements.json")["payloads"]:
        path = checked_path(root, item["source_path"])
        if path.is_symlink() or not path.is_file():
            failures.append(f"missing payload: {item['source_path']}")
        elif path.stat().st_size == 0:
            failures.append(f"empty payload: {item['source_path']}")
        elif item["name"] == "upload.ps1":
            try:
                if digest(normalized_text(path.read_bytes())) != PATCHED_SHA256:
                    failures.append(f"uploader differs from tested AgentPaw patch: {item['source_path']}")
            except (UnicodeError, ValueError):
                failures.append(f"cannot read uploader as UTF-8: {item['source_path']}")
    return failures


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--caldera-root", type=Path,
                        help="Also compare the 18 EMU ability files with this CALDERA checkout")
    args = parser.parse_args()
    counts, steps, payloads = validate_local()
    print(f"Bundle definitions valid: {steps} steps, 4 adversaries, {counts['custom']} custom abilities, {counts['emu_plugin']} EMU references")
    staged = len(read_json("portable-payloads.json")["payloads"])
    print(f"Declared payload names: {payloads}; {staged} bundled, {payloads - staged} checked on the destination")
    if args.caldera_root:
        root = args.caldera_root.expanduser().resolve()
        failures = validate_emu(root)
        if failures:
            raise SystemExit("EMU reference check failed:\n" + "\n".join(failures))
        print("EMU reference check passed: 18/18 files match the source server hashes")


if __name__ == "__main__":
    main()
