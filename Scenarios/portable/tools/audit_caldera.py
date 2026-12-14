"""Inventory the original CALDERA ability files for the APT29 S1 exports.

The default report contains metadata only. With --export-dir, the tool also
copies matching ability YAML files for manual review. It never copies separate
payload files, fact sources, or operation results.
"""

import argparse
import hashlib
import json
import shutil
from pathlib import Path

import yaml


def file_hash(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def ability_objects(document):
    if isinstance(document, list):
        return [item for item in document if isinstance(item, dict)]
    if isinstance(document, dict):
        return [document]
    return []


def payload_names(ability):
    names = set()
    executors = ability.get("executors") or []
    if isinstance(executors, dict):
        executors = executors.values()
    for executor in executors:
        if not isinstance(executor, dict):
            continue
        declared = executor.get("payloads") or []
        if isinstance(declared, str):
            declared = [declared]
        for name in declared:
            if isinstance(name, str):
                names.add(name)
    for platform in (ability.get("platforms") or {}).values():
        if not isinstance(platform, dict):
            continue
        for executor in platform.values():
            if not isinstance(executor, dict):
                continue
            declared = executor.get("payloads") or []
            if isinstance(declared, str):
                declared = [declared]
            for name in declared:
                if isinstance(name, str):
                    names.add(name)
    return sorted(names)


def candidate_ability_roots(root):
    yield root / "data" / "abilities"
    plugins = root / "plugins"
    if plugins.is_dir():
        for plugin in plugins.iterdir():
            if plugin.is_dir():
                yield plugin / "data" / "abilities"


def inventory(root, manifest):
    expected = {
        ability["id"]: ability["name"]
        for stage in manifest["stages"]
        for ability in stage["abilities"]
    }
    matches = {ability_id: [] for ability_id in expected}
    for directory in candidate_ability_roots(root):
        if not directory.is_dir():
            continue
        for pattern in ("*.yml", "*.yaml"):
            for path in directory.rglob(pattern):
                if path.stem in expected:
                    matches[path.stem].append(path)

    payload_locations = {}
    for directory in [root / "data" / "payloads"] + list((root / "plugins").glob("*/payloads")):
        if directory.is_dir():
            for path in directory.rglob("*"):
                if path.is_file():
                    payload_locations.setdefault(path.name, []).append(path)

    findings = []
    for ability_id, expected_name in expected.items():
        candidates = []
        for path in sorted(matches[ability_id]):
            entry = {"path": str(path.relative_to(root)), "sha256": file_hash(path)}
            try:
                objects = ability_objects(yaml.safe_load(path.read_text(encoding="utf-8")))
                ability = next((item for item in objects if item.get("id", item.get("ability_id")) == ability_id), None)
                if ability is None:
                    entry["error"] = "Filename matches, but the file contains no matching ability ID"
                else:
                    entry["name"] = ability.get("name")
                    entry["name_matches_export"] = ability.get("name") == expected_name
                    declared = payload_names(ability)
                    entry["declared_payloads"] = [
                        {"name": name,
                         "locations": [str(item.relative_to(root)) for item in payload_locations.get(Path(name).name, [])]}
                        for name in declared
                    ]
            except (OSError, UnicodeError, yaml.YAMLError) as exc:
                entry["error"] = f"Could not parse ability: {type(exc).__name__}"
            candidates.append(entry)
        findings.append({"id": ability_id, "expected_name": expected_name, "candidates": candidates})

    return {
        "schema_version": 1,
        "caldera_root": str(root),
        "expected_ability_count": len(expected),
        "found_ability_count": sum(bool(item["candidates"]) for item in findings),
        "ambiguous_ability_ids": [item["id"] for item in findings if len(item["candidates"]) > 1],
        "missing_ability_ids": [item["id"] for item in findings if not item["candidates"]],
        "abilities": findings,
        "note": "Metadata inventory only. This does not validate commands, source facts, endpoint tools, or safe redistribution.",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--caldera-root", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, default=Path(__file__).resolve().parent.parent / "config" / "manifest.json")
    parser.add_argument("--output", type=Path, help="Write the metadata-only JSON report here")
    parser.add_argument("--export-dir", type=Path,
                        help="If all 30 ability definitions match, copy only their YAML files into this new directory and ZIP it")
    args = parser.parse_args()
    root = args.caldera_root.expanduser().resolve()
    if not (root / "app").is_dir():
        parser.error(f"Not a CALDERA checkout: {root}")
    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    report = inventory(root, manifest)
    print(f"Ability files found: {report['found_ability_count']}/{report['expected_ability_count']}")
    print(f"Missing ability IDs: {len(report['missing_ability_ids'])}")
    print(f"Ambiguous ability IDs: {len(report['ambiguous_ability_ids'])}")
    declared = [payload for ability in report["abilities"] for candidate in ability["candidates"]
                for payload in candidate.get("declared_payloads", [])]
    print(f"Declared payload references: {len(declared)}; unresolved: {sum(not p['locations'] for p in declared)}")
    if args.output:
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote metadata report: {args.output}")
    if args.export_dir:
        invalid = [item["id"] for item in report["abilities"]
                   if len(item["candidates"]) != 1
                   or item["candidates"][0].get("error")
                   or not item["candidates"][0].get("name_matches_export")]
        if invalid:
            raise SystemExit(f"Source export stopped: {len(invalid)} ability IDs are missing, ambiguous, invalid, or have a different name. Review the audit report first.")
        export_dir = args.export_dir.expanduser().resolve()
        if export_dir.exists() or export_dir.with_suffix(".zip").exists():
            raise SystemExit(f"Export destination already exists: {export_dir} or its ZIP. Choose a new name.")
        for item in report["abilities"]:
            relative = Path(item["candidates"][0]["path"])
            destination = export_dir / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(root / relative, destination)
        shutil.copy2(args.manifest, export_dir / "manifest.json")
        (export_dir / "server-audit.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        archive = shutil.make_archive(str(export_dir), "zip", root_dir=export_dir)
        print(f"Copied 30 ability YAML files and metadata into: {archive}")
        print("No separate payload bytes or fact-source files were copied. Review ability YAML for embedded credentials before sharing.")


if __name__ == "__main__":
    main()
