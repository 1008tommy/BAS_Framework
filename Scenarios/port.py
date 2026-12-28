"""Package, verify, and install all CALDERA lab scenarios together.

Run ``package`` on the source computer and ``install`` from the extracted ZIP
on the destination CALDERA server. Installation is a dry run unless --apply is
given. Only the edited APT29 uploader is packaged; private facts stay local.
"""

import argparse
import getpass
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import uuid
import zipfile
from pathlib import Path

import yaml
from portable.tools import check_apt29 as apt29


HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
PORTABLE = HERE / "portable"
TOOLS = PORTABLE / "tools"
CONFIG = PORTABLE / "config"
MANIFEST = "port-manifest.json"
PAYLOAD_DIR = PORTABLE / "required-payloads" / "apt29"
# Generated Sandcat binaries and the lab certificate are destination-specific.
REFERENCE_PAYLOADS = ("Get-Screenshot.ps1", "Modified-SysInternalsSuite.zip",
                      "monkey.png", "rar.exe", "upload.ps1")
PASSWORD_TRAITS = ("pivot.auth.password", "profile_user_password")


def run(script, *args):
    subprocess.run([sys.executable, str(script), *map(str, args)], check=True)


def files_for_package(include_payloads):
    selected = [HERE / "port.py", HERE / "README.md", HERE / "endpoint" / "prepare-windows-lab.ps1"]
    selected += sorted((HERE / "exports").glob("*.yaml"))
    selected.append(PORTABLE / "required-payloads" / "lab-note.ps1")
    if include_payloads:
        selected += sorted(PAYLOAD_DIR.iterdir())
    selected += sorted((PORTABLE / "abilities").rglob("*.yml"))
    selected += sorted((PORTABLE / "adversaries").glob("*.yml"))
    selected += sorted((PORTABLE / "sources").glob("*.yml"))
    selected += [PORTABLE / name for name in ("README.md", "requirements.txt")]
    selected += [TOOLS / name for name in (
        "check_bundle.py", "install_bundle.py", "check_apt29.py", "install_definitions.py",
        "install_uploader.py",
    )]
    selected += [CONFIG / name for name in (
        "manifest.json", "source-files.json", "payload-requirements.json", "portable-payloads.json",
        "apt29-payload-reference.json", "facts.example.json", "facts.example.yml",
    )]
    for path in selected:
        if not path.is_file() or path.is_symlink():
            raise ValueError(f"Missing or unsafe package file: {path}")
    return selected


def package(output, include_payloads, force=False):
    run(TOOLS / "check_bundle.py")
    run(TOOLS / "check_apt29.py")
    recorded = read_payload_reference(CONFIG / "apt29-payload-reference.json")
    if recorded["upload.ps1"] != apt29.file_sha256(PAYLOAD_DIR / "upload.ps1"):
        raise ValueError("Bundled upload.ps1 differs from the original server reference")
    if include_payloads:
        run(TOOLS / "install_uploader.py", "check-files", "--source-dir", PAYLOAD_DIR)
    files = files_for_package(include_payloads)
    output = output.expanduser().resolve()
    if output.exists() and not force:
        raise ValueError(f"Output already exists: {output}; use --force to replace it")
    output.parent.mkdir(parents=True, exist_ok=True)
    records = {"Scenarios/" + path.relative_to(HERE).as_posix(): apt29.file_sha256(path) for path in files}
    manifest = {"schema_version": 2, "files": records,
                "includes_private_facts": False,
                "includes_apt29_payloads": include_payloads}
    with tempfile.NamedTemporaryFile(dir=output.parent, prefix=".caldera-scenarios-", suffix=".zip", delete=False) as temp:
        temporary = Path(temp.name)
    try:
        with zipfile.ZipFile(temporary, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            for path in files:
                archive.write(path, "Scenarios/" + path.relative_to(HERE).as_posix())
            archive.writestr("Scenarios/" + MANIFEST, json.dumps(manifest, indent=2) + "\n")
        os.chmod(temporary, 0o600)
        temporary.replace(output)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise
    print(f"Packaged 10 adversary profiles and 32 custom abilities: {output}")
    if include_payloads:
        payload_count = len(json.loads((CONFIG / "portable-payloads.json").read_text(encoding="utf-8"))["payloads"])
        print(f"Included {payload_count} edited APT29 payload; the other required payloads must be provisioned on CALDERA.")
    else:
        print("APT29 payloads omitted; its profiles cannot run until the required payloads are staged on CALDERA.")
    print("APT29 fact values excluded; provide --facts-file on the new server.")


def verify():
    manifest_path = HERE / MANIFEST
    if not manifest_path.is_file():
        raise ValueError("No port manifest found. Extract the packaged ZIP before installing")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    files = manifest.get("files")
    if manifest.get("schema_version") != 2 or not isinstance(files, dict):
        raise ValueError("Invalid port manifest")
    if not isinstance(manifest.get("includes_apt29_payloads"), bool) or manifest.get("includes_private_facts") is not False:
        raise ValueError("Invalid payload setting in port manifest")
    for name, digest in files.items():
        path = ROOT / name
        if not path.resolve().is_relative_to(HERE) or not path.is_file() or path.is_symlink():
            raise ValueError(f"Missing or unsafe package member: {name}")
        if apt29.file_sha256(path) != digest:
            raise ValueError(f"Package member changed: {name}")
    print(f"Package verified: {len(files)} files match the manifest")
    return manifest


def fact_transfer(root, source, apply):
    if source is None:
        print("APT29 fact source not installed. Create it with 'port.py facts' or pass --facts-file.")
        return
    source = source.expanduser().resolve()
    if not source.is_file():
        raise ValueError(f"Fact source missing: {source}")
    document = yaml.safe_load(source.read_text(encoding="utf-8"))
    expected = {item["trait"] for item in json.loads((CONFIG / "facts.example.json").read_text(encoding="utf-8"))["facts"]}
    facts = document.get("facts", []) if isinstance(document, dict) else []
    values = {item.get("trait"): item.get("value") for item in facts if isinstance(item, dict)}
    if len(facts) != len(expected) or set(values) != expected or any(not isinstance(v, str) or not v or v == "example123" for v in values.values()):
        raise ValueError("APT29 fact source must contain all seven real lab values")
    source_id = document.get("id") if isinstance(document, dict) else None
    if not isinstance(source_id, str) or not source_id or "/" in source_id or "\\" in source_id or source_id in (".", ".."):
        raise ValueError("Invalid APT29 fact source ID")
    destination = root / "data" / "sources" / (source_id + ".yml")
    if destination.exists() and (not destination.is_file() or source.read_bytes() != destination.read_bytes()):
        raise ValueError(f"Existing fact source differs: {destination}")
    print(f"APT29 fact source check passed: {destination.name}")
    if apply and not destination.exists():
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, destination)
        destination.chmod(0o600)


def make_fact_document(values):
    expected = [item["trait"] for item in apt29.read_json("facts.example.json")["facts"]]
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


def create_facts(output):
    apt29.validate_local()
    values = {}
    for item in apt29.read_json("facts.example.json")["facts"]:
        trait = item["trait"]
        if trait in PASSWORD_TRAITS:
            values[trait] = getpass.getpass(f"{trait}: ")
        else:
            default = item["value"] or ""
            entered = input(f"{trait} [{default}]: ").strip()
            values[trait] = entered or default
    document = make_fact_document(values)
    output = (output or PORTABLE / "local" / "apt29-s1-lab-facts.yml").expanduser().resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    data = yaml.safe_dump(document, sort_keys=False, allow_unicode=True)
    with os.fdopen(os.open(output, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w", encoding="utf-8") as stream:
        stream.write(data)
    print(f"Created CALDERA fact source: {output}")
    print(f"Source ID: {document['id']}; seven traits written; password values hidden")


def read_payload_reference(path):
    document = json.loads(path.expanduser().resolve().read_text(encoding="utf-8"))
    if not isinstance(document, dict):
        raise ValueError(f"Invalid APT29 payload reference: {path}")
    recorded = document.get("files")
    if (document.get("schema_version") != 1 or document.get("algorithm") != "sha256"
            or not isinstance(recorded, dict) or set(recorded) != set(REFERENCE_PAYLOADS)
            or any(not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value)
                   for value in recorded.values())):
        raise ValueError(f"Invalid APT29 payload reference: {path}")
    return recorded


def payloads(root, write_reference=None, reference=None):
    """Check required paths, then compare reusable payload bytes when requested."""
    root = root.expanduser().resolve()
    if not (root / "app").is_dir():
        raise ValueError(f"Not a CALDERA checkout: {root}")
    apt29.validate_local()
    requirements = apt29.read_json("payload-requirements.json")["payloads"]
    paths = {item["name"]: item["source_path"] for item in requirements}
    failures = apt29.validate_payloads(root)
    print(f"APT29 payload check: {len(requirements)} required")
    for item in requirements:
        location = item["source_path"]
        issue = next((failure for failure in failures if failure.endswith(location)), None)
        print(f"{'FAIL' if issue else 'OK  '} {item['name']}: {issue or location}")
    if failures:
        raise ValueError(f"{len(failures)} payload requirement(s) failed")
    hashes = {name: apt29.file_sha256(apt29.checked_path(root, paths[name])) for name in REFERENCE_PAYLOADS}
    if write_reference:
        output = write_reference.expanduser().resolve()
        document = {"schema_version": 1, "algorithm": "sha256", "files": hashes}
        with output.open("x", encoding="utf-8") as stream:
            json.dump(document, stream, indent=2)
            stream.write("\n")
        output.chmod(0o600)
        print(f"Saved reusable payload hashes: {output}")
    else:
        reference = reference or CONFIG / "apt29-payload-reference.json"
        recorded = read_payload_reference(reference)
        print(f"Comparing reusable payloads with: {reference}")
        mismatches = []
        for name in REFERENCE_PAYLOADS:
            matched = hashes[name] == recorded[name]
            print(f"{'MATCH' if matched else 'DIFFERENT'} {name}")
            if not matched:
                mismatches.append(name)
        if mismatches:
            raise ValueError(f"{len(mismatches)} reusable payload(s) differ from the reference")
        print("All five reusable payloads match the reference byte for byte")
    print("Generated Sandcat agents and the lab PFX are checked for presence, not hash equality.")


def is_windows_x64_executable(path):
    """Check the PE header before reusing a generated Sandcat binary."""
    with path.open("rb") as stream:
        dos = stream.read(64)
        if len(dos) < 64 or dos[:2] != b"MZ":
            return False
        pe_offset = int.from_bytes(dos[0x3c:0x40], "little")
        if not 64 <= pe_offset <= 16 * 1024 * 1024:
            return False
        stream.seek(pe_offset)
        header = stream.read(26)
    return (len(header) == 26 and header[:4] == b"PE\0\0"
            and header[4:6] == b"\x64\x86" and header[24:26] == b"\x0b\x02")


def stage_sandcat_copy(root, apply):
    """Stage Step 1's renamed agent from this server's existing Windows agent."""
    source = apt29.checked_path(root, "plugins/sandcat/payloads/sandcat.go-windows")
    destination = apt29.checked_path(root, "plugins/emu/payloads/apt29-lab-sandcat.scr")
    if source.is_symlink() or destination.is_symlink():
        raise ValueError("Sandcat payload path is a symbolic link")
    if destination.exists() and not destination.is_file():
        raise ValueError(f"Renamed Sandcat destination is not a file: {destination}")
    if not source.is_file():
        print("Sandcat Windows binary is missing; build or stage it before APT29 Step 1")
        return "missing"
    if not is_windows_x64_executable(source):
        raise ValueError(f"Sandcat source is not a Windows x64 PE executable: {source}")
    expected_hash = apt29.file_sha256(source)
    if destination.exists():
        if apt29.file_sha256(destination) == expected_hash:
            print("Renamed Sandcat payload already matches the destination server's agent")
            return "present"
        print("Renamed Sandcat payload differs from the current agent; left unchanged for review")
        return "different"
    print("Renamed Sandcat payload: copy from this server's Windows agent" + ("" if apply else " (dry run)"))
    if apply:
        destination.parent.mkdir(parents=True, exist_ok=True)
        with source.open("rb") as origin, destination.open("xb") as target:
            shutil.copyfileobj(origin, target)
        if apt29.file_sha256(destination) != expected_hash:
            destination.unlink()
            raise ValueError("Copied Sandcat payload failed verification")
    return "copy"


def install(root, apply, facts_file, upgrade, definitions_only=False):
    manifest = verify() if (HERE / MANIFEST).is_file() else None
    include_payloads = (manifest["includes_apt29_payloads"] if manifest else True) and not definitions_only
    root = root.expanduser().resolve()
    if not (root / "app").is_dir():
        raise ValueError(f"Not a CALDERA checkout: {root}")
    if not (root / "plugins" / "emu" / "hook.py").is_file():
        raise ValueError("EMU plugin is missing. Install and enable a compatible EMU plugin first")
    if not (root / "plugins" / "sandcat" / "hook.py").is_file():
        raise ValueError("Sandcat plugin is missing. Install and enable Sandcat first")
    fact_source = facts_file
    # Complete all checks before the first copy.
    run(TOOLS / "install_bundle.py", "--caldera-root", root, "--dry-run", *(["--upgrade"] if upgrade else []))
    run(TOOLS / "install_definitions.py", "--caldera-root", root)
    if include_payloads:
        run(TOOLS / "install_uploader.py", "install-files", "--caldera-root", root, "--source-dir", PAYLOAD_DIR)
        stage_sandcat_copy(root, False)
    else:
        print("APT29 payload checks skipped in definitions-only mode.")
    fact_transfer(root, fact_source, False)
    if not apply:
        print("All scenario checks passed. Re-run with --apply while CALDERA is stopped.")
        return
    run(TOOLS / "install_bundle.py", "--caldera-root", root, *(["--upgrade"] if upgrade else []))
    run(TOOLS / "install_definitions.py", "--caldera-root", root, "--apply")
    if include_payloads:
        run(TOOLS / "install_uploader.py", "install-files", "--caldera-root", root, "--source-dir", PAYLOAD_DIR, "--apply")
        stage_sandcat_copy(root, True)
    fact_transfer(root, fact_source, True)
    print("Installation complete. Restart CALDERA; select the correct fact source and endpoint group for each operation.")
    print("Check APT29 payloads with 'port.py payloads' and install a lab fact source before running all stages.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    pack = commands.add_parser("package", help="Create a transfer ZIP for all scenarios")
    pack.add_argument("--output", type=Path)
    pack.add_argument("--force", action="store_true", help="Replace an existing transfer ZIP after the new package is complete")
    pack.add_argument("--definitions-only", action="store_true",
                      help="Omit the edited APT29 uploader")
    commands.add_parser("verify", help="Verify an extracted package against its manifest")
    facts = commands.add_parser("facts", help="Create a private APT29 fact source for this lab")
    facts.add_argument("--output", type=Path)
    inspect = commands.add_parser("payloads", help="Check APT29 payloads or compare them with the source server")
    inspect.add_argument("--caldera-root", required=True, type=Path)
    reference_mode = inspect.add_mutually_exclusive_group()
    reference_mode.add_argument("--write-reference", type=Path,
                                help="Save reusable payload hashes for a custom source server")
    reference_mode.add_argument("--reference", type=Path,
                                help="Compare with a custom hash file instead of the bundled original-server reference")
    setup = commands.add_parser("install", help="Check or install all scenarios into CALDERA")
    setup.add_argument("--caldera-root", required=True, type=Path)
    setup.add_argument("--facts-file", type=Path, help="Private APT29 fact source for this lab")
    setup.add_argument("--upgrade", action="store_true", help="Upgrade known earlier portable bundle files")
    setup.add_argument("--definitions-only", action="store_true",
                       help="Install scenario definitions without the edited APT29 uploader")
    setup.add_argument("--apply", action="store_true", help="Copy files after preflight checks")
    args = parser.parse_args()
    try:
        if args.command == "package":
            output = args.output or HERE / "dist" / (
                "caldera-scenarios-definitions.zip" if args.definitions_only else "caldera-scenarios.zip")
            package(output, not args.definitions_only, args.force)
        elif args.command == "verify":
            verify()
        elif args.command == "facts":
            create_facts(args.output)
        elif args.command == "payloads":
            payloads(args.caldera_root, args.write_reference, args.reference)
        else:
            install(args.caldera_root, args.apply, args.facts_file, args.upgrade, args.definitions_only)
    except (OSError, ValueError, EOFError, subprocess.CalledProcessError, zipfile.BadZipFile, KeyError) as exc:
        parser.exit(1, f"ERROR: {exc}\n")


if __name__ == "__main__":
    main()
