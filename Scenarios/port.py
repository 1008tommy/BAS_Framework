"""Package, verify, and install all CALDERA lab scenarios together.

Run ``package`` on the source computer and ``install`` from the extracted ZIP
on the destination CALDERA server. Installation is a dry run unless --apply is
given. Only the edited APT29 uploader is packaged; private facts stay local.
"""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

import yaml


HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
PORTABLE = HERE / "portable"
APT = PORTABLE
TOOLS = PORTABLE / "tools"
CONFIG = PORTABLE / "config"
MANIFEST = "port-manifest.json"
PAYLOAD_DIR = PORTABLE / "required-payloads" / "apt29"


def sha256(path):
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(block)
    return value.hexdigest()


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
        "install_uploader.py", "patch_upload.py", "make_fact_source.py", "verify_payloads.py",
    )]
    selected += [CONFIG / name for name in (
        "manifest.json", "source-files.json", "payload-requirements.json", "portable-payloads.json",
        "facts.example.json", "facts.example.yml",
    )]
    for path in selected:
        if not path.is_file() or path.is_symlink():
            raise ValueError(f"Missing or unsafe package file: {path}")
    return selected


def package(output, include_payloads, force=False):
    run(TOOLS / "check_bundle.py")
    run(TOOLS / "check_apt29.py")
    if include_payloads:
        run(TOOLS / "install_uploader.py", "check-files", "--source-dir", PAYLOAD_DIR)
    files = files_for_package(include_payloads)
    output = output.expanduser().resolve()
    if output.exists() and not force:
        raise ValueError(f"Output already exists: {output}; use --force to replace it")
    output.parent.mkdir(parents=True, exist_ok=True)
    records = {"Scenarios/" + path.relative_to(HERE).as_posix(): sha256(path) for path in files}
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
    print(f"Packaged 9 adversary profiles and 27 custom abilities: {output}")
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
        if sha256(path) != digest:
            raise ValueError(f"Package member changed: {name}")
    print(f"Package verified: {len(files)} files match the manifest")
    return manifest


def fact_transfer(root, source, apply):
    if source is None:
        print("APT29 fact source not installed. Create it with portable/tools/make_fact_source.py or pass --facts-file.")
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
    fact_transfer(root, fact_source, True)
    print("Installation complete. Restart CALDERA; select the correct fact source and endpoint group for each operation.")
    if not include_payloads:
        print("APT29 stage execution still needs eight payload requirements and a lab fact source.")
    else:
        payload_count = len(json.loads((CONFIG / "portable-payloads.json").read_text(encoding="utf-8"))["payloads"])
        print(f"APT29 still needs {8 - payload_count} other payloads and lab facts before every stage can run.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    pack = commands.add_parser("package", help="Create a transfer ZIP for all scenarios")
    pack.add_argument("--output", type=Path)
    pack.add_argument("--force", action="store_true", help="Replace an existing transfer ZIP after the new package is complete")
    pack.add_argument("--definitions-only", action="store_true",
                      help="Omit the edited APT29 uploader")
    commands.add_parser("verify", help="Verify an extracted package against its manifest")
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
        else:
            install(args.caldera_root, args.apply, args.facts_file, args.upgrade, args.definitions_only)
    except (OSError, ValueError, subprocess.CalledProcessError, zipfile.BadZipFile, KeyError) as exc:
        parser.exit(1, f"ERROR: {exc}\n")


if __name__ == "__main__":
    main()
