"""Export or install the eight lab payload files as a separate local archive.

The archive includes a private key, generated agents, and third-party software.
Keep it out of Git and share it only within the authorized lab.
"""

import argparse
import hashlib
import json
import shutil
import zipfile
from pathlib import Path

from check_apt29 import HERE, checked_path, read_json, validate_local, validate_payloads
from patch_upload import BASE_SHA256, PATCHED_SHA256, digest, normalized_text, patch


MANIFEST_NAME = "payload-manifest.json"


def requirements():
    return read_json("payload-requirements.json")["payloads"]


def archive_path(item):
    return "payloads/" + item["source_path"]


def sha256(path):
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(block)
    return value.hexdigest()


def export_payloads(root, output):
    validate_local()
    failures = validate_payloads(root)
    if failures:
        raise ValueError("Source payload check failed:\n" + "\n".join(failures))
    if output.exists():
        raise ValueError(f"Archive already exists: {output}")
    records = []
    created = False
    try:
        with zipfile.ZipFile(output, "x", compression=zipfile.ZIP_DEFLATED) as archive:
            created = True
            for item in requirements():
                source = checked_path(root, item["source_path"])
                records.append({
                    "name": item["name"], "source_path": item["source_path"],
                    "sha256": sha256(source), "size": source.stat().st_size,
                })
                archive.write(source, archive_path(item))
            archive.writestr(MANIFEST_NAME, json.dumps({
                "schema_version": 1, "payloads": records,
            }, indent=2) + "\n")
    except BaseException:
        if created:
            output.unlink(missing_ok=True)
        raise
    print(f"Exported {len(records)} payloads to {output}")
    print("This local archive contains lab-only agents, a private key, and RAR; do not commit it")


def verified_records(archive):
    expected = {archive_path(item): item for item in requirements()}
    names = archive.namelist()
    if len(names) != len(expected) + 1 or set(names) != set(expected) | {MANIFEST_NAME}:
        raise ValueError("Archive members do not match the eight declared payloads")
    manifest = json.loads(archive.read(MANIFEST_NAME))
    if manifest.get("schema_version") != 1 or len(manifest.get("payloads", [])) != 8:
        raise ValueError("Invalid payload archive manifest")
    records = {item["source_path"]: item for item in manifest["payloads"]}
    if set(records) != {item["source_path"] for item in requirements()}:
        raise ValueError("Payload archive manifest paths differ from requirements")
    for member, requirement in expected.items():
        record = records[requirement["source_path"]]
        if record.get("name") != requirement["name"] or record.get("size", 0) < 1:
            raise ValueError(f"Invalid payload record: {member}")
        value = hashlib.sha256()
        with archive.open(member) as stream:
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                value.update(block)
        if value.hexdigest() != record.get("sha256") or archive.getinfo(member).file_size != record["size"]:
            raise ValueError(f"Payload checksum mismatch: {member}")
    uploader = archive.read("payloads/plugins/emu/payloads/upload.ps1")
    if digest(normalized_text(uploader)) != PATCHED_SHA256:
        raise ValueError("Archive uploader differs from the tested AgentPaw patch")
    return records


def install_payloads(root, archive_path_value, apply):
    validate_local()
    if not (root / "app").is_dir():
        raise ValueError(f"Not a CALDERA checkout: {root}")
    with zipfile.ZipFile(archive_path_value) as archive:
        records = verified_records(archive)
        missing, patchable, present, conflicts = [], [], [], []
        for item in requirements():
            destination = checked_path(root, item["source_path"])
            if destination.is_symlink():
                conflicts.append(item["source_path"])
            elif not destination.exists():
                missing.append((item, destination))
            elif destination.is_file() and sha256(destination) == records[item["source_path"]]["sha256"]:
                present.append(item["source_path"])
            elif item["name"] == "upload.ps1" and destination.is_file():
                try:
                    normalized = digest(normalized_text(destination.read_bytes()))
                except (UnicodeError, ValueError):
                    normalized = None
                if normalized == PATCHED_SHA256:
                    present.append(item["source_path"])
                elif normalized == BASE_SHA256:
                    patchable.append(destination)
                else:
                    conflicts.append(item["source_path"])
            else:
                conflicts.append(item["source_path"])
        if conflicts:
            raise ValueError("Existing payloads differ; nothing copied:\n" + "\n".join(conflicts))
        print(f"Payload check passed: {len(present)} present, {len(missing)} to copy, {len(patchable)} uploader to patch")
        if not apply:
            print("Dry run only. Add --apply on the destination server after review.")
            return
        for item, destination in missing:
            destination.parent.mkdir(parents=True, exist_ok=True)
            with archive.open(archive_path(item)) as source, destination.open("xb") as target:
                shutil.copyfileobj(source, target)
            if sha256(destination) != records[item["source_path"]]["sha256"]:
                raise ValueError(f"Copied payload failed verification: {destination}")
        for destination in patchable:
            patch(destination)
        print(f"Installed {len(missing)} payloads and patched {len(patchable)} uploader")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    export = commands.add_parser("export", help="Package the eight source-server payloads")
    export.add_argument("--caldera-root", required=True, type=Path)
    export.add_argument("--output", type=Path, default=HERE / "local" / "apt29-s1-lab-payloads.zip")
    install = commands.add_parser("install", help="Verify or install a lab payload archive")
    install.add_argument("--caldera-root", required=True, type=Path)
    install.add_argument("--archive", required=True, type=Path)
    install.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    try:
        root = args.caldera_root.expanduser().resolve()
        if args.command == "export":
            export_payloads(root, args.output.expanduser().resolve())
        else:
            install_payloads(root, args.archive.expanduser().resolve(), args.apply)
    except (OSError, ValueError, zipfile.BadZipFile, KeyError) as exc:
        parser.exit(1, f"ERROR: {exc}\n")


if __name__ == "__main__":
    main()
