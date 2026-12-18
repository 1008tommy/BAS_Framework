"""Check or install the one APT29 payload included in the portable bundle."""

import argparse
import json
import os
import shutil
import stat
import tempfile
from pathlib import Path

from check_apt29 import (BASE_SHA256, PATCHED_SHA256, HERE, checked_path,
                         digest, file_sha256 as sha256, normalized_text, read_json,
                         validate_local)


PORTABLE_RECORDS = HERE / "config" / "portable-payloads.json"
# Clean EMU uploader on the destination VM. Its BOM, empty line, and missing
# final newline differ from the source lab's base; the user's full diff showed
# only those formatting differences and the intended AgentPaw additions.
DESTINATION_BASE_SHA256 = "f0fb08fa2336c2241348e33d1145088ac1ab284442c28dc3c03e5bf4da3c6d97"
OLD_PARAMETER = "[System.Management.Automation.PSCredential]$Credential"
NEW_PARAMETER = OLD_PARAMETER + ",\n        [string]$AgentPaw"
HEADER = ("        if ($AgentPaw) {\n"
          "            $httpClient.DefaultRequestHeaders.Add('X-Request-ID', $AgentPaw)\n"
          "        }\n")
ANCHOR = "        $httpClient.Timeout = 18000000000"


def patch(path):
    """Patch only the exact source-lab uploader base, retaining a backup."""
    raw = path.read_bytes()
    text = normalized_text(raw)
    current = digest(text)
    if current == PATCHED_SHA256:
        return
    if current != BASE_SHA256:
        raise ValueError("Uploader does not match the tested base")
    if text.count(OLD_PARAMETER) != 1 or text.count(ANCHOR) != 1:
        raise ValueError("Expected uploader insertion point is missing")
    updated = text.replace(OLD_PARAMETER, NEW_PARAMETER, 1).replace(ANCHOR, HEADER + ANCHOR, 1)
    if digest(updated) != PATCHED_SHA256:
        raise ValueError("Patched uploader differs from the tested file")
    backup = path.with_name(path.name + ".before-agent-paw")
    if backup.exists() or backup.is_symlink():
        raise ValueError(f"Uploader backup already exists: {backup}")
    with path.open("rb") as original, backup.open("xb") as saved:
        shutil.copyfileobj(original, saved)
    newline = "\r\n" if b"\r\n" in raw else "\n"
    encoded = updated.replace("\n", newline).encode("utf-8")
    if raw.startswith(b"\xef\xbb\xbf"):
        encoded = b"\xef\xbb\xbf" + encoded
    path.write_bytes(encoded)


def checked_individual_files(source_dir):
    """Verify that only the tested upload.ps1 is staged."""
    document = json.loads(PORTABLE_RECORDS.read_text(encoding="utf-8"))
    records = document.get("payloads", [])
    requirements = {item["name"]: item for item in read_json("payload-requirements.json")["payloads"]}
    if (document.get("schema_version") != 1 or len(records) != 1
            or not isinstance(records[0], dict) or records[0].get("name") != "upload.ps1"):
        raise ValueError("The portable payload manifest must contain only upload.ps1")
    if not source_dir.is_dir() or source_dir.is_symlink():
        raise ValueError(f"Missing or unsafe payload directory: {source_dir}")
    if {item.name for item in source_dir.iterdir()} != {"upload.ps1"}:
        raise ValueError("Only upload.ps1 may be in the portable APT29 payload directory")
    record = records[0]
    expected_path = requirements["upload.ps1"]["source_path"]
    if record.get("source_path") != expected_path:
        raise ValueError("Portable uploader destination differs from the requirement")
    source = source_dir / "upload.ps1"
    if (not source.is_file() or source.is_symlink()
            or source.stat().st_size != record.get("size")
            or sha256(source) != record.get("sha256")):
        raise ValueError(f"Portable uploader checksum mismatch: {source}")
    if digest(normalized_text(source.read_bytes())) != PATCHED_SHA256:
        raise ValueError("Portable uploader differs from the tested AgentPaw patch")
    return source, record["sha256"], expected_path


def install_individual_files(root, source_dir, apply):
    validate_local()
    if not (root / "app").is_dir():
        raise ValueError(f"Not a CALDERA checkout: {root}")
    source, expected_hash, destination_path = checked_individual_files(source_dir)
    destination = checked_path(root, destination_path)
    if destination.is_symlink():
        raise ValueError(f"Existing uploader is a link: {destination}")
    if not destination.exists():
        state = "copy"
    elif destination.is_file() and sha256(destination) == expected_hash:
        state = "present"
    elif destination.is_file():
        if sha256(destination) == DESTINATION_BASE_SHA256:
            state = "replace"
        else:
            try:
                current = digest(normalized_text(destination.read_bytes()))
            except (UnicodeError, ValueError):
                current = None
            if current == PATCHED_SHA256:
                state = "present"
            elif current == BASE_SHA256:
                state = "patch"
            else:
                raise ValueError(f"Existing uploader differs from the tested bases: {destination}")
    else:
        raise ValueError(f"Existing uploader is not a file: {destination}")
    backup = destination.with_name(destination.name + ".before-agent-paw")
    if state == "replace" and (backup.exists() or backup.is_symlink()):
        raise ValueError(f"Uploader backup already exists: {backup}")
    print(f"Portable uploader check passed: {state}; check the other payloads with port.py payloads")
    if not apply:
        print("Dry run only. Add --apply on the destination server after review.")
        return
    if state == "copy":
        destination.parent.mkdir(parents=True, exist_ok=True)
        with source.open("rb") as origin, destination.open("xb") as target:
            shutil.copyfileobj(origin, target)
        if sha256(destination) != expected_hash:
            raise ValueError(f"Copied uploader failed verification: {destination}")
    elif state == "patch":
        patch(destination)
    elif state == "replace":
        with tempfile.NamedTemporaryFile(dir=destination.parent, prefix=".upload-", delete=False) as staged:
            temporary = Path(staged.name)
            with source.open("rb") as origin:
                shutil.copyfileobj(origin, staged)
        try:
            if sha256(temporary) != expected_hash or sha256(destination) != DESTINATION_BASE_SHA256:
                raise ValueError("Uploader changed during the checked replacement")
            os.chmod(temporary, stat.S_IMODE(destination.stat().st_mode))
            with destination.open("rb") as original, backup.open("xb") as saved:
                shutil.copyfileobj(original, saved)
            os.replace(temporary, destination)
        finally:
            temporary.unlink(missing_ok=True)
    print(f"Uploader {state}; run port.py payloads after provisioning the remaining files")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    check_files = commands.add_parser("check-files", help="Verify the bundled uploader")
    check_files.add_argument("--source-dir", required=True, type=Path)
    install_files = commands.add_parser("install-files", help="Check or install the bundled uploader")
    install_files.add_argument("--caldera-root", required=True, type=Path)
    install_files.add_argument("--source-dir", required=True, type=Path)
    install_files.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    try:
        if args.command == "check-files":
            checked_individual_files(args.source_dir.expanduser().resolve())
            print("Bundled upload.ps1 matches the pinned tested file")
        else:
            install_individual_files(args.caldera_root.expanduser().resolve(),
                                     args.source_dir.expanduser().resolve(), args.apply)
    except (OSError, ValueError, KeyError) as exc:
        parser.exit(1, f"ERROR: {exc}\n")


if __name__ == "__main__":
    main()
