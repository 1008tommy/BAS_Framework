"""Offline smoke test for the combined CALDERA scenario transfer package."""

import json
import hashlib
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path


HERE = Path(__file__).resolve().parent.parent


def run(*args):
    result = subprocess.run([sys.executable, *map(str, args)], capture_output=True, text=True)
    if result.returncode:
        raise AssertionError(result.stdout + result.stderr)


def test_combined_package():
    source_archive = HERE / "portable" / "local" / "apt29-ability-source.zip"
    with tempfile.TemporaryDirectory() as temporary:
        base = Path(temporary)
        package = base / "caldera-scenarios.zip"
        run(HERE / "port.py", "package", "--output", package)
        with zipfile.ZipFile(package) as archive:
            names = set(archive.namelist())
            pins = json.loads((HERE / "portable" / "config" / "portable-payloads.json").read_text(encoding="utf-8"))
            expected = {"Scenarios/portable/required-payloads/apt29/" + item["name"]
                        for item in pins["payloads"]}
            assert {name for name in names if "/required-payloads/apt29/" in name} == expected
            assert not any(".pfx" in name or "/local/" in name for name in names)
            archive.extractall(base / "transfer")
        transfer = base / "transfer" / "Scenarios"
        run(transfer / "port.py", "verify")
        manifest = json.loads((transfer / "port-manifest.json").read_text(encoding="utf-8"))
        assert manifest["schema_version"] == 2
        assert manifest["includes_apt29_payloads"]
        assert not manifest["includes_private_facts"]
        exports = [name for name in manifest["files"]
                   if name.startswith("Scenarios/exports/") and name.endswith(".yaml")]
        assert len(exports) == 9 and all(name.count("/") == 2 for name in exports)

        # Reproduce the exact clean EMU uploader observed on the new Ubuntu VM.
        # The installer must accept it, preserve a backup, and install the
        # pinned uploader without accepting an arbitrary existing script.
        sys.path.insert(0, str(HERE / "portable" / "tools"))
        from patch_upload import ANCHOR, HEADER, NEW_PARAMETER, OLD_PARAMETER, normalized_text
        from install_uploader import DESTINATION_BASE_SHA256
        bundled = transfer / "portable" / "required-payloads" / "apt29" / "upload.ps1"
        original = normalized_text(bundled.read_bytes()).replace(NEW_PARAMETER, OLD_PARAMETER, 1)
        original = original.replace(HEADER + ANCHOR, ANCHOR, 1)
        original = original.replace("        \n        $httpClient.Timeout", "\n        $httpClient.Timeout", 1)
        original = b"\xef\xbb\xbf" + original.removesuffix("\n").encode("utf-8")
        assert hashlib.sha256(original).hexdigest() == DESTINATION_BASE_SHA256
        uploader_root = base / "uploader-check"
        (uploader_root / "app").mkdir(parents=True)
        uploader = uploader_root / "plugins" / "emu" / "payloads" / "upload.ps1"
        uploader.parent.mkdir(parents=True)
        uploader.write_bytes(original)
        uploader_tool = transfer / "portable" / "tools" / "install_uploader.py"
        uploader_args = (uploader_tool, "install-files", "--caldera-root", uploader_root,
                         "--source-dir", bundled.parent)
        run(*uploader_args)
        assert uploader.read_bytes() == original, "uploader dry run changed the file"
        run(*uploader_args, "--apply")
        assert uploader.read_bytes() == bundled.read_bytes()
        assert uploader.with_name("upload.ps1.before-agent-paw").read_bytes() == original
        run(*uploader_args, "--apply")
        uploader.write_text("unknown uploader", encoding="utf-8")
        rejected = subprocess.run([sys.executable, *map(str, uploader_args), "--apply"],
                                  capture_output=True, text=True)
        assert rejected.returncode and "differs from the tested bases" in rejected.stderr
        assert uploader.read_text(encoding="utf-8") == "unknown uploader"

        if not source_archive.is_file():
            print("OK: package verified; local EMU ability source unavailable for installer smoke test")
            return
        caldera = base / "caldera"
        (caldera / "app").mkdir(parents=True)
        for plugin in ("stockpile", "emu", "sandcat"):
            hook = caldera / "plugins" / plugin / "hook.py"
            hook.parent.mkdir(parents=True)
            hook.touch()
        with zipfile.ZipFile(source_archive) as archive:
            for member in archive.namelist():
                if member.startswith("plugins/emu/data/abilities/") and member.endswith(".yml"):
                    destination = caldera / member
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    destination.write_bytes(archive.read(member))

        run(transfer / "port.py", "install", "--caldera-root", caldera)
        assert not (caldera / "data" / "adversaries").exists(), "dry run copied files"
        run(transfer / "port.py", "install", "--caldera-root", caldera, "--apply")
        assert len(list((caldera / "data" / "adversaries").glob("*.yml"))) == 9
        assert len(list((caldera / "data" / "abilities").rglob("*.yml"))) == 27
        assert len(list((caldera / "data" / "sources").glob("*.yml"))) == 1
        assert (caldera / "plugins" / "stockpile" / "payloads" / "lab-note.ps1").is_file()
        assert (caldera / "plugins" / "emu" / "payloads" / "upload.ps1").is_file()
        assert not (caldera / "plugins" / "emu" / "payloads" / "Modified-SysInternalsSuite.zip").exists()
        assert not (caldera / "plugins" / "emu" / "payloads" / "dmevals.local.pfx").exists()
        run(transfer / "port.py", "install", "--caldera-root", caldera)
    print(f"OK: package verified; dry run changed nothing; 9 profiles, 27 abilities, {len(expected)} payloads packaged; PFX absent")


if __name__ == "__main__":
    test_combined_package()
