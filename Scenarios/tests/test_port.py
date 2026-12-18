"""Offline smoke test for the combined CALDERA scenario transfer package."""

import json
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
