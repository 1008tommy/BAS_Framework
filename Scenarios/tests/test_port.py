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
    package = HERE / "dist" / "caldera-scenarios.zip"
    source_archive = HERE / "portable" / "local" / "apt29-ability-source.zip"
    with tempfile.TemporaryDirectory(dir=HERE / "dist") as temporary:
        base = Path(temporary)
        assert base.resolve().is_relative_to((HERE / "dist").resolve())
        with zipfile.ZipFile(package) as archive:
            archive.extractall(base / "transfer")
        transfer = base / "transfer" / "Scenarios"
        run(transfer / "port.py", "verify")
        manifest = json.loads((transfer / "port-manifest.json").read_text(encoding="utf-8"))
        assert not (HERE / "portable" / "apt29").exists()
        assert not any(name.startswith("Scenarios/portable/apt29/") for name in manifest["files"])
        assert manifest["includes_private_facts"]
        assert "Scenarios/portable/local/apt29-s1-lab-facts.yml" in manifest["files"]
        exports = [name for name in manifest["files"]
                   if name.startswith("Scenarios/exports/") and name.endswith(".yaml")]
        assert len(exports) == 9 and all(name.count("/") == 2 for name in exports)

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
        run(transfer / "portable" / "tools" / "install_bundle.py", "--caldera-root", caldera)
        run(transfer / "portable" / "tools" / "install_definitions.py", "--caldera-root", caldera, "--apply")
        assert len(list((caldera / "data" / "adversaries").glob("*.yml"))) == 9
        assert len(list((caldera / "data" / "abilities").rglob("*.yml"))) == 27
        assert len(list((caldera / "data" / "sources").glob("*.yml"))) == 1
        assert (caldera / "plugins" / "stockpile" / "payloads" / "lab-note.ps1").is_file()
        run(transfer / "port.py", "install", "--caldera-root", caldera)
    print("OK: package verified; full dry run made no changes; 9 profiles, 27 abilities, and source installed; payload archive verified")


if __name__ == "__main__":
    test_combined_package()
