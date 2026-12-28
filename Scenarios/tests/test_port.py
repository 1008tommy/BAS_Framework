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
            bundled_tools = {Path(name).name for name in names
                             if name.startswith("Scenarios/portable/tools/") and name.endswith(".py")}
            assert bundled_tools == {"check_apt29.py", "check_bundle.py", "install_bundle.py",
                                     "install_definitions.py", "install_uploader.py"}
            assert "Scenarios/portable/config/apt29-payload-reference.json" in names
            assert not any(".pfx" in name or "/local/" in name for name in names)
            archive.extractall(base / "transfer")
        transfer = base / "transfer" / "Scenarios"
        run(transfer / "port.py", "verify")
        run(transfer / "portable" / "tools" / "check_bundle.py")
        manifest = json.loads((transfer / "port-manifest.json").read_text(encoding="utf-8"))
        assert manifest["schema_version"] == 2
        assert manifest["includes_apt29_payloads"]
        assert not manifest["includes_private_facts"]
        exports = [name for name in manifest["files"]
                   if name.startswith("Scenarios/exports/") and name.endswith(".yaml")]
        assert len(exports) == 10 and all(name.count("/") == 2 for name in exports)
        assert "Scenarios/portable/adversaries/68961ee9-9be6-4fdc-9783-91e7d42d7aff.yml" not in names
        assert "Scenarios/exports/Shellcode Scenario Lab.yaml" not in names
        sys.path.insert(0, str(HERE))
        import port as port_module
        template = json.loads((HERE / "portable" / "config" / "facts.example.json")
                              .read_text(encoding="utf-8"))["facts"]
        values = {item["trait"]: item["value"] or "synthetic-password" for item in template}
        facts = port_module.make_fact_document(values)
        assert len(facts["facts"]) == 7 and all(item["score"] == 1 for item in facts["facts"])

        # The destination's generated Sandcat binary can fill Step 1's
        # renamed payload without placing that binary in the package.
        sandcat_root = base / "sandcat-check"
        agent = sandcat_root / "plugins" / "sandcat" / "payloads" / "sandcat.go-windows"
        renamed = sandcat_root / "plugins" / "emu" / "payloads" / "apt29-lab-sandcat.scr"
        agent.parent.mkdir(parents=True)
        binary = bytearray(0x80 + 26)
        binary[:2] = b"MZ"
        binary[0x3c:0x40] = (0x80).to_bytes(4, "little")
        binary[0x80:0x84] = b"PE\0\0"
        binary[0x84:0x86] = (0x8664).to_bytes(2, "little")
        binary[0x98:0x9a] = (0x20b).to_bytes(2, "little")
        agent.write_bytes(binary)
        assert port_module.stage_sandcat_copy(sandcat_root, False) == "copy"
        assert not renamed.exists(), "dry run staged an agent"
        assert port_module.stage_sandcat_copy(sandcat_root, True) == "copy"
        assert renamed.read_bytes() == agent.read_bytes()
        assert port_module.stage_sandcat_copy(sandcat_root, True) == "present"
        renamed.write_bytes(b"existing lab agent")
        assert port_module.stage_sandcat_copy(sandcat_root, True) == "different"
        assert renamed.read_bytes() == b"existing lab agent"

        # Reproduce the exact clean EMU uploader observed on the new Ubuntu VM.
        # The installer must accept it, preserve a backup, and install the
        # pinned uploader without accepting an arbitrary existing script.
        sys.path.insert(0, str(HERE / "portable" / "tools"))
        from check_apt29 import normalized_text
        from install_uploader import ANCHOR, HEADER, NEW_PARAMETER, OLD_PARAMETER, DESTINATION_BASE_SHA256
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

        uploader.write_bytes(bundled.read_bytes())
        requirements = json.loads((transfer / "portable" / "config" / "payload-requirements.json")
                                  .read_text(encoding="utf-8"))["payloads"]
        for item in requirements:
            if item["name"] == "upload.ps1":
                continue
            target = uploader_root.joinpath(*item["source_path"].split("/"))
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(("fixture for " + item["name"]).encode("utf-8"))
        reference = base / "payload-reference.json"
        payload_args = (transfer / "port.py", "payloads", "--caldera-root", uploader_root)
        default_check = subprocess.run([sys.executable, *map(str, payload_args)],
                                       capture_output=True, text=True)
        assert default_check.returncode and "DIFFERENT monkey.png" in default_check.stdout
        run(*payload_args, "--write-reference", reference)
        recorded = json.loads(reference.read_text(encoding="utf-8"))["files"]
        assert set(recorded) == {"Get-Screenshot.ps1", "Modified-SysInternalsSuite.zip",
                                 "monkey.png", "rar.exe", "upload.ps1"}
        run(*payload_args, "--reference", reference)
        pfx = uploader_root / "plugins" / "emu" / "payloads" / "dmevals.local.pfx"
        pfx.write_bytes(b"different generated lab certificate")
        run(*payload_args, "--reference", reference)
        monkey = uploader_root / "plugins" / "emu" / "payloads" / "monkey.png"
        monkey.write_bytes(b"different reusable payload")
        mismatch = subprocess.run([sys.executable, *map(str, payload_args), "--reference", str(reference)],
                                  capture_output=True, text=True)
        assert mismatch.returncode and "DIFFERENT monkey.png" in mismatch.stdout

        # The bundle installs the six small labs without a shellcode dependency.
        small_root = base / "small-lab-caldera"
        (small_root / "app").mkdir(parents=True)
        stockpile_hook = small_root / "plugins" / "stockpile" / "hook.py"
        stockpile_hook.parent.mkdir(parents=True)
        stockpile_hook.touch()
        bundle_tool = transfer / "portable" / "tools" / "install_bundle.py"
        dry = subprocess.run([sys.executable, str(bundle_tool), "--caldera-root", str(small_root),
                              "--dry-run"], capture_output=True, text=True)
        assert dry.returncode == 0 and "Portable check passed" in dry.stdout
        assert not (small_root / "data" / "adversaries").exists()
        run(bundle_tool, "--caldera-root", small_root)
        assert len(list((small_root / "data" / "adversaries").glob("*.yml"))) == 6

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
        assert len(list((caldera / "data" / "adversaries").glob("*.yml"))) == 10
        assert len(list((caldera / "data" / "abilities").rglob("*.yml"))) == 32
        assert len(list((caldera / "data" / "sources").glob("*.yml"))) == 1
        assert (caldera / "plugins" / "stockpile" / "payloads" / "lab-note.ps1").is_file()
        assert (caldera / "plugins" / "emu" / "payloads" / "upload.ps1").is_file()
        assert not (caldera / "plugins" / "emu" / "payloads" / "Modified-SysInternalsSuite.zip").exists()
        assert not (caldera / "plugins" / "emu" / "payloads" / "dmevals.local.pfx").exists()
        run(transfer / "port.py", "install", "--caldera-root", caldera)
    print(f"OK: package verified; dry run changed nothing; 10 profiles, 32 abilities, {len(expected)} payloads packaged; PFX absent")


if __name__ == "__main__":
    test_combined_package()
