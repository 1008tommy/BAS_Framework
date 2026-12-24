"""Validate the portable CALDERA bundle without contacting a server."""

from pathlib import Path
import json
import yaml

ROOT = Path(__file__).resolve().parent.parent
STOCKPILE_IDS = {
    "300157e5-f4ad-4569-b533-9d1fa0e74d74",
    "ea713bc4-63f0-491c-9a6f-0b01d560b87e",
}
SHELLCODE_ABILITY_ID = "a42dfc86-12f0-4f06-b0cf-24830c7f61f4"
SHELLCODE_PROFILE_ID = "68961ee9-9be6-4fdc-9783-91e7d42d7aff"
PARSERS = {
    "0ae51c4e-c546-469d-bdf9-0ace34556391": "host.dir.staged",
    "1fd8b672-e336-49eb-86bc-8731368b451d": "host.file.path",
    "72afaf5a-b793-4301-a791-8dff54918e4e": "host.file.downloaded",
}
CLEANUP = {
    "0ae51c4e-c546-469d-bdf9-0ace34556391",
    "f0bb5f01-c06c-4f8e-8a27-475842661906",
    "1ff3f71b-ccc1-4f39-8045-0dbb8359e6b0",
    "72afaf5a-b793-4301-a791-8dff54918e4e",
}


def check():
    apt_sources = json.loads((ROOT / "config" / "source-files.json").read_text(encoding="utf-8"))
    apt_ability_ids = {item["id"] for item in apt_sources["records"] if item["origin"] == "custom"}
    apt_manifest = json.loads((ROOT / "config" / "manifest.json").read_text(encoding="utf-8"))
    apt_profile_ids = {stage["adversary_id"] for stage in apt_manifest["stages"]}
    all_ability_paths = list((ROOT / "abilities").rglob("*.yml"))
    all_profile_paths = list((ROOT / "adversaries").glob("*.yml"))
    assert len(all_ability_paths) == 27 and len({path.stem for path in all_ability_paths}) == 27
    assert len(all_profile_paths) == 10 and len({path.stem for path in all_profile_paths}) == 10
    assert len(apt_ability_ids) == 12 and apt_ability_ids <= {path.stem for path in all_ability_paths}
    assert len(apt_profile_ids) == 4 and apt_profile_ids <= {path.stem for path in all_profile_paths}
    abilities = {}
    for path in all_ability_paths:
        if path.stem in apt_ability_ids:
            continue
        entries = yaml.safe_load(path.read_text(encoding="utf-8"))
        assert isinstance(entries, list) and len(entries) == 1, path
        ability = entries[0]
        ability_id = ability["id"]
        assert ability_id == path.stem and ability_id not in abilities, path
        assert path.parent.name == ability["tactic"], path
        executors = ability["platforms"]["windows"]
        assert len(executors) == 1 and next(iter(executors)) in {"psh", "cmd"}, path
        executor = next(iter(executors.values()))
        assert executor["command"].strip(), path
        assert ability["technique"]["attack_id"], path
        if ability_id in CLEANUP:
            assert executor["cleanup"].strip(), path
        if ability_id == "0ae51c4e-c546-469d-bdf9-0ace34556391":
            # This ability's creation command uses no facts, so CALDERA
            # cannot resolve a fact placeholder in its cleanup command.
            assert "#{" not in executor["cleanup"], path
            assert "C:\\BASLab\\staged" in executor["cleanup"], path
        if ability_id in PARSERS:
            assert executor["parsers"]["plugins.stockpile.app.parsers.basic"][0]["source"] == PARSERS[ability_id], path
        if ability_id == "84ec1290-e830-4ae2-b7b6-16adc609c23d":
            assert "parsers" not in executor, path
        if ability_id == "50a40429-7a61-4a76-b8ff-600f3e7f8bff":
            assert "requirements" not in executor, path
            sources = [entry["plugins.stockpile.app.requirements.paw_provenance"][0]["source"] for entry in ability["requirements"]]
            assert sources == ["host.file.path", "host.dir.staged"], path
        abilities[ability_id] = ability
    profiles = []
    referenced = set()
    for path in all_profile_paths:
        if path.stem in apt_profile_ids:
            continue
        profile = yaml.safe_load(path.read_text(encoding="utf-8"))
        assert profile["id"] == path.stem, path
        assert profile["atomic_ordering"], path
        assert len(profile["atomic_ordering"]) == len(set(profile["atomic_ordering"])), path
        referenced.update(profile["atomic_ordering"])
        profiles.append(profile)
    assert len(profiles) == 6, len(profiles)
    assert len(abilities) == 15, len(abilities)
    assert "d8dbc446fea6514a712803194b10cb75" not in referenced | set(abilities)
    assert "84ec1290-e830-4ae2-b7b6-16adc609c23d" in referenced & set(abilities)
    external = STOCKPILE_IDS | {SHELLCODE_ABILITY_ID}
    assert referenced == set(abilities) | external, sorted(referenced ^ (set(abilities) | external))
    shellcode = next(profile for profile in profiles if profile["id"] == SHELLCODE_PROFILE_ID)
    assert shellcode["atomic_ordering"] == [SHELLCODE_ABILITY_ID]
    export_path = ROOT.parent / "exports" / "Shellcode Scenario Lab.yaml"
    if export_path.is_file():  # source checkout; excluded from the profile-only transfer ZIP
        export = yaml.safe_load(export_path.read_text(encoding="utf-8"))
        assert export["id"] == shellcode["id"] and export["atomic_ordering"] == shellcode["atomic_ordering"]
        shellcode_ability = export["abilities"][SHELLCODE_ABILITY_ID]
        assert shellcode_ability["name"].strip() == "Spawn calculator (shellcode)"
        assert shellcode_ability["technique_id"] == "T1055"
        assert any("shellcode_amd64" in item and item.get("platform") == "windows"
                   for item in shellcode_ability["executors"])
    assert SHELLCODE_ABILITY_ID not in abilities
    assert (ROOT / "required-payloads" / "lab-note.ps1").is_file()
    sources = list((ROOT / "sources").glob("*.yml"))
    assert len(sources) == 1, sources
    source = yaml.safe_load(sources[0].read_text(encoding="utf-8"))
    assert source["id"] == sources[0].stem
    assert source["name"] == "Thief-Lab"
    assert source["facts"] == [{"trait": "file.sensitive.extension", "value": "txt", "score": 11}]
    assert source["rules"] == [] and source["relationships"] == []
    delivery = abilities["72afaf5a-b793-4301-a791-8dff54918e4e"]["platforms"]["windows"]["psh"]["command"]
    assert "#{server}/file/download" in delivery
    print(f"OK: {len(profiles)} adversaries, {len(abilities)} custom abilities, 1 fact source, 2 Stockpile and 1 external shellcode ability dependencies, payload present")


if __name__ == "__main__":
    check()
