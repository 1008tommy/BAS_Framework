"""Turn a Caldera adversary YAML into a scenario card. Python 3.11+.

preview_scenario() only reads from Caldera. add_scenario() creates what Caldera lacks, reads it
back, then saves the card. Caldera's own copy is used for anything it already has, and nothing
here changes or deletes an object on Caldera.
"""
import json
import re
import uuid
from pathlib import Path

from collection.run_scenario import validate_spec

try:
    import yaml
except ImportError:
    yaml = None

MAX_BYTES = 1_000_000
MAX_STEPS = 100
SAFE_ID = re.compile(r"[A-Za-z0-9_-]+")   # what Caldera accepts in step IDs and tactic names
TECHNIQUE = re.compile(r"T\d{4}(\.\d{3})?")
VALUE = re.compile(r"#\{([^}\[:]+)")      # "#{host.file.path[filters(max=1)]}" gives "host.file.path"
BUILT_IN_VALUES = {"server", "group", "paw", "location", "exe_name", "upstream_dest", "payload"}
STEP_FIELDS = {"id", "ability_id", "name", "description", "tactic", "technique_id", "technique_name", "executors"}
SHELL_FIELDS = {"name", "platform", "command", "timeout", "cleanup", "payloads", "parsers"}
# Real Caldera settings that upload does not carry over. The preview names any that a step uses.
OTHER_SHELL_FIELDS = {"code", "language", "build_target", "uploads", "variations", "additional_info"}
DEFAULT_TIMEOUT = 60                      # Caldera's own default


# Reading the file. Caldera saves a new step to disk before it checks it, so anything it would
# reject has to be refused here first.

def text_list(value, what):
    """A single text or a list of texts, as a list."""
    values = [value] if isinstance(value, str) else [] if value is None else value
    if not isinstance(values, list) or not all(isinstance(item, str) for item in values):
        raise ValueError(f"{what} must be text or a list of texts")
    return [item.strip() for item in values if item.strip()]


def read_parsers(value, step):
    """Accept {module: [settings]} or [{module, parserconfigs}] and return the second, API form."""
    if not value:
        return []
    pairs = (list(value.items()) if isinstance(value, dict) else
             [(item.get("module"), item.get("parserconfigs")) for item in value]
             if isinstance(value, list) and all(isinstance(item, dict) for item in value) else [(None, None)])
    parsers = []
    for module, configs in pairs:
        if not isinstance(module, str) or not isinstance(configs, list):
            raise ValueError(f"{step}: its parsers can't be read")
        cleaned = []
        for config in configs:
            if not isinstance(config, dict) or not isinstance(config.get("source"), str):
                raise ValueError(f"{step}: each parser needs a source")
            config = {key: item for key, item in config.items() if item}
            custom = config.get("custom_parser_vals", {})
            if (set(config) - {"source", "edge", "target", "custom_parser_vals"}
                    or not all(isinstance(config.get(key, ""), str) for key in ("edge", "target"))
                    or not isinstance(custom, dict)
                    or not all(isinstance(item, str) for pair in custom.items() for item in pair)
                    or ("target" in config and "edge" not in config)):
                raise ValueError(f"{step}: it has a parser setting that Caldera 5.3.0 doesn't accept")
            cleaned.append(config)
        parsers.append({"module": module, "parserconfigs": cleaned})
    return parsers


def read_shell(raw, step):
    """One command of a step. Caldera's export names the shell with an empty key, such as "psh:"."""
    if not isinstance(raw, dict):
        raise ValueError(f"{step}: its command can't be read")
    shell = raw.get("name")
    unknown = {key for key in raw if key not in SHELL_FIELDS | OTHER_SHELL_FIELDS}
    if not shell:
        names = [key for key in unknown if raw[key] is None]
        shell = names[0] if len(names) == 1 else None
    platform, command, timeout = raw.get("platform"), raw.get("command"), raw.get("timeout")
    if not isinstance(shell, str) or not isinstance(platform, str):
        raise ValueError(f"{step}: it doesn't say which shell and platform its command is for")
    if not isinstance(command, str) or not command.strip():
        raise ValueError(f"{step}: it has no command")
    if timeout is not None and (type(timeout) is not int or timeout <= 0):
        raise ValueError(f"{step}: its timeout must be a whole number of seconds")
    return {"shell": shell, "platform": platform.lower(), "command": command.strip(), "timeout": timeout,
            "cleanup": text_list(raw.get("cleanup"), f"{step}: cleanup"),
            "payloads": text_list(raw.get("payloads"), f"{step}: payloads"),
            "parsers": read_parsers(raw.get("parsers"), step),
            "left_out": sorted(str(key) for key in (unknown - {shell}) | (OTHER_SHELL_FIELDS & set(raw))
                               if raw[key])}


def read_step(ident, raw):
    if not isinstance(raw, dict):
        raise ValueError(f"Step {ident} can't be read")
    name, tactic, executors = raw.get("name"), raw.get("tactic"), raw.get("executors")
    if not isinstance(name, str) or not name.strip():
        raise ValueError(f"Step {ident} has no name")
    step = f"Step {name!r}"
    if not SAFE_ID.fullmatch(ident):
        raise ValueError(f"{step}: its ID may only have letters, digits, hyphens and underscores")
    if not isinstance(tactic, str) or not SAFE_ID.fullmatch(tactic):
        raise ValueError(f"{step}: it needs an ATT&CK tactic such as defense-evasion")
    if not isinstance(executors, list) or not executors:
        raise ValueError(f"{step}: it has no command")
    texts = {key: raw.get(key) or "" for key in ("description", "technique_id", "technique_name")}
    if not all(isinstance(value, str) for value in texts.values()):
        raise ValueError(f"{step}: its description and technique must be text")
    shells = [read_shell(item, step) for item in executors]
    left_out = {str(key) for key in raw if key not in STEP_FIELDS and raw[key]}
    return {"id": ident, "name": name.strip(), "tactic": tactic.lower(), **texts, "shells": shells,
            "left_out": sorted(left_out.union(*(shell.pop("left_out") for shell in shells)))}


def read_scenario(text):
    """Check a Caldera adversary export and return its steps in one simple shape."""
    if yaml is None:
        raise ValueError("PyYAML is not installed: python -m pip install -r requirements.txt")
    if len(text.encode("utf-8")) > MAX_BYTES:
        raise ValueError("This file is over 1 MB, which is too large for a scenario")
    try:
        data = yaml.safe_load(text.lstrip("\ufeff"))
    except (yaml.YAMLError, ValueError, RecursionError):
        raise ValueError("This file is not valid YAML") from None
    if not isinstance(data, dict) or not isinstance(data.get("atomic_ordering"), list) \
            or not isinstance(data.get("abilities"), dict):
        raise ValueError("This is not a Caldera adversary export: it needs atomic_ordering and abilities")
    name, order = data.get("name"), data["atomic_ordering"]
    if not isinstance(name, str) or not name.strip():
        raise ValueError("The scenario has no name")
    try:
        if str(uuid.UUID(data.get("id"))) != data["id"].lower():
            raise ValueError
    except (ValueError, AttributeError, TypeError):
        raise ValueError("The scenario's id must be a UUID, as in Caldera's own exports") from None
    if not order or not all(isinstance(ident, str) for ident in order):
        raise ValueError("The scenario has no steps, or a step ID that isn't text")
    if len(order) > MAX_STEPS:
        raise ValueError(f"The scenario has {len(order)} steps; the most that can be added is {MAX_STEPS}")
    description, objective = data.get("description"), data.get("objective")
    return {"adversary_id": data["id"], "name": name.strip(),
            "description": description if isinstance(description, str) else "",
            "objective": objective if isinstance(objective, str) else "", "order": order,
            "abilities": {ident: read_step(ident, data["abilities"][ident])
                          for ident in dict.fromkeys(order) if ident in data["abilities"]}}


# Comparing it with Caldera

def caldera_step(ability):
    """Caldera's copy of a step, in the same shape as read_step()."""
    return {"id": ability["ability_id"], "name": ability.get("name") or ability["ability_id"],
            "tactic": ability.get("tactic") or "", "description": ability.get("description") or "",
            "technique_id": ability.get("technique_id") or "",
            "technique_name": ability.get("technique_name") or "", "left_out": [],
            "shells": [{"shell": item.get("name") or "", "platform": item.get("platform") or "",
                        "command": (item.get("command") or "").strip(), "timeout": item.get("timeout"),
                        "cleanup": [text.strip() for text in item.get("cleanup") or [] if text.strip()],
                        "payloads": item.get("payloads") or [],
                        "parsers": [{"module": parser.get("module"), "parserconfigs": [
                            {key: value for key, value in config.items() if value}
                            for config in parser.get("parserconfigs") or []]}
                            for parser in item.get("parsers") or []]}
                       for item in ability.get("executors") or []]}


def differs(own, copy):
    """Whether Caldera's copy would run something else than the file says.

    Exports usually leave out cleanup, payloads, parsers and timeout, so a missing one is not a difference."""
    def shells(step):
        return {(item["platform"], item["shell"]): item for item in step["shells"]}
    mine, theirs = shells(own), shells(copy)
    return (own["technique_id"] != copy["technique_id"] or set(mine) != set(theirs)
            or any(item["command"].replace("\r\n", "\n") != theirs[key]["command"].replace("\r\n", "\n")
                   or any(item[field] and item[field] != theirs[key][field]
                          for field in ("cleanup", "payloads", "parsers", "timeout"))
                   for key, item in mine.items()))


def step_warnings(number, step, known_values):
    """Problems with one step. known_values holds the values available so far; this step's own are added."""
    label = f"Step {number} ({step['name']})"
    windows = [shell for shell in step["shells"] if shell["platform"] == "windows"]
    found = []
    if step["differs"]:
        found.append(f"{label}: Caldera already has this step with different content. Caldera's copy is shown and will run.")
    if not windows:
        found.append(f"{label}: it has no Windows command, so Caldera will skip it.")
    if not TECHNIQUE.fullmatch(step["technique_id"]):
        found.append(f"{label}: it has no ATT&CK technique ID, so its result can't show a specific detection.")
    needed = {name for shell in windows for name in VALUE.findall(shell["command"])}
    missing = sorted(needed - BUILT_IN_VALUES - known_values)
    if missing:
        found.append(f"{label}: it needs {', '.join(missing)}, which no earlier step provides, so Caldera may skip it.")
    if step["left_out"]:
        found.append(f"{label}: upload doesn't carry over its {', '.join(step['left_out'])}.")
    for shell in windows:
        for parser in shell["parsers"]:
            for config in parser["parserconfigs"]:
                known_values.update(value for value in (config.get("source"), config.get("target")) if value)
    return found


def preview_scenario(client, scenario, cards):
    """Read-only: the steps that would really run, whether Caldera has them, and what to check first."""
    ident = scenario["adversary_id"]
    card = next((card for card in cards if str(card.get("adversary_id")).lower() == ident.lower()), None)
    if card:
        raise ValueError(f"This scenario is already on the page as {card.get('name')!r}")
    adversary = client.find("adversaries", ident)
    order = (adversary.get("atomic_ordering") or []) if adversary else scenario["order"]
    if not order:
        raise ValueError("Caldera already has this scenario, but its copy has no steps. Check it in Caldera")
    copies = {step_id: client.find("abilities", step_id) for step_id in dict.fromkeys(order)}
    basic = next((source for source in client.get("sources") or [] if source.get("name") == "basic"), {})
    known_values = {fact.get("trait") for fact in basic.get("facts") or [] if fact.get("value")}
    steps, warnings = [], []
    if adversary and order != scenario["order"]:
        warnings.append("Caldera already has this scenario with different steps. Caldera's steps are shown and will run.")
    for number, step_id in enumerate(order, 1):
        copy, own = copies[step_id], scenario["abilities"].get(step_id)
        if not copy and not own:
            raise ValueError(f"Step {number} ({step_id}) is not in the file or on Caldera, so the scenario can't run in full")
        step = dict(caldera_step(copy) if copy else own, on_caldera=bool(copy))
        step["differs"] = bool(copy and own and differs(own, step))
        warnings += step_warnings(number, step, known_values)
        steps.append(step)
    if not any(shell["cleanup"] for step in steps for shell in step["shells"] if shell["platform"] == "windows"):
        warnings.insert(0, "This scenario won't clean up after itself.")
    return {"adversary_id": ident, "name": (adversary or {}).get("name") or scenario["name"],
            "description": (adversary or {}).get("description") or scenario["description"],
            "on_caldera": bool(adversary), "steps": steps, "warnings": warnings}


# Adding it

def ability_fields(step):
    """The body for POST /abilities. Caldera 5.3.0 drops "id" and makes up a new one, so send ability_id."""
    return {"ability_id": step["id"], "name": step["name"], "description": step["description"],
            "tactic": step["tactic"], "technique_id": step["technique_id"], "technique_name": step["technique_name"],
            "executors": [{"name": shell["shell"], "platform": shell["platform"], "command": shell["command"],
                           "timeout": shell["timeout"] or DEFAULT_TIMEOUT, "cleanup": shell["cleanup"],
                           "payloads": shell["payloads"], "parsers": shell["parsers"]} for shell in step["shells"]]}


def adversary_fields(scenario):
    """The body for POST /adversaries, with adversary_id for the same reason."""
    fields = {"adversary_id": scenario["adversary_id"], "name": scenario["name"],
              "description": scenario["description"], "atomic_ordering": scenario["order"]}
    if scenario["objective"]:
        fields["objective"] = scenario["objective"]
    return fields


def save_card(found, folder, cards):
    """Write the launch card. A new file every time: it never replaces another card."""
    slug = re.sub(r"[^a-z0-9]+", "-", found["name"].lower()).strip("-")[:50].strip("-") or "scenario"
    if slug in {str(card.get("scenario")).lower() for card in cards}:
        slug += "-" + found["adversary_id"][:8].lower()
    techniques = [step["technique_id"] for step in found["steps"] if TECHNIQUE.fullmatch(step["technique_id"])]
    card = validate_spec({
        "scenario": slug, "name": found["name"], "evaluation_objective": found["description"],
        "adversary_id": found["adversary_id"], "planner": "atomic", "source": None,
        "obfuscator": "plain-text", "jitter": "2/8", "expected_techniques": list(dict.fromkeys(techniques)),
        # Cards in git take their tactics from Scenarios/exports. This one has no export there.
        "tactics": list(dict.fromkeys(step["tactic"] for step in found["steps"] if step["tactic"]))})
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    with (folder / f"{slug}.json").open("x", encoding="utf-8") as stream:
        json.dump(card, stream, indent=2)
        stream.write("\n")
    return card


def add_scenario(client, scenario, folder, cards):
    """Create only what Caldera lacks, check that it was saved as sent, then save the card."""
    found = preview_scenario(client, scenario, cards)
    created = {step["id"]: step for step in found["steps"] if not step["on_caldera"]}
    for step in created.values():
        client.create_ability(ability_fields(step))
    if not found["on_caldera"]:
        client.create_adversary(adversary_fields(scenario))
    saved = preview_scenario(client, scenario, cards)
    if (not saved["on_caldera"] or [step["id"] for step in saved["steps"]] != [step["id"] for step in found["steps"]]
            or any(not step["on_caldera"] or (step["id"] in created and step["differs"]) for step in saved["steps"])):
        raise ValueError("Caldera did not save the scenario as it was sent, so no card was added. Check it in Caldera")
    return save_card(saved, folder, cards)
