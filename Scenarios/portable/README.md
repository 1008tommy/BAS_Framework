# Portable CALDERA lab scenarios

This folder holds the five smaller Windows lab profiles and the [four-stage APT29 scenario](#apt29-scenario-1). Use the [combined porting guide](../README.md#transfer-all-scenarios) to transfer all nine profiles together. The smaller profiles have fifteen custom ability files, one `Thief-Lab` fact source, and the versioned `required-payloads/lab-note.ps1`. The two remaining Thief-Lab abilities (`300157e5-...` and `ea713bc4-...`) are supplied by the Stockpile plugin.

The shared `abilities/`, `adversaries/`, and `sources/` directories contain the
installable CALDERA definitions. `config/` holds the APT29 manifest, source
inventory, payload requirements, and fact templates. `tools/` holds the
validation, installation, and maintenance scripts. `local/` holds private
payloads, facts, and audit artifacts; it is ignored by Git. The combined
transfer command is `python Scenarios/port.py package` from the repository root.

Stockpile is a core CALDERA plugin that supplies abilities, parsers, requirements, facts, and the atomic planner used by these profiles. This bundle requires it; the `install_bundle.py` script checks that its directory exists. On a Git checkout of CALDERA, check and initialize the pinned submodule before installing the bundle:

```bash
cd "$HOME/caldera"
test -f plugins/stockpile/hook.py && echo 'Stockpile files present' || git submodule update --init plugins/stockpile
grep -n 'stockpile' conf/local.yml conf/default.yml 2>/dev/null
```

The active CALDERA configuration must list `stockpile` under `plugins:`. If the files are present but Stockpile is not enabled, edit the active configuration while CALDERA is stopped, then restart it. If this is a Docker or packaged installation rather than a Git checkout, install/enable Stockpile using that installation's plugin procedure; do not run the submodule command against a non-Git directory.

**Provenance:** the ability files were reconstructed from the adversary UI exports in `Scenarios/exports/` plus the known parser and cleanup settings in `tools/build_bundle.py`. They are not a byte-for-byte backup of the original server's `data/abilities` files. Compare them with those files if an exact migration is required. The adversary exports are retained as source files. The Discovery Scenario's final Defender ability is cloned as `84ec1290-e830-4ae2-b7b6-16adc609c23d` for this bundle; its original export references the shared Atomic ability `d8dbc446fea6514a712803194b10cb75`.

## Install on a test CALDERA server

Use the [combined porting guide](../README.md#transfer-all-scenarios) to package and install all
nine profiles together. The destination requires compatible Stockpile, EMU,
and Sandcat plugins. Stop CALDERA before the `--apply` step. The first install
command is a dry run and checks for missing dependencies and file conflicts.

After installation, restart CALDERA. For Thief-Lab, select the bundled
`Thief-Lab` fact source and use synthetic data under `C:\BASLab`. For APT29,
select the lab fact source created by `tools/make_fact_source.py` and run the
four stages on their intended agents in order. See [the APT29 section](#apt29-scenario-1) for
payload and endpoint preparation details.

For known earlier versions of the five smaller profiles, add `--upgrade` to
both install commands. The installer accepts only known published versions for
upgrade and refuses unrelated edits.

## Local check

With Python 3 and PyYAML installed, from the repository root run:

```text
python -m pip install -r Scenarios/portable/requirements.txt
python Scenarios/port.py package --force
```

The check parses all bundle YAML, confirms that every profile references an included ability or one of the two declared Stockpile IDs, and verifies the known cleanup, parser, and fact-source settings. It also checks that the Discovery Defender ability uses its separate ID and has no parser. It cannot test the CALDERA loader, agent execution, or Wazuh detection; those need a lab run on the destination server.

`tools/build_bundle.py` regenerates these files from the UI exports. It adds the settings omitted by those exports. Review its `EXTRAS` mapping before regenerating if the source CALDERA abilities have changed.

## What to send back after testing

For each profile, record the operation ID, the ability statuses, cleanup statuses, and whether the expected marker or archive was produced. Note CALDERA version and any missing or skipped ability. See `../README.md` for each scenario's endpoint checks.

## APT29 Scenario 1

APT29 now uses the same `abilities/` and `adversaries/` folders as the other
scenarios. Use [the combined port command](../README.md#transfer-all-scenarios) to transfer all nine
profiles together; the APT29 tools below document its extra dependencies.

The four APT29 stage YAML files in `Scenarios/exports/` are the tested CALDERA adversary UI exports.
Together they describe 30 distinct, ordered abilities: 1 initial VM1 step, 21
later VM1 steps, 5 VM2 steps, and 3 final VM1 steps. `config/manifest.json` records
their IDs and order without copying command text into the manifest.

**Status: definitions verified on the source server; clean-server validation pending.** The
source ZIP verified all 30 original ability YAML files. The 12 lab-created
definitions and four importable profiles are now in the shared
`abilities/` and `adversaries/` folders. The other 18 abilities belong to EMU and are pinned by hash in
`config/source-files.json`. Source commands match the UI exports: 18 exactly and 12
with whitespace differences only. `config/payload-requirements.json` records eight
declared payload names and their source-server locations. The source-server
definition check found 0 files to copy and 16 already present. The eight-file
source-lab payload archive was exported and checksum-verified; it remains
ignored by Git. Nonsecret fact defaults are included;
passwords are prompted for when creating a local CALDERA source.

### Inventory the source CALDERA server

Run `tools/audit_caldera.py` against the CALDERA checkout used for the successful
operation. It reads ability definitions from `data/abilities` and enabled plugin
directories, checks every ID in `manifest.json`, and records declared payload
names and locations. It does not copy ability commands, scripts, credentials,
agent binaries, or operation results into its output.

On the Windows host, copy the two small audit files to the CALDERA Ubuntu VM:

```powershell
Set-Location 'C:\Users\darre\Documents\BASFramework\Scenarios\portable'
scp .\tools\audit_caldera.py test@10.77.29.10:~/audit_caldera.py
scp .\config\manifest.json test@10.77.29.10:~/apt29-manifest.json
```

On the CALDERA VM:

```bash
~/caldera/venv/bin/python ~/audit_caldera.py \
  --caldera-root ~/caldera \
  --manifest ~/apt29-manifest.json \
  --output ~/apt29-server-audit.json \
  --export-dir ~/apt29-ability-source
```

If all 30 definitions match the exports, the audit also creates
`~/apt29-ability-source.zip` with only the original ability YAML files and
metadata. If some are missing or differ, it stops before creating the ZIP;
review the JSON report first. Copy whichever files were produced to the
Windows host for review:

```powershell
Set-Location 'C:\Users\darre\Documents\BASFramework\Scenarios\portable'
scp test@10.77.29.10:~/apt29-server-audit.json .\local\apt29-server-audit.json
scp test@10.77.29.10:~/apt29-ability-source.zip .\local\apt29-ability-source.zip
```

If this CALDERA installation uses a different Python environment, use its
Python interpreter with PyYAML installed. The repository ignores the audit
report so source-host paths are not accidentally committed.
The ZIP is also ignored by Git until its commands, payload references, and
redistribution status have been reviewed. Ability YAML contains commands;
inspect it for any embedded credentials before sharing or publishing the ZIP.

#### Payload inventory and uploader patch

The corrected server audit located all eight declared payloads. Their paths
and provisioning notes are recorded in `payload-requirements.json`. The first
audit had missed six names because it did not read the older `executors`
format; the current `audit_caldera.py` reads both formats.

| Declared payload | Destination setup |
| --- | --- |
| `upload.ps1` | Obtain the matching unmodified base and apply `patch_upload.py`; verify the patched hash. |
| `Get-Screenshot.ps1` | Stage the script from the compatible EMU payload set. |
| `Modified-SysInternalsSuite.zip` | Supply the lab archive separately and review its contents and redistribution terms. |
| `apt29-lab-sandcat.scr` | Build the lab agent for the destination CALDERA server. |
| `sandcat.go-windows` | Build or stage the plain Windows agent using the destination Sandcat plugin. |
| `dmevals.local.pfx` | Create a synthetic lab certificate and private key for the destination. |
| `monkey.png` | Stage a benign test image. |
| `rar.exe` | Obtain the required RAR executable under its own license. |

The eight source-server paths are in `payload-requirements.json`. The Windows VMs
also need the separate endpoint tools and staging directories listed in
`../../docs/apt29-isolated-lab-setup.md`.

The tested `upload.ps1` accepts an optional `AgentPaw` and sends it as
`X-Request-ID`. This repository provides `patch_upload.py` rather than
redistributing the full uploader. It accepts only the matching unmodified
base script, saves a backup, and verifies the result against the tested lab
script. On a destination CALDERA server that already has the base uploader:

```bash
~/caldera/venv/bin/python tools/patch_upload.py ~/caldera/plugins/emu/payloads/upload.ps1
```

`check_apt29.py --caldera-root ~/caldera --check-payloads` checks that all
eight declared payload paths contain files and that the uploader has this
exact patch. `payload_bundle.py` exports all eight source-server files into a
separate archive with SHA-256 checksums, then verifies the archive before
installing it elsewhere. Exporting the tested agent binaries reproduces the
source lab's CALDERA address; rebuild them if the destination server address
changes. Review redistribution terms for the archive and RAR. Do not commit
the private key, generated agents, RAR, or staged data.

#### Export the eight lab payloads

Run this on the tested source CALDERA VM after copying the current definitions
folder there:

```bash
~/caldera/venv/bin/python ~/apt29-portability-check/Scenarios/portable/tools/payload_bundle.py export \
  --caldera-root ~/caldera --output ~/apt29-s1-lab-payloads.zip
```

Copy the local-only archive to the Windows host:

```powershell
scp test@10.77.29.10:~/apt29-s1-lab-payloads.zip .\local\apt29-s1-lab-payloads.zip
```

On a separate, compatible CALDERA destination, copy the archive there and
check it before installing. The installer refuses different existing files;
it patches an existing uploader only if it matches the tested base. It saves
that base as `upload.ps1.before-agent-paw`.

```bash
~/caldera/venv/bin/python tools/payload_bundle.py install --caldera-root ~/caldera \
  --archive ~/apt29-s1-lab-payloads.zip
~/caldera/venv/bin/python tools/payload_bundle.py install --caldera-root ~/caldera \
  --archive ~/apt29-s1-lab-payloads.zip --apply
```

The archive contains the lab certificate's private key, Sandcat binaries,
RAR, and the other four files. Keep it out of Git and transfer it only inside
the authorized lab. For a different server address, build destination agents
instead of using the two source binaries.

### Create the seven lab facts

`config/facts.example.json` records the seven required traits and nonsecret
lab defaults. `config/facts.example.yml` is an importable CALDERA example with
placeholder passwords. Verify the VM2 session ID with `query user` before each
run. The generated source in `local/apt29-s1-lab-facts.yml` contains actual
passwords and is ignored by Git.

On the source computer, run `python Scenarios/portable/tools/make_fact_source.py`
and answer the prompts. The combined package includes the resulting private
source by default. For another lab, create a fresh source on the destination
and pass its path with `--facts-file` to both install commands in the
[combined porting guide](../README.md#transfer-all-scenarios). Select the installed source when
creating each APT29 operation; CALDERA supplies `#{server}` and `#{paw}`.

### Prepared definitions and installer

The combined port command validates all nine lab profiles, 27 custom abilities,
APT29 payloads, and the pinned EMU definitions. Use the [combined porting
guide](../README.md#transfer-all-scenarios) to create one transfer ZIP and perform a dry run before
installation. The APT29-specific validators and installers remain in `tools/`
because they check different dependencies from the smaller scenarios.

`tools/check_apt29.py` validates the four APT29 profiles, all 30 source
references, 12 custom ability hashes, and the declared payload names. The
combined `Scenarios/port.py package` command runs this check automatically.

### Remaining clean-server acceptance checks

- Install the four profiles and 12 custom abilities on a compatible CALDERA
  server and confirm the 18 pinned EMU definitions match.
- Provision all eight payloads, rebuild both Sandcat agents if the server
  address differs, and rerun the payload checksum and uploader checks. The
  private payload archive is intentionally outside Git.
- Create a private fact source with all seven required traits and positive
  scores. Replace `example123`, verify the VM2 session ID and share, and select
  the source for each operation. The definitions installer does not check
  whether a fact source has been selected in CALDERA.
- Prepare the Windows VMs using the isolated-lab guide, then execute and
  inspect the four stages in VM1, VM1, VM2, VM1 order.

The source ZIP and audit JSON remain ignored by Git. This folder can be
published as a reproducible setup guide and tooling; the clean-server run is
still needed before claiming that the complete scenario has been validated.
