# Portable CALDERA lab scenarios

This folder holds the five smaller Windows lab profiles and the [four-stage APT29 scenario](#apt29-scenario-1). Use the [combined porting guide](../README.md#transfer-all-scenarios) to transfer all nine profiles together. The smaller profiles have fifteen custom ability files, one `Thief-Lab` fact source, and the versioned `required-payloads/lab-note.ps1`. The two remaining Thief-Lab abilities (`300157e5-...` and `ea713bc4-...`) are supplied by the Stockpile plugin.

The shared `abilities/`, `adversaries/`, and `sources/` directories contain the
installable CALDERA definitions. `config/` holds the APT29 manifest, source
inventory, payload requirements, and fact templates. `tools/` holds the
validation and installation scripts. `required-payloads/apt29/`
holds the edited APT29 uploader. `local/` holds a private fact source and an
optional local test fixture; it is ignored by Git and is not packaged. On a new Ubuntu server, clone the repository
and use the [Git-clone install](../README.md#install-from-a-git-clone).

`sources/` contains the installable Thief-Lab source. APT29 uses the shareable
templates in `config/facts.example.*`; create its source with
`port.py facts` on the destination server so private values stay out of the
port. The scripts in `tools/` are used by package and install checks.

## Clean-clone handover

A mentor cloning this repository can install all nine profile definitions and
run the five smaller scenarios after preparing their Windows lab. A full APT29
run needs additional inputs:

| Input | Clean clone | Mentor action |
| --- | --- | --- |
| APT29 fact source | Example values only | Run `port.py facts` on the destination server and enter that lab's accounts, passwords, share, and session ID. |
| Edited `upload.ps1` | Included in the port | The installer copies it, patches the tested original base, or backs up and replaces the exact clean EMU variant verified on the new Ubuntu VM. |
| `Modified-SysInternalsSuite.zip`, `monkey.png`, `rar.exe`, `Get-Screenshot.ps1` | Not included | Supply the compatible files on the destination server. Historical copies are kept outside the port in a Git-ignored archive. |
| `apt29-lab-sandcat.scr`, `sandcat.go-windows` | Not included | Build the agents for the destination CALDERA server. The first-stage lab ability creates the RTLO filename when it runs. |
| `dmevals.local.pfx` | Excluded | Generate a new lab certificate and private key on the destination server. APT29 Step 2's `Credentials In Files (T1081) - Private Keys Extraction` ability imports it before running `Get-PrivateKeys`. |

The edited uploader is checked by SHA-256 during packaging and install.
The transfer ZIP includes this one APT29 payload and always excludes the PFX
and private facts. On a different CALDERA address, rebuild the agents and
create new facts. Once these local changes are published, a
clean Git clone will include the edited uploader, but cannot recreate the remaining files or private
passwords. Do not mark
APT29 as portable end to end until the eight payload checks, fact check, and
a test operation pass on the destination server.

Stockpile is a core CALDERA plugin that supplies abilities, parsers, requirements, facts, and the atomic planner used by these profiles. This bundle requires it; the `install_bundle.py` script checks that its directory exists. On a Git checkout of CALDERA, check and initialize the pinned submodule before installing the bundle:

```bash
cd "$HOME/caldera"
test -f plugins/stockpile/hook.py && echo 'Stockpile files present' || git submodule update --init plugins/stockpile
grep -n 'stockpile' conf/local.yml conf/default.yml 2>/dev/null
```

The active CALDERA configuration must list `stockpile` under `plugins:`. If the files are present but Stockpile is not enabled, edit the active configuration while CALDERA is stopped, then restart it. If this is a Docker or packaged installation rather than a Git checkout, install/enable Stockpile using that installation's plugin procedure; do not run the submodule command against a non-Git directory.

**Provenance:** the smaller scenario ability files were reconstructed from the adversary UI exports in `Scenarios/exports/` with the known parser and cleanup settings. They are not a byte-for-byte backup of the original server's `data/abilities` files. The adversary exports are retained as source files. The Discovery Scenario's final Defender ability is cloned as `84ec1290-e830-4ae2-b7b6-16adc609c23d` for this bundle; its original export references the shared Atomic ability `d8dbc446fea6514a712803194b10cb75`.

## Install on a test CALDERA server

Use the [combined porting guide](../README.md#transfer-all-scenarios) to install all
nine profiles from the Git checkout or a transfer package. The destination requires compatible Stockpile, EMU,
and Sandcat plugins. Stop CALDERA before the `--apply` step. The first install
command is a dry run and checks for missing dependencies and file conflicts.
It copies nothing; wait for `All scenario checks passed` before stopping
CALDERA and running `--apply`. If EMU logs `Unable to import 'pyminizip'`,
install its requirements in CALDERA's venv as shown in the [setup guide](../../README.md#caldera-startup-troubleshooting).

After installation, restart CALDERA. For Thief-Lab, select the bundled
`Thief-Lab` fact source and use synthetic data under `C:\BASLab`. For APT29,
select the lab fact source created by `port.py facts` and run the
four stages on their intended agents in order. See [the APT29 section](#apt29-scenario-1) for
payload and endpoint preparation details.

For known earlier versions of the five smaller profiles, add `--upgrade` to
both install commands. The installer accepts only known published versions for
upgrade and refuses unrelated edits.

## Local check

With Python 3 and PyYAML installed, from the repository root run:

```text
python -m pip install -r Scenarios/portable/requirements.txt
python Scenarios/port.py package --definitions-only --force
```

This check works without private APT29 facts. To package the staged
payload files too, use `python Scenarios/port.py package --force`.

The check parses all bundle YAML, confirms that every profile references an included ability or one of the two declared Stockpile IDs, and verifies the known cleanup, parser, and fact-source settings. It also checks that the Discovery Defender ability uses its separate ID and has no parser. It cannot test the CALDERA loader, agent execution, or Wazuh detection; those need a lab run on the destination server.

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

**Status: definitions-only installation reported success on a new CALDERA server; APT29 execution remains unverified there.** The 12 lab-created
definitions and four importable profiles are in the shared
`abilities/` and `adversaries/` folders. The other 18 abilities belong to EMU and are pinned by hash in
`config/source-files.json`. Source commands match the UI exports: 18 exactly and 12
with whitespace differences only. `config/payload-requirements.json` records eight
declared payload names and their expected locations. Only the edited uploader is staged with a pinned
hash. Nonsecret fact defaults are included;
passwords are prompted for when creating a local CALDERA source.

#### Payload inventory and uploader patch

The eight declared payload names, paths, and provisioning notes are recorded
in `payload-requirements.json`.

| Declared payload | Destination setup |
| --- | --- |
| `upload.ps1` | Installed from the versioned tested file; the tested original base is patched in place, while the exact clean variant from the new Ubuntu VM is backed up and replaced. |
| `Get-Screenshot.ps1` | Stage the script from the compatible EMU payload set. |
| `Modified-SysInternalsSuite.zip` | Supply the original compatible APT29 ZIP on the destination server; the lab ability was edited, not this ZIP. |
| `apt29-lab-sandcat.scr` | Build the lab agent for the destination CALDERA server. |
| `sandcat.go-windows` | Build or stage the plain Windows agent using the destination Sandcat plugin. |
| `dmevals.local.pfx` | Create a synthetic lab certificate and private key for the destination. |
| `monkey.png` | Stage the matching EMU image and inspect its contents. MITRE's [APT29 payload guide](https://github.com/mitre-attack/attack-arsenal/blob/master/adversary_emulation/APT29/Emulation_Plan/Day%201/payload_configs.md) describes a `monkey.png` with embedded PowerShell; the filename does not establish that an image is benign. |
| `rar.exe` | Obtain the required RAR executable under its own license. |

The eight source-server paths are in `payload-requirements.json`. The Windows VMs
also need the separate endpoint tools and staging directories listed in
`../../docs/apt29-isolated-lab-setup.md`.

The default port installs only `upload.ps1`. For a new CALDERA server,
check which of the remaining files its EMU and Sandcat plugins already supply,
then stage or build only the missing files.
Rebuild the two agent binaries for the destination server rather than reusing
binaries that point to the old server.

The tested `upload.ps1` accepts an optional `AgentPaw` and sends it as
`X-Request-ID`. The versioned file is included. The installer patches the
tested original base. For the exact clean EMU variant found on the new Ubuntu
VM, it saves a backup and installs the pinned file. Other existing versions
are refused. Rebuild the
agent binaries for the destination server address and run the payload checker
below.

#### Verify all required payloads

After installing the port and provisioning the other payloads on the new
CALDERA server, run:

```bash
~/caldera/venv/bin/python ~/BASFramework/Scenarios/port.py payloads --caldera-root ~/caldera
```

The checker lists all eight required paths, reports missing or empty files,
and compares the five reusable files below with the original server. It checks
the two generated agents and lab certificate for presence only. These checks
do not establish that every ability executes successfully.

#### Compare payloads with the original server

The original CALDERA server's hashes are bundled in
`config/apt29-payload-reference.json`. The original server does not need this
repository. On the new CALDERA server, run:

```bash
~/caldera/venv/bin/python ~/BASFramework/Scenarios/port.py payloads \
  --caldera-root ~/caldera
```

The command reports `MATCH` or `DIFFERENT` for each of the five reusable files.
Use `--reference PATH` only when comparing with a different source server.
The comparison requires byte-for-byte matches for `Get-Screenshot.ps1`,
`Modified-SysInternalsSuite.zip`, `monkey.png`, `rar.exe`, and `upload.ps1`.
It checks the generated Sandcat agents and lab `.pfx` for presence only: their
bytes should be specific to the new server or lab. The reference contains file
names and hashes, no payload bytes or private key. Matching hashes still do
not prove that an ability executes successfully.

### Create the seven lab facts

`config/facts.example.json` records the seven required traits and nonsecret
lab defaults. `config/facts.example.yml` is an importable CALDERA example with
placeholder passwords. Verify the VM2 session ID with `query user` before each
run. The generated source in `local/apt29-s1-lab-facts.yml` contains actual
passwords and is ignored by Git.

For the new lab, create a fresh source **on Ubuntu** and answer its prompts:

```bash
~/caldera/venv/bin/python ~/BASFramework/Scenarios/port.py facts --output ~/apt29-s1-lab-facts.yml
~/caldera/venv/bin/python ~/BASFramework/Scenarios/port.py install --definitions-only --caldera-root ~/caldera --facts-file ~/apt29-s1-lab-facts.yml
```

If the dry run passes, stop CALDERA and install the source:

```bash
~/caldera/venv/bin/python ~/BASFramework/Scenarios/port.py install --definitions-only --caldera-root ~/caldera --facts-file ~/apt29-s1-lab-facts.yml --apply
```

Restart CALDERA and select this source for each APT29 operation. CALDERA
supplies `#{server}` and `#{paw}`. The private fact file stays on Ubuntu and
outside Git; a definitions-only install without `--facts-file` omits it.

### Prepared definitions and installer

The combined port command validates all nine lab profiles and 27 custom
abilities. The installer also checks the 18 pinned EMU definitions. The full
package installer checks the bundled APT29 uploader; `--definitions-only` intentionally skips that
check. Use `port.py payloads --caldera-root ~/caldera`
before claiming APT29 is ready to run.

`tools/check_apt29.py` validates the four APT29 profiles, all 30 source
references, 12 custom ability hashes, and the declared payload names. The
combined `Scenarios/port.py package` command runs this check automatically.

### Remaining clean-server acceptance checks

- Confirm all nine installed profiles appear in CALDERA after restart.
- Verify the edited uploader installed, provision the remaining files,
  rebuild both Sandcat agents for the destination server, and rerun the
  payload and uploader checks.
- Create a private fact source with all seven required traits and positive
  scores. Replace `example123`, verify the VM2 session ID and share, and select
  the source for each operation. The definitions installer does not check
  whether a fact source has been selected in CALDERA.
- Prepare the Windows VMs using the isolated-lab guide, then execute and
  inspect the four stages in VM1, VM1, VM2, VM1 order.

The source ZIP and audit JSON remain ignored by Git. This folder can be
published as a reproducible setup guide and tooling; the clean-server run is
still needed before claiming that the complete scenario has been validated.
