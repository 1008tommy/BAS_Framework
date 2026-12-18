# CALDERA lab scenarios

**Port all nine profiles together:** use the [server-side definitions import](#test-definitions-without-the-private-apt29-zip), or [package them](#create-the-transfer-package) for an offline transfer. Both include the four APT29 stages alongside the five smaller scenarios. The installer checks the required Stockpile, EMU, and Sandcat files before copying.

All nine original adversary exports are together in [exports](exports/): five
small scenario YAML files and four APT29 files named after their stage.

The [APT29 Scenario 1 portability bundle](portable/README.md#apt29-scenario-1) has
four adversary definitions, 12 custom abilities, a shareable fact-source
example, and tools for the eight lab payloads. The definitions-only install
passed on a new CALDERA server; APT29 payload setup, facts, and execution
remain unverified there. For a mentor starting from Git alone, read the
[clean-clone handover](portable/README.md#clean-clone-handover): the tested
private payload archive and real fact values are absent from Git.
The installable YAML for all nine profiles and the APT29 support files are
together under `portable/`.

These five profiles simulate small, repeatable techniques on an isolated Windows test VM. Their original adversary exports are in [exports](exports/). For another CALDERA server, install the [portable bundle](portable/README.md), which includes the ability definitions, the Thief-Lab fact source, and the required script payload.

## Transfer all scenarios

`Scenarios/port.py` packages and installs the five smaller lab scenarios and
all four APT29 S1 stage profiles together. The package contains nine adversary
profiles, 27 custom abilities, the Thief-Lab fact source, the small delivery
script, and, by default, the eight-file APT29 payload archive. The 18 other
APT29 abilities must come from a compatible EMU plugin; the installer checks
their exact hashes.

### Create the transfer package

On the source computer, with Python 3 and PyYAML installed:

```powershell
Set-Location 'C:\Users\darre\Documents\BASFramework'
python .\Scenarios\port.py package
```

This creates `Scenarios/dist/caldera-scenarios.zip`. It is ignored by Git and
contains lab agents, a private key, and third-party RAR. If the local APT29
fact source exists, it is also included and contains passwords and VM-specific
values. Transfer the ZIP only to the authorized isolated lab. Run `package
--without-facts` to omit the private fact source. The output path must not
already exist; add `--force` to replace an older package after the new ZIP is built.

### Test definitions without the private APT29 ZIP

On the new Ubuntu CALDERA server, clone this repository and check the profiles
directly. This avoids downloading the private payload ZIP to the Windows laptop:

```bash
git clone --depth 1 https://github.com/1008tommy/BAS_Framework.git "$HOME/BASFramework"
~/caldera/venv/bin/python ~/BASFramework/Scenarios/port.py install --definitions-only --caldera-root ~/caldera
```

If the repository is already cloned there, run `git -C ~/BASFramework pull --ff-only`
instead of cloning again. The first `install` is a dry run: success ends with
`All scenario checks passed` and copies nothing. If it reports an EMU error,
fix [EMU startup](../README.md#caldera-startup-troubleshooting) before applying.
The check requires matching Stockpile, EMU, and Sandcat plugin files, including
the 18 pinned EMU abilities. If it passes, press **Ctrl+C** in the terminal
running CALDERA, then install:

```bash
~/caldera/venv/bin/python ~/BASFramework/Scenarios/port.py install --definitions-only --caldera-root ~/caldera --apply
```

Restart CALDERA with the same server command from the [installation guide](../README.md#caldera-530-lab-installation), then confirm the nine profiles appear.
This installs nine profiles, 27 custom abilities, the Thief-Lab source, and
the small `lab-note.ps1` delivery script. The APT29 stages appear but cannot
run until their eight payload requirements and lab facts are supplied. Some
payloads may already exist in EMU or Sandcat; create destination-specific
agents and a synthetic certificate on the Ubuntu server. If its EMU
`upload.ps1` matches the tested base, apply the uploader change there:

```bash
~/caldera/venv/bin/python ~/BASFramework/Scenarios/portable/tools/patch_upload.py ~/caldera/plugins/emu/payloads/upload.ps1
~/caldera/venv/bin/python ~/BASFramework/Scenarios/portable/tools/check_apt29.py --caldera-root ~/caldera --check-payloads
```

The second command lists any remaining missing payloads. The first command
refuses an unrecognized uploader version and saves a backup before changing
it. See the [APT29 payload inventory](portable/README.md#payload-inventory-and-uploader-patch)
for the other seven paths. Create the private APT29 facts on Ubuntu and pass
`--facts-file` to both the dry run and `--apply` commands when ready to run
APT29; see [Create the seven lab facts](portable/README.md#create-the-seven-lab-facts).
To test the transfer ZIP itself, run
`python .\Scenarios\port.py package --definitions-only --force`
on Windows. It creates `Scenarios/dist/caldera-scenarios-definitions.zip`
without the private APT29 payloads or facts; use the `verify` and `install`
steps below after transferring it.

### Install on the new CALDERA server

Install and enable compatible Stockpile, EMU, and Sandcat plugins first. Stop
CALDERA, extract the ZIP **outside** the CALDERA checkout, and use CALDERA's
Python environment (with PyYAML installed):

```bash
cd "$HOME"
unzip caldera-scenarios.zip -d bas-transfer
~/caldera/venv/bin/python bas-transfer/Scenarios/port.py verify
~/caldera/venv/bin/python bas-transfer/Scenarios/port.py install --caldera-root ~/caldera
~/caldera/venv/bin/python bas-transfer/Scenarios/port.py install --caldera-root ~/caldera --apply
```

For a definitions-only ZIP, substitute `caldera-scenarios-definitions.zip` in
the `unzip` command; the installer reads its manifest and skips APT29 payloads
and private facts.
The first `install` command checks dependencies, file conflicts, payload
checksums (full package only), and EMU ability hashes without copying. `--apply` installs the nine
profiles and associated files. It refuses conflicting destination files. For
known earlier versions of the five smaller scenarios, add `--upgrade` to both
install commands.

If the private APT29 facts were excluded or the destination lab uses different
VM credentials or addresses, create a new source:

```bash
~/caldera/venv/bin/python bas-transfer/Scenarios/portable/tools/make_fact_source.py \
  --output "$HOME/apt29-s1-lab-facts.yml"
```

Pass `--facts-file "$HOME/apt29-s1-lab-facts.yml"` on **both** install
commands. The script prompts for seven values and writes passwords with
restricted file permissions. The source is installed into `data/sources`;
select it explicitly when starting each APT29 operation.

Restart CALDERA and confirm the five smaller profiles and four APT29 stage
profiles appear. APT29 stage 1, 2, and 4 target VM1; stage 3 targets VM2.
Each VM needs the separate lab preparation described in the [APT29 section](portable/README.md#apt29-scenario-1).
The definitions-only install passed on the new server, but APT29 payload and
fact setup and ability execution there are not yet validated. Run a test
operation before treating the migration as complete.

## Before any scenario

- Use a Windows lab VM with an active CALDERA agent that supports PowerShell (`psh`) and command prompt (`cmd`) executors.
- Ensure `C:\BASLab` exists on the VM. Use synthetic test data only.
- If measuring Wazuh detection, confirm that Sysmon and the Wazuh agent are collecting events from this VM.
- Start each operation with the intended Windows agent group and the atomic planner. Check each scenario's specific setup below.

### Prepare and check the Windows test VM

Open PowerShell as Administrator on the **Windows test VM**. These commands download the latest [prepare-windows-lab.ps1](endpoint/prepare-windows-lab.ps1) into the VM's Temp folder and run it. Change the CALDERA address if your server uses a different one. The execution-policy setting applies only to this PowerShell session.

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned -Force

$script = Join-Path $env:TEMP 'prepare-windows-lab.ps1'

Invoke-WebRequest -UseBasicParsing `
    -Uri 'https://raw.githubusercontent.com/1008tommy/WazuhAutomation/main/Scenarios/endpoint/prepare-windows-lab.ps1' `
    -OutFile $script `
    -ErrorAction Stop

Unblock-File -LiteralPath $script

& $script -Prepare -CalderaUrl 'http://192.168.234.128:8888'
```

The default mode (or `-CheckOnly`) only checks prerequisites. `-Prepare` creates `C:\BASLab\input\secretInfo.txt` containing a synthetic marker if the input directory is empty. It does not install security software, overwrite files, remove old artifacts, or run a CALDERA operation.

The script reports `BLOCKED` for leftover scenario artifacts, missing local commands, or unavailable Wazuh/Sysmon components. Review any existing files or tasks before using the corresponding scenario. The optional `-CalderaUrl` check tests TCP reachability, not CALDERA login or payload download. Run it on the endpoint; use [port.py](port.py) on the Ubuntu CALDERA server. If your lab uses another synthetic file extension, prepare that file yourself and set `file.sensitive.extension` to match; this helper prepares only the default `.txt` input.

## Discovery Scenario

**Profile:** [Discovery Scenario.yaml](exports/Discovery%20Scenario.yaml)

**What it does:** Runs six read-only Windows discovery abilities in order: current user (T1033), operating system (T1082), running processes (T1057), network configuration (T1016), services (T1007), and Windows Defender status and threat history (T1518.001). It creates no lab artifacts.

**Before running:**

- Confirm the agent supports both `cmd` and `psh`, and that Windows Defender cmdlets are available for the final ability. No starting fact source or payload is needed.
- Use the portable bundle's **Lab Windows Defender Enumeration** ability for the final step. It is a separate copy with no Atomic PowerShell parser, so changing it does not change the pre-made Atomic ability used by other profiles. The original UI export above records the ability ID used in the earlier test; importing that export alone still references the shared pre-made ability.

## Scheduled Task Creation

**Profile:** [Scheduled Task Creation.yaml](exports/Scheduled%20Task%20Creation.yaml)

**What it does:** Creates a task named `CALDERA-Lab-Test` with an `ONLOGON` trigger. The task's action creates an empty `C:\BASLab\task-executed` directory. A second ability starts the task immediately and verifies that the directory appears. This tests scheduled-task creation and execution (T1053.005).

**Before running:**

- Confirm `C:\BASLab` exists and the Windows agent can create and run scheduled tasks.
- Confirm that the `CALDERA-Lab-Test` task and `C:\BASLab\task-executed` directory are absent, so an earlier run cannot affect the result.

## Renamed Utility Lab

**Profile:** [Renamed Utility Lab.yaml](exports/Renamed%20Utility%20Lab.yaml)

**What it does:** Copies Windows `whoami.exe` to `C:\BASLab\masquerade-test\lab-helper.exe`, then executes the renamed copy and prints its original filename and output. This tests renamed-system-utility masquerading (T1036.003). The original `whoami.exe` is not changed.

**Before running:**

- Confirm `C:\BASLab` exists and `C:\Windows\System32\whoami.exe` is available.
- Confirm `C:\BASLab\masquerade-test` is absent before starting the operation.

## File Delivery and Execution Lab

**Profile:** [File Delivery and Execution Lab.yaml](exports/File%20Delivery%20and%20Execution%20Lab.yaml)

**What it does:** Downloads the harmless [lab-note.ps1](portable/required-payloads/lab-note.ps1) script from CALDERA to `C:\BASLab\delivery-test\lab-note.ps1` (T1105). The next ability runs that downloaded file (T1059.001) and verifies that it wrote an `executed.marker` file containing `LAB_EXECUTED`.

**Before running:**

- Put `lab-note.ps1` in the CALDERA server's `plugins/stockpile/payloads` directory. The portable bundle installer does this.
- Confirm that the Windows VM can reach the CALDERA server. The portable ability uses CALDERA's `#{server}` value; the standalone adversary export contains the original lab server address and needs that address updated on a different server.
- Confirm `C:\BASLab` exists and `C:\BASLab\delivery-test` is absent.
- Confirm the download ability has a parser that records its output as `host.file.downloaded`. The portable ability includes this parser.

## Thief-Lab

**Profile:** [Thief-Lab.yaml](exports/Thief-Lab.yaml)

**What it does:** Creates `C:\BASLab\staged`, finds one synthetic input file, copies it into the staging directory, compresses it into `C:\BASLab\staged.zip`, and uploads the archive to the lab CALDERA server. This covers local collection, staging, archiving, and exfiltration over the CALDERA channel (T1005, T1074.001, T1560.001, T1041).

**Before running:**

- Place exactly one synthetic file with the chosen extension in `C:\BASLab\input`. For example, `secretInfo.txt` matches the default `txt` value.
- In **Fact Sources**, open **Thief-Lab** and set `file.sensitive.extension` to the file's extension **without the dot**. Change `txt` to `csv` if the test file is a `.csv`. The portable source starts with `txt` and score `11`.
- Select the **Thief-Lab** fact source when creating the operation. Installing the source does not automatically attach it to an operation.
- Confirm `C:\BASLab\staged` and `C:\BASLab\staged.zip` are absent. Confirm Stockpile is enabled, since the compression and upload abilities come from it, and the Windows VM can reach the CALDERA server.

