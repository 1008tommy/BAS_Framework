# CALDERA lab scenarios

The port installs ten profiles together: six small lab scenarios and four APT29 stages. The original adversary exports are in [exports](exports/). APT29 also needs compatible EMU abilities, payloads, and lab facts. [Shellcode support](../docs/shellcode.md) was explored separately and is not part of the port.

## Transfer all scenarios

### Install from a Git clone

On the destination CALDERA server, ensure Stockpile, EMU, and Sandcat are installed and enabled. Use a CALDERA checkout at ~/caldera and its Python environment.

~~~bash
git clone --depth 1 https://github.com/1008tommy/BAS_Framework.git ~/BASFramework
~~~

If BASFramework already exists, run git -C ~/BASFramework pull --ff-only instead.

#### Check CALDERA and plugin versions

Run on the destination CALDERA server:

~~~bash
git -C ~/caldera describe --tags --exact-match HEAD
git -C ~/caldera submodule status -- plugins/stockpile plugins/emu plugins/sandcat
~~~

Expect tag `5.3.0` and a leading space on each plugin line (`+` different commit, `-` uninitialized, `U` conflict). The laptop matched EMU `fdb0bab`, Sandcat `0a35cd5`, and Stockpile `08f37d8`.

Confirm the plugins start without errors. The install dry check also compares all 18 APT29 EMU ability files.

For APT29, create the destination lab's seven facts before installing. Skip this step and omit --facts-file below if installing only the six smaller scenarios.

~~~bash
~/caldera/venv/bin/python ~/BASFramework/Scenarios/port.py facts --output ~/apt29-s1-lab-facts.yml
~~~

Run the dry check. It checks the ten profile definitions, 18 pinned EMU abilities, plugins, and file conflicts without copying files.

~~~bash
~/caldera/venv/bin/python ~/BASFramework/Scenarios/port.py install --caldera-root ~/caldera --facts-file ~/apt29-s1-lab-facts.yml
~~~

After it reports "All scenario checks passed", stop CALDERA, apply the install, and restart CALDERA.

~~~bash
~/caldera/venv/bin/python ~/BASFramework/Scenarios/port.py install --caldera-root ~/caldera --facts-file ~/apt29-s1-lab-facts.yml --apply
~~~

### Verify the port

1. Confirm all ten profiles appear in CALDERA. Select the new fact source for APT29 operations.
2. Run the payload check, stage any [missing files](portable/README.md#payload-inventory-and-uploader-patch), and rerun it:

   ~~~bash
   ~/caldera/venv/bin/python ~/BASFramework/Scenarios/port.py payloads --caldera-root ~/caldera
   ~~~

3. Check for eight OK entries and five MATCH entries. The two Sandcat agents and lab PFX are checked for presence only.
4. Record whether an endpoint operation was run. File checks do not confirm ability execution.

The laptop port check was done before LOLBAS was added: the then-current nine profiles installed, and the APT29 payload check reported eight OK and five MATCH. LOLBAS was verified separately as a scenario. That recorded check does not establish installation of the later ten-profile port or a full APT29 run on the laptop test server.

### Create the transfer package

For an offline transfer, on a computer with Python 3 and PyYAML:

~~~powershell
python .\Scenarios\port.py package --force
~~~

Copy Scenarios/dist/caldera-scenarios.zip to the CALDERA server. The ZIP includes the ten profiles, edited uploader, and original-server payload hashes. It excludes passwords, the PFX, and generated agents.

### Install on the new CALDERA server

Extract the offline ZIP outside ~/caldera. Use the extracted script path in place of ~/BASFramework/Scenarios/port.py for the facts, install, and payload commands above:

~~~bash
unzip ~/caldera-scenarios.zip -d ~/bas-transfer
~/caldera/venv/bin/python ~/bas-transfer/Scenarios/port.py verify
~~~

### Troubleshooting

- **EMU ability hash mismatch:** The EMU plugin may be a different version. Check its revision and inspect the changed ability before updating the port or claiming equivalence.
- **Payload DIFFERENT:** The file differs from the original server's SHA-256 hash. An EMU update or different payload build may explain it; check the file's source and contents before using it. Do not change the reference hash just to pass the check.
- **Missing payload:** See the [APT29 inventory](portable/README.md#payload-inventory-and-uploader-patch). The port supplies the edited upload.ps1 and stages the Step 1 `.scr` from an existing Windows Sandcat binary; build that binary and create the lab certificate for this destination.
- **Existing uploader or profile conflict:** The installer refuses unrecognized files. Inspect the difference. Use --upgrade on both install commands only for a known older bundle.
- **EMU startup or pyminizip error:** Follow the [CALDERA startup troubleshooting](../docs/caldera-installation.md#caldera-startup-troubleshooting), then rerun the dry check.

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
    -Uri 'https://raw.githubusercontent.com/1008tommy/BAS_Framework/main/Scenarios/endpoint/prepare-windows-lab.ps1' `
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

## LOLBAS Lab

**Profile:** [LOLBAS Lab.yaml](exports/LOLBAS%20Lab.yaml)

**What it does:** Runs five harmless actions through programs that are already built into Windows, based on Atomic Red Team tests. The steps run in this order:

| Program | Action | Technique |
| --- | --- | --- |
| `certutil` | Saves the CALDERA login page as a text file. | T1105 |
| `certutil` | Encodes a fake note as Base64 text, then decodes it. | T1140 |
| `bitsadmin` | Creates a paused download job named `BASLabJob` and never starts it. | T1197 |
| `forfiles` | Starts `hostname`, which prints the computer's name. | T1202 |
| `rundll32` | Starts `hostname`. | T1218.011 |

Files stay in `C:\BASLab\LOLBAS`. Every step has a cleanup command except the `rundll32` step, which leaves nothing behind.

**Before running:**

- Confirm the agent supports `psh` and the Windows VM can reach the CALDERA server. No fact source or payload is needed.
- Confirm that the `C:\BASLab\LOLBAS` directory and the `BASLabJob` download job are absent, so an earlier run cannot affect the result.

## Shellcode capability

CALDERA can run Windows shellcode through Sandcat's `shellcode` extension. A minimal return instruction completed in our lab after repairing the Sandcat executor setup; the Calculator examples crashed the test agent. Shellcode was not expanded into a scored scenario, so no shellcode ability or profile is included in this port. See the [setup, fix, and test results](../docs/shellcode.md).

## Thief-Lab

**Profile:** [Thief-Lab.yaml](exports/Thief-Lab.yaml)

**What it does:** Creates `C:\BASLab\staged`, finds one synthetic input file, copies it into the staging directory, compresses it into `C:\BASLab\staged.zip`, and uploads the archive to the lab CALDERA server. This covers local collection, staging, archiving, and exfiltration over the CALDERA channel (T1005, T1074.001, T1560.001, T1041).

**Before running:**

- Place exactly one synthetic file with the chosen extension in `C:\BASLab\input`. For example, `secretInfo.txt` matches the default `txt` value.
- In **Fact Sources**, open **Thief-Lab** and set `file.sensitive.extension` to the file's extension **without the dot**. Change `txt` to `csv` if the test file is a `.csv`. The portable source starts with `txt` and score `11`.
- Select the **Thief-Lab** fact source when creating the operation. Installing the source does not automatically attach it to an operation.
- Confirm `C:\BASLab\staged` and `C:\BASLab\staged.zip` are absent. Confirm Stockpile is enabled, since the compression and upload abilities come from it, and the Windows VM can reach the CALDERA server.

