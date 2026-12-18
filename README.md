# BAS Framework

This repository contains [CALDERA lab scenarios](Scenarios/README.md), a [portable scenario bundle](Scenarios/portable/README.md), and the [Wazuh and SentinelOne evaluation automation](automation/README.md).

## Local collection and dashboard

From PowerShell, open `C:\Users\darre\Documents\BASFramework\automation` and run:

```powershell
python .\bas.py collect --operation <operation-ID>
python .\bas.py build-dashboard
```

Open `automation\dashboard\index.html` to view the generated report. See the [automation guide](automation/README.md) for configuration and other commands.

## APT29 isolated lab setup

The [APT29 lab setup guide](docs/apt29-isolated-lab-setup.md) lists the network, domain, Wazuh, SentinelOne, snapshot, APT29 file, and collection steps, plus troubleshooting checks. The installation notes below cover a new CALDERA server.

The [APT29 Scenario 1 portability bundle](Scenarios/portable/README.md#apt29-scenario-1) contains four ordered adversary stages, the lab-created abilities, a shareable fact-source example, and tools for the eight required payloads. The definitions-only install passed on a new CALDERA server. APT29 payload setup, fact setup, and execution on that server still need validation. For mentor takeover, the [clean-clone handover](Scenarios/portable/README.md#clean-clone-handover) lists the private inputs that Git cannot recreate.

## CALDERA 5.3.0 lab installation

These are the steps used to set up the isolated Ubuntu CALDERA lab. They are installation notes for a fresh VM; an existing CALDERA server does not need to be reinstalled to use the scenario bundle.

The new VMware test used Ubuntu 26.04. If that VM freezes during startup, power it off and try disabling **Accelerate 3D graphics** in its VMware display settings before booting again.

1. Update Ubuntu, then reconnect after the reboot:

   ```bash
   sudo apt update && sudo apt upgrade -y
   sudo reboot
   ```

2. Install the prerequisites, including Go for building Sandcat agents. `tmux` is optional:

   ```bash
   sudo apt install -y git curl ca-certificates build-essential python3-pip python3-venv golang-go zlib1g
   ```

3. Install Node.js 22 from NodeSource and check its version:

   ```bash
   curl -fsSL https://deb.nodesource.com/setup_22.x -o /tmp/nodesource_setup.sh
   sudo -E bash /tmp/nodesource_setup.sh
   sudo apt install -y nodejs
   node --version
   ```

   This lab used Node.js 22 after the Ubuntu-packaged Node.js 18 failed its frontend build. CALDERA's published v5.3.0 minimum is Node.js 16; Node.js 22 is the version used for this lab, not a general minimum.

4. Clone the CALDERA 5.3.0 release and its plugin submodules:

   ```bash
   cd "$HOME"
   git clone --recursive --branch 5.3.0 https://github.com/mitre/caldera.git
   cd caldera
   ```

   `--recursive` fetches plugins such as Stockpile. The release tag pins CALDERA and its submodule revisions.

5. Install CALDERA and EMU Python dependencies in the same virtual environment:

   ```bash
   python3 -m venv venv
   source venv/bin/activate
   python -m pip install -r requirements.txt
   python -m pip install -r plugins/emu/requirements.txt
   python -c "import pyminizip; print('pyminizip available')"
   ```

   EMU needs `pyminizip` for its startup step. Install it inside CALDERA's venv, not with system `pip`.

6. If starting with `--insecure`, open `conf/default.yml` and add `- emu` under `plugins:` if it is absent. Keep `stockpile` and `sandcat` enabled. Build and start CALDERA:

   ```bash
   cd "$HOME/caldera"
   source venv/bin/activate
   nano conf/default.yml
   python3 server.py --insecure --build
   ```

   Wait for `All systems ready`. Run `hostname -I` to find the VM address, then open `http://<vm-ip>:8888` from a machine that can reach it. `--build` builds the web interface on first start or after frontend changes. `--insecure` uses `conf/default.yml` and its default credentials, so this mode is for the isolated lab only. A normal terminal works; keep it open while CALDERA runs. To leave the server running after disconnecting, install `tmux` with `sudo apt install -y tmux` and start `tmux new -s caldera` **before** the server command. Detach with **Ctrl+B**, then **D**; reconnect with `tmux attach -t caldera`.

### CALDERA startup troubleshooting

- **`Unable to import 'pyminizip'` / `Error enabling plugin=emu`:** Stop CALDERA, run `~/caldera/venv/bin/python -m pip install -r ~/caldera/plugins/emu/requirements.txt`, verify with `~/caldera/venv/bin/python -c "import pyminizip"`, then restart. A later `Enabled plugin: emu` log line alone does not prove its startup step succeeded; check that the error is gone.
- **`Error importing plugin=builder, No module named 'docker'`:** This is separate from EMU. Builder is not needed for the scenario definitions install.
- **Portable profiles:** Follow the [server-side definitions-only import](Scenarios/README.md#test-definitions-without-the-private-apt29-zip). Its first `install` command is a dry run; stop CALDERA with **Ctrl+C** before repeating it with `--apply`, then restart.

CALDERA installation and configuration references: [v5.3.0 installation guide](https://caldera.readthedocs.io/en/5.3.0/Installing-Caldera.html) and [server configuration](https://caldera.readthedocs.io/en/5.3.0/Server-Configuration.html).

## Windows Sysmon and Wazuh event collection

Use these steps on the Windows test VM after its Wazuh agent is installed and active. Sysmon must record the events locally, and the Wazuh agent must collect the Sysmon event channel. This lab configuration records process creation (Event ID 1), process termination (Event ID 5), and file creation (Event ID 11).

1. Download [Sysmon from Microsoft](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon), extract `Sysmon64.exe` to `C:\Tools\Sysmon`, and open **PowerShell as Administrator**.

2. Create the lab configuration:

   ```powershell
   New-Item -ItemType Directory -Path 'C:\Tools\Sysmon' -Force | Out-Null
   @'
   <Sysmon schemaversion="4.82">
     <HashAlgorithms>SHA256</HashAlgorithms>
     <EventFiltering>
       <ProcessCreate onmatch="exclude" />
       <ProcessTerminate onmatch="exclude" />
       <FileCreate onmatch="exclude" />
     </EventFiltering>
   </Sysmon>
   '@ | Set-Content -LiteralPath 'C:\Tools\Sysmon\sysmon-baslab.xml' -Encoding UTF8
   ```

   The empty `exclude` filters log all events of those three types. File creation can generate many events, so use this broad configuration for the isolated lab and tune it before wider use.

3. If Sysmon is **not installed**, install it with the configuration:

   ```powershell
   & 'C:\Tools\Sysmon\Sysmon64.exe' -accepteula -i 'C:\Tools\Sysmon\sysmon-baslab.xml'
   ```

   If the `Sysmon64` service is **already running**, update its configuration instead of reinstalling:

   ```powershell
   & "$env:WINDIR\Sysmon64.exe" -c 'C:\Tools\Sysmon\sysmon-baslab.xml'
   & "$env:WINDIR\Sysmon64.exe" -c
   ```

   The last command displays the active configuration. Confirm that it lists rules for ProcessCreate, ProcessTerminate, and FileCreate. The update takes effect without a restart.

4. In the Windows Wazuh agent file `C:\Program Files (x86)\ossec-agent\ossec.conf`, add this block inside the existing `<ossec_config>` element if an equivalent Sysmon entry is not already present:

   ```xml
   <localfile>
     <location>Microsoft-Windows-Sysmon/Operational</location>
     <log_format>eventchannel</log_format>
   </localfile>
   ```

   After changing that file, restart the Wazuh agent from Administrator PowerShell:

   ```powershell
   Restart-Service -Name Wazuh
   ```

5. For the evidence collector to find events that did not trigger alerts, enable JSON archives on the Wazuh manager. In `/var/ossec/etc/ossec.conf` on the Ubuntu Wazuh VM, set `<logall_json>yes</logall_json>` inside the existing `<global>` element, then run `sudo systemctl restart wazuh-manager`. If JSON archives are already enabled, leave the setting as it is.

6. Verify Event ID 11 on the Windows VM by creating a unique test file:

   ```powershell
   $probe = Join-Path $env:TEMP "sysmon-probe-$([guid]::NewGuid().ToString('N')).txt"
   New-Item -ItemType File -Path $probe | Out-Null
   Start-Sleep -Seconds 2
   Get-WinEvent -FilterHashtable @{
     LogName = 'Microsoft-Windows-Sysmon/Operational'
     Id = 11
     StartTime = (Get-Date).AddMinutes(-5)
   } | Where-Object { $_.Message.Contains($probe) } |
     Select-Object -First 1 TimeCreated, Id, Message
   ```

   The command should return an Event ID 11 `File created` record. If it does not, check the active Sysmon configuration from step 3.

7. After allowing time for forwarding, check the Wazuh manager's JSON archive:

   ```bash
   sudo grep -F 'sysmon-probe-' /var/ossec/logs/archives/archives.json | tail -n 1
   ```

   If the local Windows event exists but no archive record appears, check the Wazuh agent's Sysmon `<localfile>` entry, its service status, and the manager archive setting. An archived event confirms collection; it does not necessarily produce a Wazuh alert. Detection alerts depend on Wazuh rules. Start a **new** CALDERA operation after changing Sysmon, because earlier runs cannot contain events that were not logged at the time.

References: [Microsoft Sysmon usage and configuration](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon), [Wazuh Windows event channel collection](https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/localfile.html), and [Wazuh event archiving](https://documentation.wazuh.com/current/user-manual/manager/event-logging.html).
