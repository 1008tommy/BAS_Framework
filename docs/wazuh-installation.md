# Wazuh lab installation and event collection

These steps describe the original **Wazuh 4.x** lab used by the collector. Use an agent package compatible with the manager you actually installed. Do not apply these paths or 4.x deployment commands unchanged to a different major version.

## Install or start the Wazuh server

For a **new** Ubuntu Wazuh VM, use the [Wazuh 4.14 single-server installation guide](https://documentation.wazuh.com/4.14/quickstart.html) for the manager, indexer, and dashboard. If the server already exists, start it rather than running the installer again. Confirm the Windows VMs can reach its lab address (the APT29 example is `10.77.29.11`) and that `sudo systemctl status wazuh-manager` reports a running manager.

For the collector to read events that did **not** produce alerts, set `<logall_json>yes</logall_json>` inside the existing `<global>` element in `/var/ossec/etc/ossec.conf`, then run:

```bash
sudo systemctl restart wazuh-manager
```

The collector reads the manager's `alerts.json` and `archives.json` over SSH. Keep the manager running until operation evidence has arrived. See the [Wazuh 4.14 event logging guide](https://documentation.wazuh.com/4.14/user-manual/manager/event-logging.html).

## Install the Windows agent

Copy a compatible Wazuh MSI to each isolated Windows endpoint. The original APT29 lab used `wazuh-agent-4.14.10-1.msi` and distinct enrollment names `WindowsHost1` and `WindowsHost2`. In Administrator PowerShell, replace the path, manager address, and agent name for your lab:

```powershell
msiexec.exe /i 'C:\Install\wazuh-agent-4.14.10-1.msi' /q WAZUH_MANAGER='10.77.29.11' WAZUH_AGENT_NAME='WindowsHost1'
Start-Service WazuhSvc
Get-Service -Name 'Wazuh*'
```

Use `WindowsHost2` on NASHUA in the example lab. Confirm both agents are active in Wazuh and record their **current agent IDs**. The enrollment name, Windows hostname, and Wazuh ID can differ. For a different Wazuh version, follow that version's Windows agent deployment instructions.

## Windows Sysmon and Wazuh event collection

Use **one** Sysmon installation on each endpoint. The original APT29 Windows 11 VMs used built-in Sysmon; the standalone method below is for a VM using `Sysmon64.exe`. Do not install both. See the [APT29 lab setup](apt29-isolated-lab-setup.md#install-sysmon-and-wazuh-on-both-windows-clients) for the built-in commands.

1. Download [Sysmon from Microsoft](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon), extract `Sysmon64.exe` to `C:\Tools\Sysmon`, and open **Administrator PowerShell**. Create the lab policy:

   ```powershell
   New-Item -ItemType Directory -Path 'C:\Tools\Sysmon' -Force | Out-Null
   @(
     '<Sysmon schemaversion="4.82">'
     '  <HashAlgorithms>SHA256</HashAlgorithms>'
     '  <EventFiltering>'
     '    <ProcessCreate onmatch="exclude" />'
     '    <ProcessTerminate onmatch="exclude" />'
     '    <FileCreate onmatch="exclude" />'
     '  </EventFiltering>'
     '</Sysmon>'
   ) | Set-Content -LiteralPath 'C:\Tools\Sysmon\sysmon-baslab.xml' -Encoding UTF8
   ```

   This broad policy records process creation (ID 1), termination (ID 5), and file creation (ID 11). It can produce many events; use it only for the isolated lab.

2. If standalone Sysmon is **not installed**, install it. If `Sysmon64` is already running, update its policy instead:

   ```powershell
   & 'C:\Tools\Sysmon\Sysmon64.exe' -accepteula -i 'C:\Tools\Sysmon\sysmon-baslab.xml'
   ```

   Existing `Sysmon64` service only:

   ```powershell
   & "$env:WINDIR\Sysmon64.exe" -c 'C:\Tools\Sysmon\sysmon-baslab.xml'
   & "$env:WINDIR\Sysmon64.exe" -c
   ```

3. In `C:\Program Files (x86)\ossec-agent\ossec.conf`, add this block **once** inside the existing `<ossec_config>` element:

   ```xml
   <localfile>
     <location>Microsoft-Windows-Sysmon/Operational</location>
     <log_format>eventchannel</log_format>
   </localfile>
   ```

   Restart the Windows Wazuh agent:

   ```powershell
   Restart-Service WazuhSvc
   ```

4. Create a unique test file and confirm a local Sysmon Event ID 11:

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

5. After forwarding, confirm the manager received it:

   ```bash
   sudo grep -F 'sysmon-probe-' /var/ossec/logs/archives/archives.json | tail -n 1
   ```

If the Windows event exists but no archive record appears, check the Wazuh service, its Sysmon `<localfile>` entry, the manager archive setting, and the current agent ID. An archive event proves collection, **not** an alert. Start a **new** CALDERA operation after changing Sysmon; an earlier operation cannot gain events that were never logged.

References: [Microsoft Sysmon configuration](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon), [Wazuh 4.14 event channel collection](https://documentation.wazuh.com/4.14/user-manual/reference/ossec-conf/localfile.html), and [Wazuh 4.14 event archiving](https://documentation.wazuh.com/4.14/user-manual/manager/event-logging.html).
