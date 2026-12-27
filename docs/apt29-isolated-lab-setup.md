# APT29 isolated lab: build and run

Follow the steps in order for the two-host lab. Replace the example IPs and file paths for another environment. The [Windows helper for the smaller scenarios](../Scenarios/endpoint/prepare-windows-lab.ps1) does not prepare APT29. The APT29 port does not supply private facts, generated agents, the lab PFX, or every third-party payload.

Before starting, obtain the Windows and Ubuntu installation media, the supplied **local S1 management console** VM/package and matching Windows agent installer, a Wazuh agent MSI, and the [APT29 payloads not distributed by the port](../Scenarios/portable/README.md#payload-inventory-and-uploader-patch). Install server packages while package access is available, or use an approved offline installation method; the isolated lab network has no Internet route. The S1 management console itself requires the provided installation media and site credentials; this repository only documents its endpoint connection and verification.

| VM | Role | Example address |
| --- | --- | --- |
| CALDERA | Ubuntu, CALDERA 5.3.0, Stockpile, EMU, Sandcat | `10.77.29.10/24` |
| Wazuh | Ubuntu manager, indexer, dashboard | `10.77.29.11/24` |
| S1 | Local management console, `s1.apt29.test` | `10.77.29.12/24` |
| SCRANTON | First Windows 11 endpoint | `10.77.29.20/24` |
| NASHUA | Second Windows 11 endpoint | `10.77.29.21/24` |
| NEWYORK | Windows Server 2022, AD and DNS | `10.77.29.30/24` |

## 1. Connect the VMs and set addresses

1. Connect the two physical hosts by the dedicated lab Ethernet cable. In VMware Virtual Network Editor on **each** host, bridge `VMnet2` to that host's physical lab Ethernet adapter. Set each lab VM to one **Custom: VMnet2** adapter. Keep NAT, a second adapter, Internet Connection Sharing, and a default gateway off the lab link. The collector host can use `10.77.29.250/24` on its lab Ethernet adapter so it can reach the servers.
2. Assign the addresses above. For a new Windows VM, open `ncpa.cpl` → Ethernet → **Properties** → **Internet Protocol Version 4**. Use mask `255.255.255.0` and leave gateway blank. Set the clients' DNS to NEWYORK (`10.77.29.30`); NEWYORK uses itself for DNS. Set the Ubuntu servers' static addresses on their lab interfaces, keeping the correct Netplan interface match.
3. Confirm the IPs and routes now. Once the server services in step 3 are started, run the port tests below. There must be no IPv4 or IPv6 default route through the lab link:

   ```powershell
   ipconfig /all
   route print -4
   route print -6
   Test-NetConnection 10.77.29.10 -Port 8888
   Test-NetConnection 10.77.29.11 -Port 22
   ```

   On Ubuntu use `ip -br addr`, `ip route`, and `ip -6 route`. If the physical cable is later connected to a normal network, change the lab VMnet to host-only first.

## 2. Create the domain and join the clients

Install **Windows Server 2022 Standard Evaluation (Desktop Experience)** on NEWYORK with only the lab adapter. In Administrator PowerShell, run these in order. The rename and forest creation restart the VM; sign in again before the next command.

```powershell
Rename-Computer -NewName 'NEWYORK' -Restart
Install-WindowsFeature AD-Domain-Services -IncludeManagementTools
Install-ADDSForest -DomainName 'apt29.test' -DomainNetbiosName 'APT29' -InstallDNS
Get-ADDomain
Get-ADDomainController
ipconfig /all
```

The forest command prompts for a Directory Services Restore Mode password. Keep that and the domain Administrator password outside Git. Confirm NEWYORK resolves to `10.77.29.30`. Since the clients use NEWYORK for DNS, add the S1 console's lab address there if the `s1` record is absent:

```powershell
Add-DnsServerResourceRecordA -ZoneName 'apt29.test' -Name 's1' -IPv4Address '10.77.29.12'
Resolve-DnsName s1.apt29.test
```

On each Windows 11 client, set the lab IPv4 and DNS from step 1. In Administrator PowerShell, check AD DNS, join, and restart. Use `NASHUA` for `-NewName` on the second client.

```powershell
$labAdapter = (Get-NetAdapter | Where-Object Status -eq 'Up' | Select-Object -First 1).Name
Set-DnsClientServerAddress -InterfaceAlias $labAdapter -ServerAddresses '10.77.29.30'
Resolve-DnsName '_ldap._tcp.dc._msdcs.apt29.test' -Type SRV
Add-Computer -DomainName 'apt29.test' -NewName 'SCRANTON' -Credential (Get-Credential 'APT29\Administrator') -Restart
```

After restarting **each** client, sign in under the intended lab account and check:

```powershell
Get-CimInstance Win32_ComputerSystem | Select-Object Name,Domain,PartOfDomain
whoami
nltest /dsgetdc:apt29.test /force
Test-NetConnection NEWYORK -Port 389
Test-NetConnection 10.77.29.10 -Port 8888
```

Create the lab domain account used for movement (`APT29\APT29LabUser` in the example facts) on NEWYORK, if it does not exist. Keep its password private. In Administrator PowerShell on NEWYORK:

```powershell
$labPass = Read-Host 'APT29LabUser password' -AsSecureString
New-ADUser -Name 'APT29LabUser' -SamAccountName 'APT29LabUser' -AccountPassword $labPass -Enabled $true
```

Authorize it for the lab movement test on NASHUA, then verify its profile and rights there. In Administrator PowerShell on NASHUA:

```powershell
Add-LocalGroupMember -Group 'Administrators' -Member 'APT29\APT29LabUser'
Get-LocalGroupMember -Group 'Administrators' | Where-Object Name -Like '*APT29LabUser*'
```

`NASHUA\TestAccount2` is a different local account. Check `whoami`, `$env:USERPROFILE`, and `$PWD` in the account running the CALDERA agent before staging files.

## 3. Prepare the server and detection services

1. For a fresh Ubuntu CALDERA VM, follow the [CALDERA 5.3.0 installation commands](caldera-installation.md#install-caldera). Enable Stockpile, EMU, and Sandcat. Verify EMU starts without the `pyminizip` error and keep CALDERA running while agents and operations are active.
2. For a **new** Wazuh VM, follow the [versioned Wazuh 4.x lab setup](wazuh-installation.md#install-or-start-the-wazuh-server) for the manager, indexer, and dashboard. Do not run its installer over an existing manager. Check `sudo systemctl status wazuh-manager`. In `/var/ossec/etc/ossec.conf`, set `<logall_json>yes</logall_json>` inside the existing `<global>` element and run `sudo systemctl restart wazuh-manager`; the collector needs `archives.json` for events without alerts.
3. Start the supplied local S1 management console VM. From both Windows clients run `Test-NetConnection s1.apt29.test -Port 443`; it should resolve to `10.77.29.12` and succeed. Obtain the **Site Token** for the Windows agent from that console. The collection API uses a different token.

### Install Sysmon and Wazuh on both Windows clients

The original APT29 lab used **built-in Sysmon** on these Windows 11 VMs. In Administrator PowerShell, check for an existing Sysmon service first. Do not install built-in and standalone Sysmon together.

```powershell
Get-Service -Name 'Sysmon*' -ErrorAction SilentlyContinue
Enable-WindowsOptionalFeature -Online -FeatureName Sysmon
sysmon -i
Get-Service -Name 'Sysmon*'
Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 10 |
  Select-Object TimeCreated,Id
```

If Sysmon is already installed, skip `sysmon -i`. To use standalone `Sysmon64.exe` and the broader Event IDs 1/5/11 policy, follow the [Sysmon procedure](wazuh-installation.md#windows-sysmon-and-wazuh-event-collection) **instead**. Verify a fresh process creation Event ID 1 locally.

Transfer a Wazuh MSI compatible with the installed manager to each isolated client. Replace the example MSI path with the file you have. The original enrollment names were `WindowsHost1` and `WindowsHost2`; these are separate from the Windows names and Wazuh agent IDs.

```powershell
# On SCRANTON; use WindowsHost2 on NASHUA
msiexec.exe /i 'C:\Install\wazuh-agent-4.14.10-1.msi' /q WAZUH_MANAGER='10.77.29.11' WAZUH_AGENT_NAME='WindowsHost1'
Start-Service WazuhSvc
Get-Service -Name 'Wazuh*'
Test-NetConnection 10.77.29.11 -Port 1514
Test-NetConnection 10.77.29.11 -Port 1515
```

Inside the existing `<ossec_config>` element of `C:\Program Files (x86)\ossec-agent\ossec.conf`, add this once, then restart the service:

```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

```powershell
Restart-Service WazuhSvc
$marker = "apt29-sysmon-$([guid]::NewGuid().ToString('N'))"
cmd.exe /c echo $marker
Get-WinEvent -FilterHashtable @{
  LogName = 'Microsoft-Windows-Sysmon/Operational'
  Id = 1
  StartTime = (Get-Date).AddMinutes(-5)
} | Where-Object Message -Like "*$marker*" | Select-Object -First 1 TimeCreated,Id
```

On the Wazuh manager, run `sudo grep -F '<marker>' /var/ossec/logs/archives/archives.json` using the printed marker. Repeat on NASHUA with a new marker. Record each **current** Wazuh agent ID; the original lab used `004` and `005`, but new enrollments may differ.

### Trust S1 and install its Windows agents

On a new Windows VM, complete the [S1 name-resolution check](s1-installation.md#new-vm-connect-to-the-s1-console) before transferring the certificate.

On the S1 server, record the management certificate hash:

```bash
sha256sum /home/sentinel/certs/certificate.crt
```

On **each** Windows client in Administrator PowerShell, use the certificate transfer and checks used in this lab. Compare the Windows file hash with the server hash and check that the certificate is valid for `s1.apt29.test`:

```powershell
scp sentinel@10.77.29.12:/home/sentinel/certs/certificate.crt C:\Users\Public\s1-management.crt
Test-Path C:\Users\Public\s1-management.crt
Get-FileHash C:\Users\Public\s1-management.crt -Algorithm SHA256
$cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new('C:\Users\Public\s1-management.crt')
$cert | Format-List Subject,Issuer,NotAfter,Thumbprint
```

**Only if verified self-signed** (`Subject` equals `Issuer`), import that certificate into Local Computer Root and test HTTPS. If CA-issued, import the verified issuing root CA instead, then run the HTTPS test.

```powershell
Import-Certificate -FilePath C:\Users\Public\s1-management.crt -CertStoreLocation Cert:\LocalMachine\Root
(Invoke-WebRequest 'https://s1.apt29.test' -UseBasicParsing).StatusCode
```

Follow the [S1 Windows agent installation steps](s1-installation.md#install-and-check-the-windows-agent) on each guest. In the console, verify both agents are **online** under the intended site and **Detect** policy. On each endpoint, run the installed control tool and confirm the agent is loaded:

```powershell
$ctl = Get-ChildItem "$env:ProgramFiles\SentinelOne" -Recurse -Filter SentinelCtl.exe -File |
  Select-Object -First 1 -ExpandProperty FullName
& $ctl status
```

Repeat certificate trust on the collector PC if it accesses the S1 API. The [S1 troubleshooting steps](s1-installation.md#sentinelone-checks-and-troubleshooting) cover DNS, TLS, and installer code `2034`.

## 4. Port the APT29 profiles and set facts

On the CALDERA VM, use the [full scenario porting procedure](../Scenarios/README.md#transfer-all-scenarios). These are its core commands. The facts command prompts for private values. The first install is a dry check. Stop CALDERA before the second install with `--apply`, then restart it.

```bash
git clone --depth 1 https://github.com/1008tommy/BAS_Framework.git ~/BASFramework
git -C ~/caldera describe --tags --exact-match HEAD
git -C ~/caldera submodule status -- plugins/stockpile plugins/emu plugins/sandcat
~/caldera/venv/bin/python ~/BASFramework/Scenarios/port.py facts --output ~/apt29-s1-lab-facts.yml
~/caldera/venv/bin/python ~/BASFramework/Scenarios/port.py install --caldera-root ~/caldera --facts-file ~/apt29-s1-lab-facts.yml
~/caldera/venv/bin/python ~/BASFramework/Scenarios/port.py install --caldera-root ~/caldera --facts-file ~/apt29-s1-lab-facts.yml --apply
~/caldera/venv/bin/python ~/BASFramework/Scenarios/port.py payloads --caldera-root ~/caldera
```

If `~/BASFramework` already exists, use `git -C ~/BASFramework pull --ff-only` in place of the clone. Supply any missing files from the [eight-payload inventory](../Scenarios/portable/README.md#payload-inventory-and-uploader-patch). Build or stage the two Sandcat payloads for this server and create a **synthetic lab** `dmevals.local.pfx` for Step 2's private-key test. The port does not distribute the PFX or generated agents. Before the run, the payload check should show **eight OK** and **five MATCH** entries. A byte match does not prove the abilities will execute.

Set these seven facts to the destination lab's real values and select that source for **each** operation:

| Fact | Verify |
| --- | --- |
| `profile_user`, `profile_user_password` | SCRANTON account, profile, Downloads folder, and password; password is used in Step 4. |
| `pivot_machine_hostname` | SCRANTON resolves NASHUA. |
| `pivot.auth.username`, `pivot.auth.password` | Account can remotely execute on NASHUA. |
| `user.session.id` | Current interactive NASHUA session ID from `query user`; recheck immediately before Step 2. |
| `remote.file.share` | SCRANTON UNC share readable from the NASHUA agent account. |

CALDERA supplies `server` and `paw` at runtime.

## 5. Stage the endpoint files and access

Start an initial CALDERA agent on SCRANTON using the command generated by **Agents → Deploy an agent** in the CALDERA UI. Confirm it is online and supports `psh` and `cmd`. Step 1 stages another SCRANTON agent; Step 2 starts the NASHUA agent. Check the intended agent before each operation.

| Stage | Check before running |
| --- | --- |
| **1: SCRANTON** | Initial agent online; `C:\Users\Public\APT29Lab` writable and free of an earlier RTLO agent file. |
| **2: SCRANTON** | Pre-stage `C:\Users\<profile_user>\Downloads\SysInternalsSuite.zip` and a harmless Downloads `.txt`. The ability also fetches `Modified-SysInternalsSuite.zip` from CALDERA and populates `C:\Program Files\SysInternalsSuite`; allow writing there and PFX import to `Cert:\LocalMachine\My`. After staging, check `PsExec64.exe`, `psversion.ps1`, and `sdelete64.exe`. Supply a deliberately populated Chrome test profile if testing its database ability. |
| **2: movement to NASHUA** | SCRANTON reaches NASHUA on SMB `445`; the pivot account has remote rights and the chosen session is active. Confirm the new NASHUA agent is online before Step 3. |
| **3: NASHUA** | Pre-stage `C:\Users\Public\APT29Lab\sdelete64.exe` with agent write access and a harmless `.txt` in the **executing account's** profile. A NASHUA agent starting in `C:\Windows\System32` cannot rely on that working directory for writable staging. Create SCRANTON's `APT29Share` with a test file; grant NASHUA's agent account share **and** NTFS read access. |
| **4: SCRANTON** | Recheck `profile_user_password`. This stage forces a reboot; snapshot first. |

On SCRANTON, create the share if it does not already exist. These commands use the example domain account from the facts; replace it if yours differs. Run in Administrator PowerShell:

```powershell
New-Item -ItemType Directory -Path 'C:\Users\Public\APT29Share' -Force | Out-Null
Set-Content -LiteralPath 'C:\Users\Public\APT29Share\lab-test.txt' -Value 'Synthetic APT29 lab file'
New-SmbShare -Name 'APT29Share' -Path 'C:\Users\Public\APT29Share' -ReadAccess 'APT29\APT29LabUser'
icacls 'C:\Users\Public\APT29Share' /grant 'APT29\APT29LabUser:(OI)(CI)R'
```

If `APT29Share` already exists, inspect its path and permissions instead of running `New-SmbShare` again. Confirm NASHUA's Server service and Domain-profile SMB firewall rule are active for the movement step. Quick checks on **SCRANTON**:

```powershell
Test-Path 'C:\Users\TestAccount1\Downloads\SysInternalsSuite.zip'
Test-Path 'C:\Program Files\SysInternalsSuite\PsExec64.exe'
Test-Path 'C:\Program Files\SysInternalsSuite\psversion.ps1'
Get-SmbShare -Name APT29Share
Test-NetConnection NASHUA -Port 445
```

On **NASHUA**, run the share test as the intended domain agent account:

```powershell
query user
Test-Path 'C:\Users\Public\APT29Lab\sdelete64.exe'
Get-ChildItem '\\10.77.29.20\APT29Share'
Get-Service LanmanServer
```

On **CALDERA**, run `port.py payloads --caldera-root ~/caldera` from the [porting guide](../Scenarios/README.md#verify-the-port) to check all eight server payloads. The ZIP on SCRANTON and `sdelete64.exe` on NASHUA must be staged separately.

## 6. Snapshot, run, and collect

1. Make a coordinated clean snapshot of SCRANTON, NASHUA, and NEWYORK **after** domain join, agent enrollment, and file staging. After restore, start NEWYORK first. Recheck DNS, domain trust, CALDERA/Wazuh/S1 agent status, NASHUA session ID, S1 certificate trust, and current Wazuh/S1 agent IDs.
2. Run Steps 1–4 on SCRANTON, SCRANTON, NASHUA, SCRANTON. Check the intended agent **and fact source** before each operation. Step 4 reboots. A green CALDERA link alone does not prove that its expected file, archive, or remote process exists; check the output and artifact.
3. Keep Wazuh and S1 running throughout. Fill in the local [collection config](../automation/config.example.json), including current Wazuh IDs and the S1 API token. From `automation`, collect each finished operation:

   ```powershell
   python .\bas.py collect --list
   python .\bas.py collect --operation <operation-ID>
   ```

   For the first two stages, the live dashboard's **Run Steps 1 + 2** action waits until Step 2 finishes before collecting both. This can capture an S1 threat that appears only after later behavior; each stage still uses its own execution window. Check each run's `run-metadata.json`, host, Wazuh/S1 collection status, and evidence rows. CALDERA/API timestamps are UTC; convert local UI times before judging a gap.

Before calling the environment ready, confirm: both clients resolve the domain and S1 name; the intended CALDERA, Wazuh, and S1 agents are online; a fresh Sysmon marker reaches Wazuh archives from each client; the CALDERA payload check reports eight OK and five MATCH; the fact source and endpoint files match the chosen accounts; and NASHUA can read the SCRANTON share as the movement account.

## Troubleshooting

| Problem | Check |
| --- | --- |
| Fact or domain failure | Selected fact source, `whoami`, `nltest`, and current NASHUA session ID. |
| NEWYORK powers off unexpectedly | Check Windows Server evaluation status with `slmgr.vbs /xpr` and the VMware power events before treating it as an APT29 failure. If preparation requires activation, return its adapter to the isolated VMnet and recheck routes before any emulation run. |
| AD query fails despite a reachable domain controller | Check `whoami` and `Test-NetConnection NEWYORK -Port 389`. The original test failed under a local SCRANTON account even though DNS and LDAP were reachable; use the intended domain account. |
| Step 2 fails | SCRANTON Downloads ZIP, elevated rights, staged `PsExec64.exe`, SMB `445`, pivot rights, and NASHUA callback. |
| Step 3 fails | Test the SCRANTON share **from NASHUA** as the agent account; check both share and NTFS permissions, its test file, the executing user's `.txt`, and staged `sdelete64.exe`. |
| Wazuh data missing | Check `sudo systemctl status wazuh-manager`, manager daemon status, agent services, local Sysmon Event ID 1, a fresh marker in `archives.json`, and the current Wazuh ID. If the manager was off during the operation, the empty evidence is not a valid detection miss. |
| S1 installer reports `2034` or TLS error | Reboot once; verify DNS, port `443`, certificate hash and trust, and the current Site Token before reinstalling. Use the [S1 troubleshooting steps](s1-installation.md#sentinelone-checks-and-troubleshooting). |
| S1 data missing or delayed | Check current agent UUID, DNS and certificate trust, threat Identified Time, and collection window. A command in threat-scoped Explore is process telemetry, not necessarily an individual alert. |
| S1 Hunting reports cloud connectivity unavailable | Threats and their threat-scoped Explore stories can still work on the local console, but full Deep Visibility Hunting is unavailable until its cloud connection is configured. Use the available threat evidence and mark unsupported ability matches as not assessable. |
| No new S1 threat after a snapshot restore | Finish Step 2 and allow for reporting delay. Check the threat's Identified Time, the current online agent UUID, hash, and collection window. If the restored agent remains stale or no fresh event appears after these checks, **redeploy the S1 agent inside the affected Windows VM** with the current console package and Site Token (or restore a clean pre-agent snapshot and install it). Verify the new agent is online, then rerun the test. Old threats and offline duplicate endpoints remain in console history; redeployment does not guarantee every ability will alert. |
| Collection timestamps or outputs look wrong | Compare UTC window with local UI time; check `Get-Date` and `w32tm /query /status` on Windows, `date -u` and `timedatectl` on Ubuntu, and `df -h` on the servers. |
