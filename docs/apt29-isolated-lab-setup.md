# APT29 isolated lab setup (two-host example)

This guide describes the two-host lab used for CALDERA APT29 emulation and Wazuh detection testing in November–December 2026. The VM names and private addresses below are an **example allocation**; choose unused addresses on one private subnet when recreating it. The [root README](../README.md) covers the portable CALDERA setup and earlier scenarios. This page records the additional VM, file, account, and evidence prerequisites found while testing APT29 abilities; it does not repeat CALDERA installation or profile import steps.

Selected Day 1 APT29 abilities were exercised, including collection, a lab upload, and movement to `NASHUA`. This guide records the original setup work. SentinelOne was deployed later. Four finished APT29 operations now have same-run Wazuh and S1 evidence in the local collector. See the [shared outcome method](../automation/README.md#shared-wazuh-and-sentinelone-outcomes) for how the two controls are compared.

## Lab inventory

| Host | VM / role | Example lab IPv4 | Confirmed state in this lab |
| --- | --- | --- | --- |
| Host A (server host) | Ubuntu CALDERA server | `10.77.29.10/24` | CALDERA VM can be reached from a lab Windows VM; existing CALDERA 5.3.0 installation is documented in the root README. |
| Host A | Ubuntu Wazuh server | `10.77.29.11/24` | Wazuh manager, indexer, and dashboard were active; Sysmon events from both Windows clients reached `archives.json`. |
| Host B (Windows VM host) | Windows 11 Enterprise Evaluation, `SCRANTON` | `10.77.29.20/24` | Domain joined to `apt29.test`; built-in Sysmon and Wazuh agent installed. Wazuh enrollment name `WindowsHost1`, ID `004` before the domain join. |
| Host B | Windows 11 Enterprise Evaluation, `NASHUA` | `10.77.29.21/24` | Domain joined to `apt29.test`; built-in Sysmon and Wazuh agent installed. Wazuh enrollment name `WindowsHost2`, ID `005` before the domain join. |
| Host B | Windows Server 2022 Standard Evaluation (Desktop Experience), `NEWYORK` | `10.77.29.30/24` | Active Directory Domain Services and DNS for `apt29.test`; `Get-ADDomain` and `Get-ADDomainController` returned the expected domain and controller. |

The Windows client build shown during setup was `26100`, which is Windows 11 24H2. `Get-ComputerInfo.WindowsProductName` showed a stale `Windows 10 Enterprise Evaluation` registry value on one client; the Windows 11 watermark and build identify the installed OS. See [Microsoft's Windows 11 release information](https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information) and the [PowerShell property reference](https://learn.microsoft.com/en-us/dotnet/api/microsoft.powershell.commands.computerinfo).

The Wazuh **agent enrollment name**, Windows **computer name**, and CALDERA **agent name** are separate identifiers. Record the agent ID and Windows hostname in each test run instead of assuming they match.

## Isolated network between the two hosts

1. Connect the two hosts directly with a dedicated Ethernet cable. In VMware's **Virtual Network Editor** on each host, bridge the lab VMnet (VMnet2 in this example) to that host's **physical Ethernet adapter connected to the cable**. The adapter's vendor and display name vary by computer; identify it from the Windows Ethernet connection or `Get-NetAdapter`. Select it explicitly instead of auto-bridging to Wi-Fi, Wi-Fi Direct, or another virtual adapter.
2. Connect **one network adapter per lab VM** to the custom lab VMnet (**Custom: VMnet2** in this example). Do not attach an Internet-connected bridge, NAT, a second adapter, or a shared Internet connection to a lab VM. The physical hosts may use Wi-Fi separately; Internet Connection Sharing, Windows Network Bridge, and host IP forwarding must remain off.
3. Keep the **VMware Bridge Protocol** enabled on the physical Ethernet adapters. Initially the hosts' IPv4/IPv6 bindings were disabled, so the PCs themselves could not reach guest IPs. Host B was later given a dedicated Ethernet address of `10.77.29.250/24`, **without a default gateway**, so its collector and browser could reach `10.77.29.10:8888` and `10.77.29.11:22`. This host address does not give the guests an Internet route. Do not add a gateway, Internet Connection Sharing, or a Windows Network Bridge to the lab link. The host's dedicated Ethernet connection does not need public DNS servers; the Windows guests use `NEWYORK` for lab DNS.
4. Give the VMs distinct static addresses on the same private subnet, using the inventory table as an example. Do **not** set a default gateway. After the domain controller exists, set both Windows clients' DNS server to its private address (`10.77.29.30` in this example); the domain controller uses itself for DNS. For the Ubuntu VMs, preserve the existing `/etc/netplan/00-installer-config.yaml` interface match while setting static addresses on the lab interface.
5. Before an APT29 run, verify each guest's address and routes. On Ubuntu use `ip -br addr`, `ip route`, and `ip -6 route`; on Windows use `ipconfig /all`, `route print -4`, and `route print -6`. There should be no IPv4 or IPv6 default route. From a Windows lab VM, check `ping 10.77.29.10`, `ping 10.77.29.11`, and `Test-NetConnection 10.77.29.10 -Port 8888`.

When a host's Ethernet cable is reconnected to a normal home or office network, **the lab VMnet must not remain bridged to that network**. In the tested setup, VMnet2 was changed to host-only for that use. Before the next lab session, reconnect the direct cable, restore the physical Ethernet bridge on both hosts, check the host address and routes, and repeat the guest route and connectivity checks. A working ping alone does not prove that the guests have no other route.

On Host B, verify that these connections use its dedicated Ethernet address (`10.77.29.250`), not its Wi-Fi address:

```powershell
Test-NetConnection 10.77.29.10 -Port 8888
Test-NetConnection 10.77.29.11 -Port 22
```

### Configure IPv4 when starting a new Windows VM

On a fresh Windows guest, the private link may not provide DHCP. If `ipconfig` shows no usable IPv4 address or a `169.254.x.x` address, set the address manually before testing connectivity:

1. Confirm the VM has one network adapter connected to the lab VMnet. Start Windows, press **Win+R**, enter `ncpa.cpl`, and open the active **Ethernet** adapter's **Properties**.
2. Select **Internet Protocol Version 4 (TCP/IPv4) > Properties**, then **Use the following IP address**. Enter an unused address for that VM (`10.77.29.20`, `.21`, or `.30` in the example table) and subnet mask `255.255.255.0`. Leave **Default gateway** empty.
3. For the domain controller, set **Preferred DNS server** to its own private address. For a Windows client, set DNS to the domain controller's private address after DNS is running; until then, it can be left blank. Do not use a public DNS server on the isolated guest.
4. Click **OK** to close both dialogs. In PowerShell, run `ipconfig /all` and `route print -4` to confirm the chosen address, mask, and absence of a default gateway. Then test access to the other lab VMs. If this is a domain client, also check `Resolve-DnsName '_ldap._tcp.dc._msdcs.apt29.test' -Type SRV` before joining the domain.

## VMware guest integration and snapshots

VMware Tools remained installed for normal VM functions. On each Windows test VM, **VM > Settings > Options > Guest Isolation** had copy/paste and drag/drop disabled, and **Options > Shared Folders** was disabled after the offline installer transfer. Disconnect USB devices passed through to a test VM before an emulation run. These settings reduce ordinary host/guest transfer paths; they are not a guarantee against every host exposure.

The two Windows clients were snapshotted after Sysmon/Wazuh event collection worked. A later three-VM snapshot set was recommended after the clients joined the domain; its completion was not independently confirmed. For repeatable test resets, create a **named, clean snapshot set** after domain join, agent enrollment, and required file staging. Shut down the clients first and the domain controller last; restore **all three together** and start `NEWYORK` before the clients. Restoring only an old domain controller state can leave clients and domain accounts out of sync. Check that the Wazuh enrollment IDs still match after a restore. Treat snapshots as lab reset points, not as a substitute for an [AD DS system-state backup](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/introduction-to-active-directory-domain-services-ad-ds-virtualization-level-100).

## Windows Server domain controller

Host B's Windows Server VM was installed from the Windows Server 2022 ISO using **Standard Evaluation (Desktop Experience)**, not Server Core. The tested VM had 4 GB RAM, a 60 GB virtual disk, and only the lab VMnet. Creating the VMware VM with **I will install the operating system later**, then attaching the ISO manually, avoided a `No images are available` setup screen associated with VMware's automated installation path. The Server was assigned `10.77.29.30/24`, DNS `10.77.29.30`, and no gateway. It could ping both Ubuntu servers before promotion.

The domain was created in an elevated PowerShell session with these commands, with reboots after the rename and forest creation:

```powershell
Rename-Computer -NewName 'NEWYORK' -Restart
Install-WindowsFeature AD-Domain-Services -IncludeManagementTools
Install-ADDSForest -DomainName 'apt29.test' -DomainNetbiosName 'APT29' -InstallDNS
```

The forest command prompts for a separate Directory Services Restore Mode password. Do not put that password, the domain Administrator password, or an evaluation key in this repository. Validation on `NEWYORK`:

```powershell
Get-ADDomain
Get-ADDomainController
ipconfig /all
```

The observed result identified `NEWYORK.apt29.test` at `10.77.29.30` as the domain controller and global catalog. See [Microsoft's AD DS installation guide](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/deploy/install-active-directory-domain-services--level-100-).

On each Windows client, set DNS to the domain controller, confirm the AD DNS record resolves, then join with domain Administrator credentials. The original emulation content refers to `scranton`, so the first client was named `SCRANTON`; the second was named `NASHUA`.

```powershell
$labAdapter = (Get-NetAdapter | Where-Object Status -eq 'Up' | Select-Object -First 1).Name
Set-DnsClientServerAddress -InterfaceAlias $labAdapter -ServerAddresses '10.77.29.30'
Resolve-DnsName '_ldap._tcp.dc._msdcs.apt29.test' -Type SRV
# Run on the first client; use NASHUA as -NewName on the second client.
Add-Computer -DomainName 'apt29.test' -NewName 'SCRANTON' -Credential (Get-Credential 'APT29\Administrator') -Restart
```

After the restart, sign in again and confirm the join:

```powershell
Get-CimInstance Win32_ComputerSystem | Select-Object Name, Domain, PartOfDomain
```

The two client joins were reported successful. DNS discovery and an AD secure-channel check should be repeated after a snapshot restore. See [Microsoft's domain join guide](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/join-computer-to-domain).

**Evaluation license:** The domain controller later powered off unexpectedly while Windows reported notification mode. It was temporarily connected to VMware NAT for evaluation activation; `slmgr.vbs /ato` reported success and `slmgr.vbs /xpr` showed a future expiry. Its adapter was then returned to **Custom: VMnet2**, `10.77.29.30/24`, DNS `127.0.0.1`/itself, and **no default gateway**. `Resolve-DnsName NEWYORK.apt29.test` and `nltest /dsgetdc:apt29.test /force` succeeded afterward. If the server starts powering off again, check `slmgr.vbs /xpr` and the VMware power events before attributing it to inactivity. Any temporary NAT connection belongs only in clean preparation, before an emulation run. See the [Microsoft Evaluation Center](https://www.microsoft.com/en-us/evalcenter/download-windows-server-2022).

## Windows Sysmon and Wazuh collection

These **new Windows 11 clients used built-in Sysmon**, available as a Windows optional feature. This differs from the standalone `Sysmon64.exe` method in the root README. Built-in and standalone Sysmon should not coexist on one endpoint. The observed setup enabled the optional feature, installed the service, and checked the local Operational log:

```powershell
Enable-WindowsOptionalFeature -Online -FeatureName Sysmon
sysmon -i
Get-Service -Name 'Sysmon*'
Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 10 |
  Select-Object TimeCreated, Id
```

The local event list showed process creation (Event ID `1`) and process termination (Event ID `5`). A custom Sysmon XML policy and file creation Event ID `11` have **not** been verified on these two new clients. See [Microsoft's built-in Sysmon instructions](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/how-to-enable-sysmon).

The isolated Windows VMs could not resolve `packages.wazuh.com`. The Wazuh agent MSI was downloaded on a host with Internet access and transferred to each clean guest before guest sharing was disabled. Install the MSI on each client with the manager's private address (`10.77.29.11` here) and a **unique** enrollment name, then start the agent. For example, from an elevated PowerShell prompt with the MSI already on the guest:

```powershell
msiexec.exe /i 'C:\Install\wazuh-agent-4.14.10-1.msi' /q WAZUH_MANAGER='10.77.29.11' WAZUH_AGENT_NAME='WindowsHost1'
Start-Service WazuhSvc
Get-Service -Name 'Wazuh*'
```

Replace the MSI path with the actual local path; use `WindowsHost2` on the second client. The current [Wazuh Windows agent installation guide](https://documentation.wazuh.com/current/installation-guide/wazuh-agent/wazuh-agent-package-windows.html) shows the supported MSI properties. The dashboard showed the agents active. From a client, TCP ports `1514` and `1515` on the manager had previously tested reachable on the isolated link.

Add this block **once** within the existing `<ossec_config>` section of `C:\Program Files (x86)\ossec-agent\ossec.conf` on **each client**:

```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

Restart the agent after saving:

```powershell
Restart-Service WazuhSvc
```

On the Wazuh manager, `<logall_json>yes</logall_json>` within `<global>` in `/var/ossec/etc/ossec.conf` is required for `/var/ossec/logs/archives/archives.json` to retain all collected events, including those without alerts. Restart `wazuh-manager` after changing that setting. The existing [Sysmon/Wazuh section](../README.md#windows-sysmon-and-wazuh-event-collection) explains archives and alerts in more detail; see also [Wazuh event channel collection](https://documentation.wazuh.com/current/user-manual/capabilities/log-data-collection/configuration.html).

### Evidence that the two client pipelines worked

On the first client, PowerShell ran `cmd.exe /c echo wazuh-sysmon-probe-241124`; the second used `wazuh-sysmon-probe-vm2-241124`. On the manager, these lookups returned JSON archive records:

```bash
sudo grep -F 'wazuh-sysmon-probe-241124' /var/ossec/logs/archives/archives.json
sudo grep -F 'wazuh-sysmon-probe-vm2-241124' /var/ossec/logs/archives/archives.json
```

The first record had agent ID `004`, enrollment name `WindowsHost1`, IP `10.77.29.20`; the second had ID `005`, `WindowsHost2`, IP `10.77.29.21`. Both included a Sysmon process creation Event ID `1` and Wazuh rule `92004`, level `4`, for PowerShell spawning `cmd.exe`. This proves collection and one **generic process-chain alert**. It does **not** establish APT29 technique coverage. After a domain join or snapshot restore, repeat a unique marker test and confirm the correct agent ID, hostname, timestamp, and Wazuh service state.

## APT29 Day 1 readiness on the Windows VMs

The profile and the lab variants are **not interchangeable**. Check each selected ability's target host, payload list, fact values, running account, and output path before starting the chain. A successful CALDERA link can mean only that a process or background job started; check the actual artifact or telemetry needed for the experiment. Use benign test data in the profiles.

| Stage / dependency | What must be present or checked |
| --- | --- |
| Initial agent and profile | The lab RTLO step expects its `apt29-lab-sandcat.scr` payload in the executing agent's working directory. If it reports `Lab payload missing`, check staging and the current directory. Its destination-file guard also blocks reruns when an earlier lab agent file is still present; restore the clean snapshot or inspect that specific artifact. |
| Discovery and movement tools | On `SCRANTON`, `C:\Program Files\SysinternalsSuite` must contain `psversion.ps1` for the AD search and `PsExec64.exe` for the lab movement step. Check the files before the run; the original profile also contains Internet download steps that will not succeed on this isolated subnet. |
| Account context | Earlier `SCRANTON` tests used local `SCRANTON\TestAccount1`. Cross-host tests used `APT29\APT29LabUser`, whose profile is `C:\Users\APT29LabUser`; `NASHUA\TestAccount2` is a separate local profile. `whoami`, `$env:USERPROFILE`, `$env:APPDATA`, and `$PWD` determine where files and modules actually go. Wazuh runs as a system service and does not disappear when a different user signs in. |
| Credential and collection inputs | Chrome must be installed with a deliberately populated lab profile for the Chrome database ability; an empty/missing database previously returned `statement failed rc = 1`. The certificate test needs its `.pfx` payload. `Get-Screenshot.ps1`, `upload.ps1`, and `Rar.exe` must be available to the appropriate ability. Seed a harmless matching file, such as `Documents\apt29-lab-test.txt`, in the **executing user's** profile before document collection. |
| Writable staging | A non-elevated agent on `NASHUA` started in `C:\WINDOWS\system32` and could not write a payload there. `C:\Users\Public\APT29Lab` was confirmed writable and was used for staged scripts such as `Get-Screenshot.ps1` and `upload.ps1`. Verify the script exists at the path the command imports; server-side availability alone does not put it in the agent's current directory. |
| NASHUA movement | The tested lab variant used the plain `sandcat.go-windows` payload; the `sandcat.go-windows-upx` build exited after a Go panic in this lab. `NASHUA` must be reachable from `SCRANTON` on SMB TCP `445`, with `LanmanServer` listening and **File and Printer Sharing (SMB-In)** enabled for the active Domain firewall profile. Use a valid account authorized on the target; keep credentials out of this guide and source control. |
| Remote share | The lab discovery step used `remote.file.share = \\10.77.29.20\APT29Share`. On `SCRANTON` this share points to `C:\Users\Public\APT29Share` and contains a benign `lab-test.txt`. Both the share and NTFS permissions must grant the intended domain user read access. A local `NASHUA\TestAccount2` session was denied; `APT29\APT29LabUser` could list the file after authenticating. |
| Archives and cleanup | Document collection first makes `$env:APPDATA\working.zip`, then `$env:USERPROFILE\Desktop\working.zip` using `Rar.exe`. The staged-file cleanup used `sdelete64.exe` at the stable per-machine path `C:\Users\Public\APT29Lab\sdelete64.exe`; it was copied there offline. Check for both archives and the tool on the **host where the ability runs**. Confirm deleted files with `Test-Path`; a wrapper's `Removed` message alone can be misleading. |

### Troubleshooting observations from the ability tests

- **AD search returned “domain could not be contacted”:** `SCRANTON` was joined to `apt29.test`, DNS pointed to `10.77.29.30`, `nltest /dsgetdc:apt29.test /force` found `NEWYORK`, and TCP `389` succeeded. The failure occurred under a local `SCRANTON\...` identity. Use an intended lab domain account for this original ability, then verify `whoami` and test the bind if it still fails. DNS or LDAP reachability alone does not establish the account context.
- **PowerShell remoting failed:** `Enable-PSRemoting -Force` made `Test-WSMan SCRANTON` succeed, but `Invoke-Command` then returned access or host-process errors under the tested local account. Treat listener reachability and remoting authorization as separate checks; a local-lab identification ability was used for that step instead.
- **PsExec reported a nonzero exit code or CALDERA timed out:** With detached launch (`-d`), PsExec printed `python.exe started on NASHUA with process ID ...`; the reported value matched the new PID and was not proof that launch failed. A subsequent remote `tasklist` check could stall until the link timed out. Verify the target file, process, and **live NASHUA agent** independently. A brief `alive` status was insufficient: the UPX payload later crashed, while the plain Windows payload ran in the lab.
- **Document collection found no files:** The executing account was `APT29\APT29LabUser`, so its profile was searched, not `TestAccount2`'s. The stock `ChildItem -Path $env:USERPROFILE\ -Include ... -Recurse` pattern did not find the test `.txt`; the lab version used a wildcard path such as `"$env:USERPROFILE\*"`, `-File`, and an explicit nonempty-file check. The corrected run found one file and created the Desktop archive.
- **Upload failed or returned HTTP 500:** Check the actual archive path, existing destination archive (`Compress-Archive -Force` on rerun), and whether `#{profile_user}` resolves to the executing profile. The lab `upload.ps1` accepts an agent ID and sends it in `X-Request-ID`; the lab ability supplies the current agent ID. The later upload returned HTTP `200` with `IsSuccessStatusCode: True`. Keep PowerShell statements separated by semicolons because ability execution can collapse displayed line breaks.
- **Cleanup and repeated runs:** A cleanup link or message is insufficient evidence. Check the named staged files and jobs, and restore the clean snapshots when a persistence service or RTLO destination already exists. Do not delete broad directories or other accounts' data to force a rerun.

## Wazuh evidence, time zones, and collection

Start and verify the Wazuh manager **before** an operation, and leave it running until evidence has arrived. A previous collection of an operation run while the Wazuh server was off returned zero alerts and archives. Its `missed`/no-evidence rows are **not assessable as detection results**; rerun with the manager on. Confirm that both agents are active and that a new, harmless process event from each VM appears in `archives.json` before testing detection. A CALDERA agent's `alive` status says nothing about the Wazuh service.

The [automatic collector](../automation/README.md) can read a **finished** operation from the PC on Host B, which now reaches CALDERA at `10.77.29.10:8888` and Wazuh SSH at `10.77.29.11:22` over its `10.77.29.250` lab address. In its local, untracked `config.json`, map Wazuh IDs to hostnames as `"wazuh_agent_ids": {"SCRANTON": "004", "NASHUA": "005"}`. Keep `windows_host: SCRANTON` and `wazuh_agent_id: 004` as the default for ordinary single-VM operations. Confirm the IDs in Wazuh after re-enrollment or snapshot restore. Run `python bas.py collect --list`, then `python bas.py collect --operation <id>` from the collector directory; `--host NASHUA` narrows a multi-host operation when needed. A multi-host operation produces one evidence folder per host. The local website's launch workflow has its own target restrictions; use collection of a completed operation for this APT29 review.

When the collector prompts for `user@10.77.29.11`, enter that **Ubuntu SSH account's** password, not a Windows VM password or the Wazuh dashboard password. TCP `22` being open confirms reachability, not SSH authentication. Keep the local `config.json` and run outputs out of source control.

CALDERA operation/API times and the collector's collection window are **UTC**. The Windows VM and CALDERA UI in this lab displayed Singapore time (**UTC+8**); for example, `20:30` on a client corresponds to `12:30 UTC` on the same date. Compare converted instants, not the displayed clock strings. The collector rejects collection if its PC clock and the Wazuh server differ by more than **30 seconds**. Before running, check `Get-Date` and `w32tm /query /status` on Windows, and `date -u` plus `timedatectl` on Ubuntu. Correct clock drift before interpreting event gaps.

Also check free space on the Ubuntu servers before an operation (`df -h`; check any user quota where configured). CALDERA previously exited during report writing with `OSError: [Errno 122] Disk quota exceeded`. Preserve reports and the collected run folder before clearing only known, expendable lab output.

Record the snapshot set, operation ID, host and Wazuh agent IDs, UTC start/end window, ability statuses, matching archives, alerts, and missing evidence for each run. The two client agents do **not** cover `NEWYORK`'s AD events. Wazuh process telemetry and a generic alert were verified during the original setup. The four later APT29 collections matched Wazuh and S1 rows by CALDERA link ID. S1 had no known threat story for `NASHUA`, so its ability outcomes there are not assessable. The latest stage 4 Wazuh archive snapshot was partial because the current daily file ended with an unfinished record; its positive evidence is retained, but collection completeness is not established.
