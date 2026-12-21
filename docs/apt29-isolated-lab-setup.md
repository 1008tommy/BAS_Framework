# APT29 Windows lab checklist

[Port the scenarios](../Scenarios/README.md#transfer-all-scenarios) first. Replace the example IPs. The [Windows helper](../Scenarios/endpoint/prepare-windows-lab.ps1) does not check APT29.

| Server | Example address |
| --- | --- |
| CALDERA / Wazuh / S1 | `10.77.29.10` / `.11` / `.12` |
| SCRANTON / NASHUA / NEWYORK (AD + DNS) | `10.77.29.20` / `.21` / `.30` |

## 1. Prepare the VMs

1. Put the VMs on the isolated lab network. For two hosts, bridge each `VMnet2` to the dedicated Ethernet adapter. Use static `/24` IPs without NAT or a gateway; set client DNS to NEWYORK and resolve `s1.apt29.test`.
2. Create `apt29.test` on NEWYORK; join SCRANTON and NASHUA. On both clients, check `whoami`, `nltest /dsgetdc:apt29.test /force`, and CALDERA port `8888`.
3. Start an initial CALDERA agent on SCRANTON. Step 1 adds a SCRANTON agent; Step 2 adds a NASHUA agent. Check each appears online.
4. For detection comparison, install Sysmon, Wazuh, and S1 on both clients. Follow [Wazuh event setup](../README.md#windows-sysmon-and-wazuh-event-collection); verify Event ID 1 at the manager. Follow the [S1 certificate steps](../README.md#sentinelone-certificate-on-windows-endpoints) before agent installation; trust the certificate on the collector too. Confirm online agents, **Detect** policy, and a site-scoped collection API token.

## 2. Set the seven CALDERA facts

Create the fact file with `port.py facts` per the [porting steps](../Scenarios/README.md#install-from-a-git-clone). Install with `--facts-file`; select that source for **each** operation.

| Fact | Verify |
| --- | --- |
| `profile_user`, `profile_user_password` | SCRANTON account, profile, Downloads folder, and password; password is used in Step 4. |
| `pivot_machine_hostname` | SCRANTON resolves NASHUA. |
| `pivot.auth.username`, `pivot.auth.password` | Account can remotely execute on NASHUA. |
| `user.session.id` | Current interactive NASHUA session ID from `query user`; recheck before Step 2. |
| `remote.file.share` | SCRANTON UNC share readable from the NASHUA agent account. |

CALDERA supplies `server` and `paw` at runtime.

## 3. Check each stage

| Stage | Check before running |
| --- | --- |
| **1: SCRANTON** | Initial agent online; `C:\Users\Public\APT29Lab` writable and free of an earlier RTLO agent file. |
| **2: SCRANTON** | Pre-stage `C:\Users\<profile_user>\Downloads\SysInternalsSuite.zip` and a harmless Downloads file. Allow writing to `C:\Program Files\SysInternalsSuite` and PFX import to `Cert:\LocalMachine\My`. After staging, check `PsExec64.exe` and `psversion.ps1`. Supply a Chrome test profile if needed. |
| **2: movement to NASHUA** | SCRANTON reaches NASHUA on SMB `445`; the pivot account has remote rights and the chosen session is active. Confirm the new NASHUA agent is online before Step 3. |
| **3: NASHUA** | Pre-stage `C:\Users\Public\APT29Lab\sdelete64.exe` with agent write access and a harmless `.txt` in its profile. Create SCRANTON's `APT29Share` with test files; grant NASHUA's agent account share **and** NTFS read access. |
| **4: SCRANTON** | Recheck `profile_user_password`. This stage forces a reboot; snapshot first. |

Quick checks on **SCRANTON**:

```powershell
Test-Path 'C:\Users\TestAccount1\Downloads\SysInternalsSuite.zip'
Get-SmbShare -Name APT29Share
Test-NetConnection NASHUA -Port 445
```

On **NASHUA**:

```powershell
query user
Test-Path 'C:\Users\Public\APT29Lab\sdelete64.exe'
Test-Path '\\10.77.29.20\APT29Share'
```

On **CALDERA**, run `port.py payloads --caldera-root ~/caldera` from the [porting guide](../Scenarios/README.md#verify-the-port) to check all eight server payloads. The ZIP on SCRANTON and `sdelete64.exe` on NASHUA must be staged separately.

## 4. Run check

1. Snapshot SCRANTON, NASHUA, and NEWYORK. After restore, start NEWYORK first; recheck facts and agents.
2. Run Steps 1–4 on SCRANTON, SCRANTON, NASHUA, SCRANTON. Check the agent before each step; Step 4 reboots.
3. Fill in [collection config](../automation/config.example.json), including current Wazuh IDs. From `automation`, run `python .\bas.py collect --operation <operation-ID>` after each operation, or use **Run Steps 1 + 2** in the live dashboard to collect those stages after Step 2 finishes. Check each resulting host, time window, and Wazuh/S1 status.

## Troubleshooting

| Problem | Check |
| --- | --- |
| Fact or domain failure | Selected fact source, `whoami`, `nltest`, and current NASHUA session ID. |
| Step 2 fails | SCRANTON Downloads ZIP, elevated rights, staged `PsExec64.exe`, SMB `445`, pivot rights, and NASHUA callback. |
| Step 3 fails | Test the SCRANTON share **from NASHUA** as the agent account; check its test file and staged `sdelete64.exe`. |
| Wazuh data missing | Check agent status, Event ID 1, and the current Wazuh ID. |
| S1 data missing or delayed | Check the current agent UUID, DNS and certificate trust, threat Identified Time, and collection window. Use the [S1 troubleshooting steps](../README.md#sentinelone-checks-and-troubleshooting). |
| Old S1 threat persists after restore | Server history remains; assess the new operation's time window. |
