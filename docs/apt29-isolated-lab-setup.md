# APT29 lab setup

Install the APT29 profiles and payloads with the [portable scenario guide](../Scenarios/portable/README.md#apt29-scenario-1). Replace these example addresses if your lab uses a different subnet.

| VM or collector | Example IP |
| --- | --- |
| CALDERA | `10.77.29.10` |
| Wazuh | `10.77.29.11` |
| S1 management | `10.77.29.12` |
| SCRANTON / NASHUA | `10.77.29.20` / `10.77.29.21` |
| NEWYORK (AD and DNS) | `10.77.29.30` |
| PC running BAS collection | `10.77.29.250` |

## Setup checklist

1. **Network:** Connect the two physical hosts by a dedicated Ethernet cable. Bridge VMware `VMnet2` on each host to that cable's adapter; attach one `VMnet2` adapter to each VM. Use static addresses in the table with a `/24` mask and **no default gateway, NAT, or Internet Connection Sharing**. Set SCRANTON and NASHUA DNS to NEWYORK. Create the `s1.apt29.test` DNS record pointing to the S1 management VM.
2. **Domain:** On NEWYORK, install AD DS and DNS and create `apt29.test`. Join the two clients as SCRANTON and NASHUA. Check `nltest /dsgetdc:apt29.test /force` and sign in with the domain account required by the chosen abilities.
3. **Wazuh:** On both clients, enable built-in Sysmon, install the Wazuh agent, and add the `Microsoft-Windows-Sysmon/Operational` event channel to its `ossec.conf`. On the manager, enable `<logall_json>yes</logall_json>` and restart `wazuh-manager`. Run a harmless process on each client and confirm its Sysmon Event ID 1 appears in `/var/ossec/logs/archives/archives.json`. Record each client's **current** Wazuh agent ID.
4. **S1:** Confirm `https://s1.apt29.test` works from both clients and the collector PC. Copy the verified S1 management certificate to all three Windows machines and import it in an elevated PowerShell session:

   ~~~powershell
   Import-Certificate -FilePath 'C:\Users\Public\s1-management.crt' -CertStoreLocation 'Cert:\LocalMachine\Root'
   ~~~

   Install the Windows S1 agent on both clients using the **site token**. Check `Get-Service SentinelAgent`, then confirm both endpoints are online in the S1 console and use the **Detect** policy. Create a separate, site-scoped **API token** for BAS collection.
5. **APT29 files:** Stage only files needed by the selected abilities. Check `apt29-lab-sandcat.scr`, `psversion.ps1`, and `PsExec64.exe` on SCRANTON. For later steps, check the required `Get-Screenshot.ps1`, `upload.ps1`, `Rar.exe`, `sdelete64.exe`, test `.pfx`, and Chrome profile. Put a harmless matching file in the **executing user's** profile. For movement, check NASHUA SMB port `445`, domain account access, and the test share `\\10.77.29.20\APT29Share`. Use `C:\Users\Public\APT29Lab` for files a non-elevated NASHUA agent must write.
6. **Snapshot:** After the domain, agents, and files are ready, snapshot SCRANTON, NASHUA, and NEWYORK. Restore those three together; start NEWYORK before the clients. Recheck the Wazuh IDs and S1 agent status after restore.

## Run and collect

1. On the collector PC, check access to CALDERA port `8888`, Wazuh SSH port `22`, and S1 HTTPS port `443`. Check Windows and Wazuh clocks; the collector rejects more than 30 seconds of drift.
2. Copy `automation/config.example.json` to `automation/config.json`. Set `caldera_url` and red API key, Wazuh host/user and the current `wazuh_agent_ids` map, `windows_host`, S1 URL and **API token**. Keep `config.json` out of Git.
3. Finish the CALDERA operation, then run from `BASFramework\automation`:

   ~~~powershell
   python .\bas.py collect --list
   $operationId = 'paste-operation-UUID-here'
   python .\bas.py collect --operation $operationId
   python .\bas.py build-dashboard
   ~~~

4. Open each new `runs\<run-folder>\results\results.csv` and the dashboard. Check the operation ID, host, UTC window, and both controls' collection status before using the detection results.

## Troubleshooting

| Problem | Check or do |
| --- | --- |
| Server or VM unreachable | Check the cable, `VMnet2` bridge, IP, DNS, routes, and required port. Remove unintended default routes. |
| Domain ability fails | Check `whoami` and `nltest /dsgetdc:apt29.test /force`; use the intended domain account. |
| Wazuh has no events | Check Sysmon Event ID 1, `WazuhSvc`, the event-channel entry, `logall_json`, manager status, and current agent ID. |
| S1 installer or API fails | Reboot and retry a failed agent install; verify `SentinelAgent`. For API TLS errors, resolve `s1.apt29.test` and trust the management certificate on the **collector PC**. Check the API token's site scope. |
| S1 Alerts/Hunting reports cloud connectivity failure | Use the available Threats/Explore API export. Do not count the unavailable view as an empty result. |
| S1 has no Explore match | Check for a known threat story on that host. If none exists, leave the ability `not_assessable`. A VM restore does not remove historical S1 threats; use the new operation ID and window. |
| CALDERA ability fails | Check the executing account, staged file paths, writable directory, NASHUA SMB access, and free space on CALDERA. |
| Wazuh archive is partial | Let the current log write finish and rerun **collection** for the finished operation. |
