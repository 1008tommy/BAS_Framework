# SentinelOne local lab setup

This guide connects Windows endpoints and the collector PC to the **supplied local S1 management console**. It does not install the management console VM itself; obtain that VM/package and site credentials from the lab administrator. The example console is `https://s1.apt29.test` (`10.77.29.12`).

## SentinelOne certificate on Windows endpoints

After a VM snapshot restore, confirm DNS and certificate trust **before** installing the agent. On the S1 server, record the management certificate hash:

```bash
sha256sum /home/sentinel/certs/certificate.crt
```

On each Windows endpoint in **Administrator PowerShell**:

```powershell
Test-NetConnection s1.apt29.test -Port 443
scp sentinel@10.77.29.12:/home/sentinel/certs/certificate.crt C:\Users\Public\s1-management.crt
Test-Path C:\Users\Public\s1-management.crt
Get-FileHash C:\Users\Public\s1-management.crt -Algorithm SHA256
$cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new('C:\Users\Public\s1-management.crt')
$cert | Format-List Subject,Issuer,NotAfter,Thumbprint
```

Compare the Windows file hash with the server hash. Confirm the certificate is current and valid for `s1.apt29.test`. **Only if it is verified self-signed** (`Subject` equals `Issuer`), import that certificate into the Local Computer Root store and test HTTPS:

```powershell
Import-Certificate -FilePath C:\Users\Public\s1-management.crt -CertStoreLocation Cert:\LocalMachine\Root
(Invoke-WebRequest 'https://s1.apt29.test' -UseBasicParsing).StatusCode
```

If the certificate has a different issuer, import its verified issuing root CA instead. Repeat the trust setup on the collector PC if it connects to the S1 API. [Microsoft documents the Local Computer import](https://learn.microsoft.com/en-us/powershell/module/pki/import-certificate?view=windowsserver2025-ps).

## Install and check the Windows agent

1. In the local S1 console, obtain the Windows package from **Packages** and the **Site Token** for the intended site. Copy the package to each isolated Windows VM, run it as Administrator, and provide that Site Token. The **S1 API token** is for collection, not agent installation.
2. In the console, confirm the current agent UUID is **online** under the intended site and **Detect** policy. An older offline entry with the same hostname may remain after a restore or reinstall; use UUID and last active time to identify the current agent.
3. On each endpoint, check the installed agent:

   ```powershell
   $ctl = Get-ChildItem "$env:ProgramFiles\SentinelOne" -Recurse -Filter SentinelCtl.exe -File |
     Select-Object -First 1 -ExpandProperty FullName
   & $ctl status
   ```

For automated collection, set `s1_url` and a site-scoped `s1_api_token` in the local [automation config](../automation/config.example.json). See the [automation guide](../automation/README.md) for the dashboard and collection steps.

## SentinelOne checks and troubleshooting

| Symptom | Check |
| --- | --- |
| `s1.apt29.test` does not resolve or port `443` fails | Check lab DNS or hosts entry and that the S1 VM is running. `Test-NetConnection s1.apt29.test -Port 443` should show `10.77.29.12` and `TcpTestSucceeded: True`. |
| Browser says **Not secure** or PowerShell reports TLS trust failure | Compare the certificate hash, hostname, issuer, and expiry. Trust the correct current certificate on the endpoint and collector PC. TCP `443` alone does not prove TLS trust. |
| Installer exits with code `2034` | Reboot once, recheck DNS and certificate trust, then retry with the current site's Site Token. If it still fails, inspect installer logs in `C:\Windows\Temp` before changing the S1 server. |
| Duplicate endpoint names after reinstall | Use the newest online UUID. An old offline or infected console record does not describe the new agent. |
| Agent is online but no new threat appears immediately | Finish the operation. Compare the threat's **Identified Time**, current UUID, hash, and Explore process times. A later alert can show earlier processes; a process in Explore does not prove that it triggered the alert. |
| No fresh threat after a restore and completed run | If the restored agent remains stale after those checks, redeploy S1 **inside that Windows VM** with the current package and Site Token, or restore a clean pre-agent snapshot and install it. Verify the new UUID is online before rerunning. Old console history remains; redeployment does not guarantee every ability alerts. |
| Collector shows zero threats although one appears later | Compare **Identified Time** with `run-metadata.json`'s `window_end`. An out-of-window threat cannot be counted in the earlier operation; use the [Steps 1 + 2 chain](../automation/scenarios/README.md) to collect after Step 2. |
| Deep Visibility Hunting says cloud connectivity is unavailable | Threats and threat-scoped Explore may still work locally. The collector cannot search all endpoint telemetry without full Hunting; treat an unmatched ability as not assessable. Ask the S1 administrator about cloud URL/token provisioning if full Hunting is required. |
