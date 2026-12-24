# Portable APT29 requirements

Use the [scenario porting steps](../README.md#transfer-all-scenarios) to install all nine profiles. This page lists the extra inputs and checks for APT29.

## Clean-clone handover

A clean clone provides the four APT29 profiles, 12 custom abilities, the edited upload.ps1, and [hashes from the original server](config/apt29-payload-reference.json). The installer checks 18 additional EMU abilities. Prepare these destination-specific inputs before an APT29 run:

| Input | Action |
| --- | --- |
| Lab facts | Create them with port.py facts; select the resulting source for each operation. |
| Other payloads | Check the seven files below; stage any that EMU or Sandcat did not supply. |
| Agents | Build or stage `sandcat.go-windows` for this server. The installer copies it to the Step 1 `.scr` path when missing. |
| Certificate | Create a synthetic lab dmevals.local.pfx; keep its private key out of Git. |

Private facts, the PFX, and generated agents are excluded from the port.

## APT29 Scenario 1

Run the four stages on VM1, VM1, VM2, then VM1. Their [exports](../exports/) record the original ability order. Prepare the Windows endpoints with the [isolated lab setup](../../docs/apt29-isolated-lab-setup.md).

### Payload inventory and uploader patch

The installer supplies the edited upload.ps1 and copies an existing Windows x64 Sandcat binary to the Step 1 `.scr` path when that path is missing. It never overwrites an existing `.scr`. The [payload manifest](config/payload-requirements.json) lists the exact server paths and abilities using each file.

| Payload | Destination action |
| --- | --- |
| upload.ps1 | Installed by the port when the existing uploader matches a tested base. An unknown version is refused. |
| Get-Screenshot.ps1 | Use the compatible EMU file. |
| Modified-SysInternalsSuite.zip | Stage the ZIP used by the original lab. |
| monkey.png | Use the compatible EMU file. |
| rar.exe | Supply the required executable under its license. |
| apt29-lab-sandcat.scr | Installer copies this from the destination's `sandcat.go-windows` when available; otherwise build or stage it. |
| sandcat.go-windows | Build or stage for the destination server. |
| dmevals.local.pfx | Create a synthetic lab certificate and private key. Step 2's private-key extraction ability imports it. |

### Verify all required payloads

After installation and staging, run on the destination CALDERA server:

~~~bash
~/caldera/venv/bin/python ~/BASFramework/Scenarios/port.py payloads --caldera-root ~/caldera
~~~

Check for eight OK entries and five MATCH entries. The MATCH entries verify byte-for-byte equality with the original server for upload.ps1, Get-Screenshot.ps1, Modified-SysInternalsSuite.zip, monkey.png, and rar.exe. The two agents and PFX are checked for presence only.

The laptop test server reported eight OK and five MATCH. Its full APT29 execution remains untested.

### Compare payloads with the original server

The default payload command uses [the bundled original-server hashes](config/apt29-payload-reference.json). The isolated original server does not need this repository or a network connection. Use --reference PATH only to compare against a different source server.

A MATCH confirms identical bytes. It does not confirm that an ability executes successfully.

### Create the seven lab facts

Run once on the destination server and enter that lab's real values:

~~~bash
~/caldera/venv/bin/python ~/BASFramework/Scenarios/port.py facts --output ~/apt29-s1-lab-facts.yml
~~~

Check the VM2 session ID with query user. Pass --facts-file ~/apt29-s1-lab-facts.yml to both the dry install and --apply install. Select that source when starting each APT29 operation. The fact file stays outside Git.

### Troubleshooting

- **DIFFERENT:** The payload may come from an updated EMU plugin or another build. Check its hash, plugin revision, and provenance before changing the pinned reference or claiming the payload is equivalent.
- **Missing or empty:** Stage the file at the path in the payload manifest; rebuild the agents and create the certificate for this lab. If `apt29-lab-sandcat.scr` is missing, ensure `sandcat.go-windows` is a Windows x64 executable and rerun the installer dry check and `--apply` while CALDERA is stopped.
- **Uploader conflict:** Compare the installed uploader with the tested version. The installer will not overwrite an unknown script.
- **EMU ability hash mismatch:** Compare the destination EMU revision and changed ability with the pinned definitions. Run the installer dry check again after resolving it.

Payload and definition checks do not replace a test operation on the destination endpoint.
