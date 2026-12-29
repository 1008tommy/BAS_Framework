# BAS automation

Use `bas.py` to launch the packaged CALDERA lab scenarios, collect Wazuh and SentinelOne (S1) evidence, and view per-ability results. Collection is read-only toward Wazuh. See the [APT29 lab setup](../docs/apt29-isolated-lab-setup.md) and [scenario porting guide](../Scenarios/README.md) before running those stages.

## What is in this folder

| Path | Purpose |
| --- | --- |
| `bas.py` | One command entry point. Run `python .\bas.py --help` for all commands. |
| `config.example.json` | Template for local server addresses, API keys, Wazuh SSH access, and endpoint IDs. Copy to `config.json`; keep that file private. |
| `collection/` | CALDERA, Wazuh, and S1 collection and ability matching. |
| `scenarios/` | Launch specifications for six small labs and four APT29 stages. See the [scenario targets and order](scenarios/README.md). |
| `reporting/` | Dashboard builder, local web server, and report code. |
| `dashboard/` | Generated offline dashboard and exports. |
| `runs/` | Saved operation evidence and scored results, one folder per host. |
| `tests/` | Offline regression tests. |

`dashboard/`, `runs/`, and `console-logs/` are generated. `config.json`, run evidence, and console logs are ignored by Git.

## Set up on the collector PC

Use Python **3.11 or newer**. In PowerShell, from this `automation` folder:

```powershell
python -m pip install -r .\requirements.txt
Copy-Item .\config.example.json .\config.json
```

Edit `config.json` for your lab:

- `caldera_url` and `caldera_red_api_key`: CALDERA address and **red API key** (not the website password).
- `wazuh_host`, `wazuh_user`, `wazuh_password`: manager SSH access. Set `wazuh_sudo_password` if sudo uses a different password.
- `windows_host`, `wazuh_agent_id`: default endpoint. For multiple hosts, set `wazuh_agent_ids`, for example `{"SCRANTON":"004","NASHUA":"005"}`. Use the **current** Wazuh IDs after a reinstall or snapshot restore.
- `s1_url`, `s1_api_token`: local S1 console and a site-scoped API token. Set `apt29_source_name` if your APT29 fact source has a different name.

Missing secrets are requested at hidden prompts when needed. Environment variables `BAS_CALDERA_KEY`, `BAS_S1_API_TOKEN`, `BAS_SSH_PASSWORD`, and `BAS_SUDO_PASSWORD` override the corresponding config values. The standalone `run-scenario` command asks for the red key unless `BAS_CALDERA_KEY` is set; the live dashboard reads it from config. Keep `config.json` private; populated credentials are plaintext.

Trust the Wazuh SSH host key once before collection: run `ssh <wazuh_user>@<wazuh_host>` and compare its fingerprint with `sudo ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on the manager. The collector PC must also resolve the S1 hostname and trust its certificate; follow the [S1 certificate steps](../docs/s1-installation.md#sentinelone-certificate-on-windows-endpoints).

For a same-run Wazuh/S1 comparison, start all three servers and confirm the intended Sandcat and control agents are online. The collector can skip an unreachable control, but that run cannot compare both. Install the [portable scenarios](../Scenarios/README.md#transfer-all-scenarios) on CALDERA before launching. For APT29, check its payloads and fact source in the [lab guide](../docs/apt29-isolated-lab-setup.md).

## Start and use the dashboard

From `automation/`, start the **live** dashboard and leave the PowerShell window open:

```powershell
python .\bas.py serve-dashboard
```

Open `http://127.0.0.1:8787` on the **same PC**. The server uses `config.json`; use `--config "C:\path\to\config.json"` if your config is elsewhere. It binds only to localhost.

1. Open **Run a scenario**. In **Lab status**, click **Check again** and resolve any blocking CALDERA, agent, or Wazuh check. The S1 check can be optional; if S1 is unavailable, its evidence will be marked not collected.
2. For a small lab scenario, click **Launch** on its card. Confirm the endpoint and group. Watch **Activity** for progress or errors; logs are saved in `console-logs/`.
3. For APT29, select Steps 1–4 on its single card and click **Run selected APT29 stages**. Steps 1–3 start selected; Step 4 starts unchecked because it may reboot SCRANTON. Selected stages run in order and keep separate CALDERA operations and results. If you skip a prerequisite stage, its agent must already be running. Check [stage targets and facts](scenarios/README.md). If a stage or cleanup fails, inspect **Activity** and restore the affected VM snapshot before retrying.
4. Open **Results** to see the latest run of each scenario. Filter by scenario, tactic, technique, or outcome (Wazuh or S1); open a row to inspect its matched evidence. **Export run report** downloads HTML for the selected run; use the browser's Print command for PDF. **Export CSV** and the Navigator buttons export the displayed findings.
5. Open **Compare runs** to choose a scenario, then a baseline and later **different CALDERA execution**. This compares the same scenario at two times; recollecting one operation is not a second execution.
6. Open **Control reports** to inspect the saved Wazuh/S1 source files and export a filtered file list.

To add a CALDERA adversary export, use **Run a scenario → Add a scenario** in the live dashboard. Choose or drop its `.yaml`/`.yml` file, review the commands and warnings in the preview, then click **Add scenario**. The dashboard reuses definitions already on CALDERA, creates missing definitions, and saves the new card in `automation/local/scenarios/` on this PC (ignored by Git). Required payload files must already be on CALDERA. The card uses the `basic` fact source by default; edit its `source_name` if the scenario needs a different source before launching it.

To view saved runs without launching, run `python .\bas.py build-dashboard` and open `dashboard/index.html`. This offline page has **Show command** instead of **Launch**. Rebuild it after new runs to refresh its data; the live dashboard refreshes after collection.

## Read the saved results

Each run folder contains CALDERA execution data, available Wazuh alerts and archives, available S1 threats and threat-scoped Explore events, and `results/results.csv` and `.json`. `run-metadata.json` records the host, time window, and collection checks. A failed or skipped control can also produce a `runs/*-collection-summary.json`.

`results/results.csv` has one row per scored ability with Wazuh and S1 side by side. The shared labels describe **strength of saved evidence**:

| Label | Meaning |
| --- | --- |
| `specific_detection` | Wazuh alert with an exact or related ATT&CK tag. S1 is not assigned this label by the current export. |
| `generic_detection` | Wazuh alert with another or no tag; or an S1 behavioral indicator linked to the matched process. This does not assert a new S1 threat for that ability. |
| `telemetry_only` | Matching Wazuh log or S1 process/command, without a linked specific indicator. |
| `no_detection_observed` | No Wazuh match after collection progress checks. S1 is not assigned this label from threat-scoped Explore. |
| `not_assessable` | Missing, incomplete, unavailable, or ambiguous evidence. |

A matching S1 command shows **process visibility**; it does not by itself prove an alert or technique detection. S1 Explore in this setup searches known threat stories, not every endpoint event. Do not report `not_assessable` as a detection miss. The framework does not score prevention from CALDERA exit status alone.

## Collect from the command line

Use this section when an operation was launched directly in CALDERA or you do not want to use the dashboard launcher. Run commands from `automation/`:

```powershell
python .\bas.py collect --list
python .\bas.py collect --operation <operation-UUID>
```

For a multi-host operation, add `--host SCRANTON` to collect only that endpoint. `collect` checks Wazuh and S1 independently: an unreachable control is skipped; a reachable one that fails is marked failed. Check the saved collection status before treating an empty result as a detection miss.

To launch without the browser, use `python .\bas.py run-scenario .\scenarios\discovery.json --collect`. For APT29 Steps 1 and 2, use:

```powershell
python .\bas.py run-scenario .\scenarios\apt29-s1-step-1.json .\scenarios\apt29-s1-step-2.json --collect-after-all
```

For a saved run, these commands respectively query S1 again, rebuild S1 matches from saved files, and refresh the combined CSV:

```powershell
python .\bas.py collect-s1 --run ".\runs\<exact-run-folder>"
python .\bas.py correlate-s1 --run ".\runs\<exact-run-folder>"
python .\bas.py merge-results --run ".\runs\<exact-run-folder>"
```

Use `python .\bas.py <command> --help` for more options, including S1-only collection with `collect-s1 --operation`.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| CALDERA API returns `401` | Use the red API key in `caldera_red_api_key` or `BAS_CALDERA_KEY`; the web login password is different. |
| No Sandcat or wrong endpoint | Start the intended VM/agent; check its host, group, and last seen time. APT29 stage groups are in [scenarios/README.md](scenarios/README.md). |
| Wazuh SSH fails or times out | Check manager power/service, `wazuh_host`, SSH user/password, trusted host key, and current agent ID. TCP `22` alone does not prove authentication. |
| Wazuh has no events or a `partial` archive | Confirm a new Sysmon event reaches `archives.json`. A malformed or unfinished archive line makes absence results not assessable; collection does not edit Wazuh logs. See the [Windows event setup](../docs/wazuh-installation.md#windows-sysmon-and-wazuh-event-collection). |
| S1 cannot be reached | Check `s1_url`, DNS, port `443`, certificate trust on the collector, API token, and the current agent UUID. See the [S1 checks](../docs/s1-installation.md#sentinelone-checks-and-troubleshooting). |
| S1 shows no new threat after a restore | Finish the operation and check the threat's Identified Time and agent UUID. If the restored agent remains stale, [redeploy it in that Windows VM](../docs/apt29-isolated-lab-setup.md#troubleshooting), then rerun. Older console threats can remain. |
| S1 has no Explore match | Threat-scoped Explore may have no story for that host. Check collection status and time window; treat an unsupported ability as `not_assessable`. |
| Dashboard shows old data or no Launch button | Rebuild the offline page; use `serve-dashboard` for the live launcher. Check **Activity** for failed launches or collection. |
| Times do not line up | Compare UTC in `run-metadata.json` with the local UI clock; sync the collector, endpoint, and servers before rerunning. |

## Check the code

Run the offline tests with `python -m unittest` from this folder. Tests do not contact the lab servers.
