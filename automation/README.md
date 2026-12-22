# BAS automation

Use `bas.py` to launch the packaged CALDERA lab scenarios, collect Wazuh and SentinelOne (S1) evidence, and view per-ability results. Collection is read-only toward Wazuh. See the [APT29 lab setup](../docs/apt29-isolated-lab-setup.md) and [scenario porting guide](../Scenarios/README.md) before running those stages.

## What is in this folder

| Path | Purpose |
| --- | --- |
| `bas.py` | One command entry point. Run `python .\bas.py --help` for all commands. |
| `config.example.json` | Template for local server addresses, API keys, Wazuh SSH access, and endpoint IDs. Copy to `config.json`; keep that file private. |
| `collection/` | CALDERA, Wazuh, and S1 collection and ability matching. |
| `scenarios/` | Launch specifications for five small labs and four APT29 stages. See the [scenario targets and order](scenarios/README.md). |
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

Trust the Wazuh SSH host key once before collection: run `ssh <wazuh_user>@<wazuh_host>` and compare its fingerprint with `sudo ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on the manager. The collector PC must also resolve the S1 hostname and trust its certificate; follow the [S1 certificate steps](../README.md#sentinelone-certificate-on-windows-endpoints).

For a same-run Wazuh/S1 comparison, start all three servers and confirm the intended Sandcat and control agents are online. The collector can skip an unreachable control, but that run cannot compare both. Install the [portable scenarios](../Scenarios/README.md#transfer-all-scenarios) on CALDERA before launching. For APT29, check its payloads and fact source in the [lab guide](../docs/apt29-isolated-lab-setup.md).

## Run and collect

All commands below run from `automation/`.

| Goal | Command |
| --- | --- |
| List finished CALDERA operations | `python .\bas.py collect --list` |
| Collect one finished operation | `python .\bas.py collect --operation <operation-UUID>` |
| Limit a multi-host operation to one endpoint | Add `--host SCRANTON` to the collection command. |
| Launch and collect a small lab scenario | `python .\bas.py run-scenario .\scenarios\discovery.json --collect` |
| Start the live dashboard and scenario launcher | `python .\bas.py serve-dashboard`, then open `http://127.0.0.1:8787` on the same PC. Use `--config <path>` for another config file. |
| Build the offline dashboard from saved runs | `python .\bas.py build-dashboard`, then open `dashboard/index.html`. |

To run APT29 Steps 1 and 2 in order and collect both **after Step 2 finishes**, choose **Run Steps 1 + 2** on the Step 1 card in the live dashboard, or run:

```powershell
python .\bas.py run-scenario .\scenarios\apt29-s1-step-1.json .\scenarios\apt29-s1-step-2.json --collect-after-all
```

The four APT29 stages are separate operations. Follow the [stage targets and order](scenarios/README.md). The launcher requires one trusted recent agent on the target, plain-text obfuscation, and a cleanup check; APT29 also checks its fact source. If cleanup fails, inspect the activity log and restore the endpoint snapshot before another run.

`collect` checks Wazuh and S1 independently. It skips an unreachable control; a reachable control that fails collection is marked failed. Check the saved collection status before interpreting an empty result. Use these commands for an existing run:

```powershell
python .\bas.py collect-s1 --run ".\runs\<exact-run-folder>"
python .\bas.py correlate-s1 --run ".\runs\<exact-run-folder>"
python .\bas.py merge-results --run ".\runs\<exact-run-folder>"
```

`collect-s1` queries S1 again. `correlate-s1` rebuilds S1 matches from saved files without contacting a server. `merge-results` refreshes the combined CSV from saved evidence. Run `python .\bas.py <command> --help` for other options, including S1-only collection with `--operation`.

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

## Use the dashboard

- **Results:** filter by scenario and run, open an ability for its evidence, and **Export run report** as HTML; use the browser's Print command for PDF.
- **Compare runs:** choose two different operation IDs for the same scenario to compare executions at different times. A repeat collection of one operation is not a second execution.
- **Control reports:** inspect saved source files and export a filtered CSV.
- **Run a scenario:** available in the **live** dashboard (`serve-dashboard`). The offline `dashboard/index.html` shows commands but cannot launch. Rebuild it after new runs to refresh the offline view.

The live dashboard binds to localhost. Only one scenario launches at a time; progress and errors appear in **Activity** and `console-logs/`.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| CALDERA API returns `401` | Use the red API key in `caldera_red_api_key` or `BAS_CALDERA_KEY`; the web login password is different. |
| No Sandcat or wrong endpoint | Start the intended VM/agent; check its host, group, and last seen time. APT29 stage groups are in [scenarios/README.md](scenarios/README.md). |
| Wazuh SSH fails or times out | Check manager power/service, `wazuh_host`, SSH user/password, trusted host key, and current agent ID. TCP `22` alone does not prove authentication. |
| Wazuh has no events or a `partial` archive | Confirm a new Sysmon event reaches `archives.json`. A malformed or unfinished archive line makes absence results not assessable; collection does not edit Wazuh logs. See the [Windows event setup](../README.md#windows-sysmon-and-wazuh-event-collection). |
| S1 cannot be reached | Check `s1_url`, DNS, port `443`, certificate trust on the collector, API token, and the current agent UUID. See the [S1 checks](../README.md#sentinelone-checks-and-troubleshooting). |
| S1 shows no new threat after a restore | Finish the operation and check the threat's Identified Time and agent UUID. If the restored agent remains stale, [redeploy it in that Windows VM](../docs/apt29-isolated-lab-setup.md#troubleshooting), then rerun. Older console threats can remain. |
| S1 has no Explore match | Threat-scoped Explore may have no story for that host. Check collection status and time window; treat an unsupported ability as `not_assessable`. |
| Dashboard shows old data or no Launch button | Rebuild the offline page; use `serve-dashboard` for the live launcher. Check **Activity** for failed launches or collection. |
| Times do not line up | Compare UTC in `run-metadata.json` with the local UI clock; sync the collector, endpoint, and servers before rerunning. |

## Check the code

Run the offline tests with `python -m unittest` from this folder. Tests do not contact the lab servers.
