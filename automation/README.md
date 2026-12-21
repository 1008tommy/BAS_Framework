# Wazuh BAS automation

Runs ATT&CK-mapped lab scenarios through the CALDERA API, collects matching Wazuh and SentinelOne
evidence, scores each technique, and shows the result as a dashboard. It is read-only toward Wazuh
(a bundled collector over SSH, nothing installed on the server) and launches only the lab scenarios in
`scenarios/` against each scenario's configured host and agent group.

## Project layout

- `bas.py` is the single command entry point. For example, run
  `python .\bas.py collect --operation <id>` or `python .\bas.py build-dashboard`.
- `collection/` contains CALDERA, Wazuh, and S1 collection, correlation, and scoring code.
  `scenarios/` contains the five small lab scenarios and four APT29 stage definitions.
- `reporting/` contains dashboard and report code. `dashboard/` holds generated output.
- `tests/` contains offline regression tests. Run them with `python -m unittest discover -s tests`.
- `runs/` holds raw evidence and scored results needed for the final report.
  `config.json` holds local credentials and is ignored by Git.

## Setup (Windows laptop)

1. Python 3.11+ (Wazuh's `+0800` offsets and 7-digit fractions need 3.11).
2. `python -m pip install -r requirements.txt`
3. Copy `config.example.json` to `config.json` and set your lab values, including the Wazuh SSH
   username in `wazuh_user`. Set `caldera_red_api_key` and `s1_api_token` there if you want
   unattended API authentication. Set `wazuh_password` if the Ubuntu SSH and sudo passwords
   are the same; `wazuh_sudo_password` can override sudo separately. `config.json` is
   gitignored and contains plaintext credentials when these fields are filled; keep it private.
4. Trust the Wazuh SSH host key once: `ssh <wazuh_user>@<Wazuh server IP>`, verifying the fingerprint on the
   VM with `sudo ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`, then exit.

For the local S1 console, follow the [certificate, agent, and troubleshooting steps](../README.md#sentinelone-certificate-on-windows-endpoints) on each endpoint and the collector PC.

If the API key fields are blank, their values are entered at hidden prompts. Environment variables
`BAS_CALDERA_KEY` and `BAS_S1_API_TOKEN` take precedence over `config.json`. Wazuh passwords
use `BAS_SSH_PASSWORD` / `BAS_SUDO_PASSWORD` first, then the local config fields, then hidden
prompts. Passwords are not saved to run evidence.

If a rotated Wazuh archive contains a malformed JSON line, the collector now retains other
valid records and marks archive collection `partial`, including the file and line of the error.
It can still report a positively matched alert, but it will not score an absence as `missed` or
claim collection was complete. The original Wazuh log is not changed.
The dated-file scan begins on the Wazuh manager's local calendar day of the window start and
includes the day after the window end for delayed ingestion. This avoids treating damage in an
earlier, unrelated daily file as a gap in the current run. It assumes endpoint and manager
clocks are synchronized.
When an active dated archive is captured mid-write, the collector flags its unfinished last
line and retries a partial archive snapshot twice. A line that remains invalid still leaves
the run marked `partial`.

Windows event hostnames such as `SCRANTON.apt29.test` are matched to CALDERA's short `SCRANTON` name only when the
Wazuh agent ID and, when available, IP also agree. The RTLO lab step can correlate an alert
on a child of the agent PID explicitly reported by that successful step when the parent image
contains the right-to-left override character.

If CALDERA logs `JSONDecodeError: Invalid \\escape` while building an operation report,
the collector retries with agent output disabled. It still saves the operation steps and
collects Wazuh evidence. `caldera_agent_output_available: false` in the saved report and
run metadata records the limitation: positively matched evidence remains visible, while
steps without a match are `not_assessable` rather than `missed`. The collector does not
modify CALDERA's stored output.

## Use

Prerequisites in the lab: CALDERA running, the scenario bundle installed
(`Scenarios/port.py`), and the Sandcat agent checked in on the selected scenario's host.

- **Control console (launch from the browser):** `python bas.py serve-dashboard`, then open
  `http://127.0.0.1:8787`. The *Run a scenario* tab launches a scenario on the endpoint, verifies
  cleanup, collects, scores and refreshes the results. Localhost only.
- **One scenario from the CLI:** `python bas.py run-scenario scenarios/discovery.json --collect`
- **APT29 Steps 1 and 2 together:** choose **Run Steps 1 + 2** on the Step 1 card in the live dashboard, or use the [CLI chain](scenarios/README.md). When both stages finish, the collector runs for each; if Step 2 cannot start, it still saves Step 1 evidence.
- **List existing CALDERA operations:** `python .\bas.py collect --list`. This only
  queries CALDERA; Wazuh and SentinelOne do not need to be online.
- **Collect Wazuh and SentinelOne together for a finished operation:**

  ```powershell
  python .\bas.py collect --operation <operation-UUID>
  ```

  The command discovers operation hosts, checks Wazuh SSH and S1 HTTPS separately, and collects
  each reachable manager. If both are available, S1 evidence is saved in the same Wazuh run folder
  using its exact saved time window. If Wazuh is off, S1 gets an independent run folder derived
  from CALDERA. A manager that responds but fails authentication or collection is marked `failed`,
  not skipped. For a multi-host operation use `--host SCRANTON` to limit collection. The command
  writes `runs/*-collection-summary.json` with each host's status, folder path, and S1 evidence
  scope when a control fails or is skipped; a failed
  collection or two unavailable managers produce a nonzero exit code. A reachability check only
  checks the manager's network port, so inspect the saved collection status too.
  When both collectors succeed, `results/results.csv` contains the original Wazuh columns plus
  S1 assessment, evidence IDs, threat-story coverage, and agent observation for each CALDERA
  link ID. Rerunning S1 collection refreshes its columns in that CSV in place.
  A successful combined run keeps this CSV and does not create a duplicate S1 CSV or collection summary.
  If S1 is unreachable during a combined run, its CSV assessment is `not_collected`.
  An S1-only run keeps its separate `s1-ability-correlation.csv`.
- **Collect SentinelOne without Wazuh:**

  ```powershell
  $operationId = Read-Host 'CALDERA operation ID'
  python .\bas.py collect-s1 --operation $operationId
  ```

  Enter the CALDERA red API key and S1 API token at their hidden prompts. This
  reads the operation report, queries S1, and saves `s1-threats.json`,
  `s1-threat-events.json`, `s1-explore-events.json`, `caldera-report.json`,
  `caldera-links.json`, `s1-ability-correlation.json`, and
  `s1-ability-correlation.csv` under
  `runs/s1-<operation-id>-<host>/`. If CALDERA is still in cleanup, the saved
  window is marked provisional; run the same command again after it finishes.
  When an operation has multiple Windows hosts, use `--host SCRANTON` or
  `--host NASHUA` to collect each one. Run folders are gitignored because
  CALDERA commands and S1 events can contain lab credentials.
- **Save SentinelOne threats for an existing run:**
  After collecting the intended operation, run the following from this folder to
  select the newest saved run:

  ```powershell
  $run = Get-ChildItem .\runs -Directory | Sort-Object LastWriteTime -Descending | Select-Object -First 1
  python .\bas.py collect-s1 --run $run.FullName
  ```

  Enter a site-scoped S1 API token
  at the hidden prompt. The script uses `https://s1.apt29.test` by default; use
  `--url https://<your-management-host>` for a different lab. The Windows PC running
  the script must resolve that hostname and trust the management certificate.
  It saves `s1-threats.json`, `s1-threat-events.json`, `s1-explore-events.json`,
  and `s1-agent-status.json`
  beside the run's Wazuh files. The first file contains only threats first
  created on that Windows host during the run's saved time window. The second
  contains timestamped threat events. The third contains in-window Explore
  process and other records from the host's known threats, including older ones.
  The S1 token is not written to the run. An older threat can gain indicators
  after a VM restore without producing a new threat record, so a zero threat
  count is not proof that S1 saw no activity. An event associated with an old
  threat still needs its process and command details checked before attributing
  it to a specific ability. `s1-explore-events.json` now records `coverage_status`:
  `no_known_threat_stories` means the threat-scoped Explore API had no host story to query,
  so zero events are **not** a complete endpoint telemetry search. `s1-agent-status.json`
  records the agent's current inventory state (`isActive`, `infected`, and `lastActiveDate`)
  at collection time; it cannot prove the agent was healthy during each ability.
  A failed agent inventory request is recorded in that file without discarding the threat
  export. Older run folders will not have this snapshot unless S1 is queried again.
  Explore process visibility is separate from a new
  threat alert. The correlation files first match a CALDERA step to Explore
  events using the host, UTC execution interval, and a distinctive
  command/artifact or PID. A matched process creation then anchors its child
  processes and their events, including indicators. A file event alone never
  anchors the whole Sandcat process tree. Network URL, DNS, destination, task,
  and registry fields can help match distinctive ability artifacts. The JSON
  gives event IDs, source indices, timestamps, and match reasons. For matched
  process creation events it also records `caldera_command_comparison` with
  PID agreement, command similarity, and distinctive term overlap. The CSV
  lists `command_evidence_status`, matching process event IDs, specific
  indicator event IDs, and descendant event counts. These command fields are
  also included in the combined `results/results.csv` with an `s1_` prefix.
  Raw CALDERA commands are not copied into correlation outputs. A command
  match confirms that S1 observed the ability's process; it is not by itself
  an S1 alert or a technique-specific detection. A linked, specific behavioral indicator is
  `s1_specific_indicator_observed`. Common Remote Memory Allocation/Free
  events are `s1_generic_indicator_only`; they are not counted as a distinct
  detection. Process visibility without an indicator is `s1_process_observed`.
  An unlinked indicator in a step's time window is `ambiguous`; routine events
  overlapping in time are not attributed to that step. A missing match means no linked evidence
  in this limited export, not that S1 failed to detect the ability. These
  categories are leads for review, not final per-ability detection scores.
  The aggregate S1 Threat Indicators list has no per-indicator timestamps.
  To rebuild correlation from saved files without contacting CALDERA or S1:

  ```powershell
  $run = Get-ChildItem .\runs -Directory | Where-Object { Test-Path (Join-Path $_.FullName 's1-explore-events.json') } | Sort-Object LastWriteTime -Descending | Select-Object -First 1
  python .\bas.py correlate-s1 --run $run.FullName
  ```
  If a saved run already has both Wazuh and S1 evidence,
  `python .\bas.py merge-results --run "<exact-run-folder>"` updates only
  `results/results.csv` from the saved correlation files;
  it does not rerun CALDERA or query either manager.
  The first rebuild preserves the previous correlation as
  `s1-ability-correlation.before-process-tree.json` and `.csv` in the run
  folder. Rebuilding does not rerun the operation or query S1. It can improve
  attribution, but an Explore process event remains visibility rather than
  an S1 detection without a linked specific indicator or threat.
- **Rebuild the static report:** `python bas.py build-dashboard` writes `dashboard/index.html` (a
  self-contained, air-gapped page), a combined CSV and an ATT&CK Navigator layer.

### Shared Wazuh and SentinelOne outcomes

Each scored CALDERA ability has `wazuh_outcome` and `s1_outcome` on the same
five-level scale in `results/results.csv` and the dashboard step table. The
original Wazuh `outcome` and S1 `s1_assessment` remain beside them for audit.

| Shared outcome | Wazuh evidence | S1 evidence available from this collector |
| --- | --- | --- |
| `specific_detection` | Matched alert with an exact or related ATT&CK tag | Not assigned: the S1 export does not prove a per-ability technique tag |
| `generic_detection` | Matched alert with a different or missing tag | Distinct behavioral indicator linked to the matched process in a threat story; a new threat alert is not implied |
| `telemetry_only` | Matched log without an alert | Matched process, or only generic memory indicators |
| `no_detection_observed` | No matching evidence after Wazuh's collection progress checks | Not assigned: Explore searches known threat stories, not all endpoint events |
| `not_assessable` | Incomplete or ambiguous evidence | No linked Explore evidence, ambiguous attribution, or S1 unavailable |

These labels compare the **strength of saved evidence**, not equal product
capabilities. In particular, a matched S1 command proves process visibility;
it does not become a detection without a linked behavioral indicator. An S1
`not_assessable` row must not be reported as an S1 miss. `s1_assessment`, event
IDs, indicator names, command similarity, Wazuh rules, and alert tags explain
each shared label. Prevention remains a separate question.

For a previously collected run with both controls, refresh its combined CSV
without contacting either server:

```powershell
python .\bas.py merge-results --run ".\runs\<exact-run-folder>"
```

For a lab with more than one Windows endpoint, set `wazuh_agent_ids` in `config.json` to a
hostname-to-Wazuh-ID map, for example `{"SCRANTON": "004", "NASHUA": "005"}`. The collector
reads the CALDERA operation report and selects the matching ID for each host with steps. A
single-host operation keeps its usual one-run output; an operation with both hosts produces
one run folder per host, each with its own evidence and scoring. `--host NASHUA` collects only
that host when needed. The existing `windows_host` and `wazuh_agent_id` remain the default for
the single-endpoint website and for configurations without this map. Unknown operation hosts
stop collection instead of being assigned an unrelated agent ID.

In **Results**, picking a scenario narrows the Run dropdown to its runs and clears an incompatible
run selection. Picking a run automatically shows its scenario and restores the full run list, so you
can jump directly to another run. The Scenario dropdown always lists all scenarios with saved runs. **All runs** keeps the current scenario; **All scenarios** clears both selections.
Use the ATT&CK tactic and technique filters to narrow the saved CALDERA steps.
The technique choices follow the selected run, scenario and tactic. They filter the technique being
tested; the Wazuh alert's ATT&CK tag remains a separate result column. **Clear filters** restores
the full view.

The step table shows `Wazuh` and `SentinelOne` side by side on the shared
scale. Its outcome filter and summary charts still use the detailed Wazuh
outcome. The **Wazuh rule** column shows each matched rule's ID and the description saved in Wazuh's alert.
Open a step to compare that rule text with the matched event's command or file path. The description
is Wazuh's wording, so it may describe broader activity than the CALDERA technique being tested.

Outcome colours are chosen for colour-blind readers: blue when Wazuh raised an alert (darker is
stronger), amber for a log without an alert, red for missed and grey for not assessable. Every
outcome also has its own glyph (tick, !, eye, cross, ?) and a text label, so no result depends on
colour alone. In **Run a scenario**, each scenario card lists its ATT&CK tactics in step order, read
from that scenario's CALDERA adversary export in `Scenarios/exports/` (PyYAML, from `requirements.txt`).

### Control reports

Open `dashboard/index.html` and select **Control reports**. The same view is available
in the local console at `#reports`. Each saved run lists its Wazuh `results/results.json`
and SentinelOne `s1-ability-correlation.json` when present. Counts describe file rows.
They do not establish whether a detection occurred. **Details** shows the source files,
sizes and SHA-256 checksums. **Export CSV** follows the current filters.

Choose a name in **All scenarios** and leave **All endpoints** selected to see
every saved run with that scenario name across teammates' machines. The endpoint
list narrows to the selected scenario. **Clear filters** restores the full list.
Runs without a saved scenario name appear under **Unknown scenario**.

The local console checks for new and updated files every 10 seconds while
**Control reports** is visible. To view the same dashboard in read-only mode,
run `python bas.py build-dashboard --watch-reports` from this folder and open
[Control reports](http://127.0.0.1:8788/#reports). Press Ctrl+C to stop it.
A new name appears when the first saved control file and scenario label are
available. Current filters remain active when they still apply. The standalone
`dashboard/index.html` remains an offline snapshot. Rebuild it and refresh the
browser to include newer files.

The dashboard reads saved files directly from `runs/`. The offline page leaves raw
command lines, step output and archive records in the source folders. Treat exported
files as private because names and identifiers remain.

### Export findings for one run

In **Results**, select a run and click **Export run report**. Open the downloaded HTML offline or
use your browser’s Print / Save as PDF. The report includes every scored step in that run even
when other dashboard filters hide rows. It includes the scenario objective from the current
catalogue (when available), run and endpoint details, collection checks, execution status, rule
IDs/descriptions and the interpretation of the saved evidence.

**Steps with a matched alert** counts steps, not alerts. **Exact ATT&CK tag match** counts only
identical technique IDs; a parent or sub-technique tag is related, not exact. **Related alert —
technique unconfirmed** means an alert matched the step but the tag was different or missing.
Even an exact tag does not independently verify that Wazuh recognised the intended behaviour.
The CSV and JSON keep their original outcome codes.

In **Results → Cleanup (unscored)**, select a run to see the CALDERA status of each recorded
cleanup link. The printable report includes the same section. Missing cleanup evidence is shown
as unavailable; a zero exit status is CALDERA-reported success, not independent verification
that files were removed. Only explicit cleanup link IDs are excluded from scored rows. An alert
about deletion does not by itself establish that Wazuh detected an upload.

### Compare saved runs

Open **Compare runs**, choose a scenario, then pick a baseline and a later execution. Start with
**File Delivery and Execution Lab** to see file creation and execution on separate rows. Selectors
use saved execution times, not the date you rebuilt the report. Two different operation IDs are
required; for standard run folders, a repeat collection of one operation uses its most recent
saved copy. Runs without a known scenario name, operation ID or execution time cannot be paired.

The table aligns steps by ability and technique and shows the saved execution status, matched rules
and archive counts when available. Repeated or one-sided steps are marked explicitly. Differences in
endpoint, incomplete collection or unsuccessful execution limit the comparison. A matched alert means
there is associated evidence; it does not prove detection of the intended technique. This view works
offline and does not change saved results or Wazuh rules.

### Try a dashboard launch

The generated `dashboard/index.html` (or `dashboard-preview/index.html`) is an offline report and
shows **Show command**. To get a **Launch** button, start the local control server from this folder:

```powershell
python bas.py serve-dashboard
```

The dashboard reads this folder's `config.json` by default. To use a config file in another folder,
start it with `python bas.py serve-dashboard --config 'C:\path\to\config.json'`. The same selected config
is passed to both the CALDERA runner and the Wazuh collector. The SSH password prompt shows the
configured username and host, so verify them before entering the password.

For example, if your `config.json` lives in another checkout of this repo:

```powershell
python bas.py serve-dashboard --config "<that checkout>\automation\config.json"
```

The dashboard reads the CALDERA key and Wazuh SSH password from `config.json` and prompts only when
either is missing. It uses the SSH password for sudo unless `wazuh_sudo_password` is set separately.
Environment variables take precedence. Keep the terminal open, then visit `http://127.0.0.1:8787`
in the same PC's browser. Choose **Run a
scenario** and start with **Discovery Scenario**. The server allows one scenario at a time and shows
progress in **Activity**. Before each launch the page runs read-only lab checks (Caldera API, the Sandcat
agent, and the Wazuh agent's status on the manager) and does not launch while one fails. The last
run's activity log stays on the page after it reloads, and every log is saved in `console-logs/`. It uses CALDERA's API to run on the configured Windows agent, then saves
the CALDERA report, Wazuh evidence, and scored results under `runs/`. When collection succeeds, the
page refreshes with the new result. Operation, cleanup, collection, or rebuild failures appear in
**Activity** and are not reported as successful runs.

## How scoring works

Correlation is on the Windows **event time** (`data.win.system.systemTime`), never the manager
`timestamp`, which records when Wazuh processed the event. That is normally a few seconds later, but
while the agent cannot reach the manager it holds its events and sends them when the manager is back,
so a run made with the manager down was stamped about 20 minutes late. Start the Wazuh manager first
and check that the agent is active before a run. After the window and 30-second ingestion allowance,
the collector waits for 90 seconds without any **new scenario-matched** alert or archive record.
New matching evidence resets that quiet timer; unrelated VM events do not. It polls every 15 seconds
and stops after five minutes at most. Set `collection_quiet_seconds`, `watermark_poll_seconds`, and
`max_ingest_wait_seconds` in `config.json` to adjust those intervals. A quiet period is a practical
stopping rule, not proof that every alert arrived. The existing alert-watermark heuristic still controls
whether no-evidence steps may be called `missed`; any alert from the agent, including unrelated activity,
can advance that watermark. Otherwise they remain `not_assessable`. The dashboard
summarizes how many steps have matching Wazuh evidence. It flags archive or queue problems and keeps
watermark timing under **Collection timing and checks**. Each step gets one of five detection/visibility outcomes:

`detected_labelled` (alert carries the technique) · `detected_unlabelled` (alert, wrong
tag) · `telemetry_only` (log, no alert) · `missed` (no evidence and collection progress checks passed) ·
`not_assessable`.

Evidence adapters: PowerShell 4104 script blocks, Sysmon process creation (executor, child,
scheduled-task action), and reported file creation. Matching uses the Wazuh agent, Windows host,
event time and CALDERA process context; process creation also checks the full command, while 4104
script-block matching uses process ID and time. Review generic alerts before treating them as
technique-specific detections. The `__PSScriptPolicyTest_` / rule 92213 harness artifact is recorded
but never scored.

### Prevention is not assessed

The current collectors do not provide explicit blocking records that establish why a step
failed. A nonzero CALDERA exit status or timeout, even alongside an `active_response` alert,
is not classified as prevention. Execution status, alerts and response fields remain available
for review; this change does not alter response scoring. Future prevention evaluation needs
explicit product action evidence linked to the tested endpoint/process and outcome.

Old saved `prevented` rows are displayed/exported as `not_assessable` by the dashboard; their
original run files are preserved. Reprocess the saved evidence with `python bas.py score-wazuh`
and the saved CALDERA, Wazuh alert, and archive files to obtain
updated detection/visibility outcomes. Rebuilding the dashboard alone does not rescore those rows.

## Guardrails

- Read-only toward Wazuh; Caldera writes limited to the scenarios in `scenarios/`.
- Runs only group `red` on `WIN11-TEST01`; refuses any other host, an untrusted or stale agent, or any
  obfuscator but `plain-text`. Cleanup is verified after every run; revert the VM snapshot if it fails.
- Never calls `/api/v2/operations/summary` (HTTP 500 on 5.3.0) and never starts Caldera with `--fresh`.

## Tests

`python -m unittest` from this folder discovers the offline tests in `tests/` and
`reporting/` (no server contact).
