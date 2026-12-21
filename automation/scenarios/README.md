# Dashboard scenario specs

Each JSON file connects a CALDERA adversary to **Run a scenario**. Start the live dashboard with `python bas.py serve-dashboard`, then launch one stage at a time. Each launch checks the selected agent, waits for the operation to close, collects Wazuh and S1, and refreshes the dashboard.

The five small lab scenarios use `windows_host` and `caldera_group` from `config.json`. The APT29 specs use these targets:

| Stage | Target | Agent group |
| --- | --- | --- |
| 1 | SCRANTON | `red` |
| 2 | SCRANTON | `rtlo_group` |
| 3 | NASHUA | `day-1-lateral-movement` |
| 4 | SCRANTON | `rtlo_group` |

Before APT29, [install and verify the portable profiles, payloads, and lab fact source](../../Scenarios/README.md). Add both hosts to `wazuh_agent_ids` in `config.json`. The port creates a fact source named `APT29 S1 Lab Facts`; if your existing source has another name, set `apt29_source_name` in `config.json`. The runner checks each stage's required fact traits before launch and does not print their values.

Run the stages in order. Step 1 creates the RTLO agent for Step 2; Step 2 creates the NASHUA agent for Step 3. Step 4 can reboot SCRANTON. The launcher requires exactly one trusted, recent agent in the selected group. If a check or cleanup fails, inspect the job log and restore the relevant VM snapshot before another stage.

CLI example from `automation/`:

```powershell
python .\bas.py run-scenario .\scenarios\apt29-s1-step-1.json --collect
```

The runner selects each stage's configured host and group. The four stages are separate CALDERA operations; launching one card does not start the next stage.

To run Steps 1 and 2 in order and collect both **after Step 2 closes**, use:

```powershell
python .\bas.py run-scenario .\scenarios\apt29-s1-step-1.json .\scenarios\apt29-s1-step-2.json --collect-after-all
```

The runner waits for the Step 2 agent to register, stops if a stage or cleanup fails, then collects each completed operation into its own run folder. A threat created during Step 2 may make earlier Step 1 process events visible in S1 Explore. Step 1's scoring still uses its own execution window: a later threat is not automatically counted as a Step 1 detection. In the live dashboard, use **Run Steps 1 + 2** on the Step 1 card for the same chain. The regular **Launch** button still runs only that stage.
