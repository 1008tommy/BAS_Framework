# Dashboard scenario specs

Each JSON file connects a CALDERA adversary to **Run a scenario**. Start the live dashboard with `python bas.py serve-dashboard`. Small labs launch individually; the APT29 card lets you select Steps 1–4. Every stage checks its selected agent and cleanup and keeps a separate CALDERA operation and results.

The six small lab scenarios use `windows_host` and `caldera_group` from `config.json`. The APT29 specs use these targets:

| Stage | Target | Agent group |
| --- | --- | --- |
| 1 | SCRANTON | `red` |
| 2 | SCRANTON | `rtlo_group` |
| 3 | NASHUA | `day-1-lateral-movement` |
| 4 | SCRANTON | `rtlo_group` |

Shellcode Scenario Lab references an existing CALDERA shellcode_amd64 ability (a42dfc86-12f0-4f06-b0cf-24830c7f61f4). The port includes its profile, not the ability. Check the Windows agent supports the executor.

Before APT29, [install and verify the portable profiles, payloads, and lab fact source](../../Scenarios/README.md). Add both hosts to `wazuh_agent_ids` in `config.json`. The port creates a fact source named `APT29 S1 Lab Facts`; if your existing source has another name, set `apt29_source_name` in `config.json`. The runner checks each stage's required fact traits before launch and does not print their values.

Step 1 creates the RTLO agent for Step 2; Step 2 creates the NASHUA agent for Step 3. Step 4 can reboot SCRANTON. The launcher requires exactly one trusted, recent agent in each selected group. If a check or cleanup fails, it stops; inspect the job log and restore the relevant VM snapshot before retrying.

CLI example from `automation/`:

```powershell
python .\bas.py run-scenario .\scenarios\apt29-s1-step-1.json --collect
```

The runner selects each stage's configured host and group. The four stages remain separate CALDERA operations. In the live dashboard, check the stages to run on the single APT29 card, then click **Run selected APT29 stages**. Steps 1–3 start checked; Step 4 starts unchecked because it may reboot SCRANTON. CLI equivalent for all four:

```powershell
python .\bas.py run-scenario .\scenarios\apt29-s1-step-1.json .\scenarios\apt29-s1-step-2.json .\scenarios\apt29-s1-step-3.json .\scenarios\apt29-s1-step-4.json --collect-after-all
```

The runner waits for each new agent group, stops on a failed stage or cleanup, and collects completed operations into separate run folders. A threat created during Step 2 may make earlier Step 1 process events visible in S1 Explore; Step 1 scoring still uses its own execution window.
