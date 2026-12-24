# BAS Framework

This project runs ATT&CK-mapped lab scenarios through CALDERA, collects execution evidence and Wazuh/SentinelOne records, and produces a per-ability detection comparison in CSV, JSON, and a local dashboard. The comparison distinguishes alerts from process visibility and marks incomplete evidence as **not assessable**. Prevention is not scored from CALDERA exit status alone.

The repository includes five small endpoint scenarios and four APT29 stages. Use the scenario port to install their definitions on CALDERA; a new APT29 lab also needs its own facts, generated agents, and [additional payloads](Scenarios/portable/README.md).

## Where to start

| Goal | Guide |
| --- | --- |
| Understand and port all scenarios | [Scenario porting](Scenarios/README.md) and [APT29 payload requirements](Scenarios/portable/README.md) |
| Build the isolated APT29 Windows lab | [APT29 lab setup](docs/apt29-isolated-lab-setup.md) |
| Install the CALDERA server | [CALDERA installation](docs/caldera-installation.md) |
| Understand CALDERA shellcode support and the lab test | [Shellcode notes](docs/shellcode.md) |
| Set up Wazuh and Sysmon evidence | [Wazuh installation and event collection](docs/wazuh-installation.md) |
| Connect Windows agents to the local S1 console | [SentinelOne local lab setup](docs/s1-installation.md) |
| Configure collection, run the dashboard, and read results | [Automation and dashboard](automation/README.md) |

## Typical workflow

1. Prepare the lab VMs and controls, then port the scenarios to CALDERA. For APT29, follow the Windows lab guide and verify its facts and payloads.
2. On the collector PC, configure `automation/config.json` from the template and start the [live dashboard](automation/README.md#start-and-use-the-dashboard).
3. Launch a scenario, inspect the saved per-ability Wazuh and S1 evidence, then use **Compare runs** for two different executions of the same scenario.

The dashboard can collect both controls from one operation. If either control is unavailable or its evidence is incomplete, inspect the saved collection status before interpreting a gap. Run files and local credentials are excluded from Git.
