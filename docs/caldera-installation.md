# CALDERA 5.3.0 lab installation

Use these steps on a **fresh Ubuntu CALDERA VM**. An existing server does not need reinstalling to use the [scenario port](../Scenarios/README.md). This lab used Ubuntu 26.04 and CALDERA `5.3.0`.

If the Ubuntu VM freezes during startup in VMware, power it off and try disabling **Accelerate 3D graphics** in its display settings before booting again.

## Install CALDERA

1. Update Ubuntu, then reconnect after reboot:

   ```bash
   sudo apt update && sudo apt upgrade -y
   sudo reboot
   ```

2. Install prerequisites. Go is used for Sandcat agents; `tmux` is optional:

   ```bash
   sudo apt install -y git curl ca-certificates build-essential python3-pip python3-venv golang-go zlib1g
   ```

3. Install Node.js 22 and check its version:

   ```bash
   curl -fsSL https://deb.nodesource.com/setup_22.x -o /tmp/nodesource_setup.sh
   sudo -E bash /tmp/nodesource_setup.sh
   sudo apt install -y nodejs
   node --version
   ```

   The lab used Node.js 22 after Ubuntu's Node.js 18 failed the frontend build. CALDERA 5.3.0 requires Node.js 16 or later; 22 is the **tested lab version**, not a general minimum.

4. Clone the CALDERA release with its plugin submodules:

   ```bash
   cd "$HOME"
   git clone --recursive --branch 5.3.0 https://github.com/mitre/caldera.git
   cd caldera
   ```

5. Install CALDERA and EMU Python dependencies in the same virtual environment:

   ```bash
   python3 -m venv venv
   source venv/bin/activate
   python -m pip install -r requirements.txt
   python -m pip install -r plugins/emu/requirements.txt
   python -c "import pyminizip; print('pyminizip available')"
   ```

6. If starting with `--insecure`, open `conf/default.yml` and add `- emu` under `plugins:` if absent. Keep `stockpile` and `sandcat` enabled. Build and start:

   ```bash
   cd "$HOME/caldera"
   source venv/bin/activate
   nano conf/default.yml
   python3 server.py --insecure --build
   ```

Wait for `All systems ready`. Use `hostname -I` to find the VM address, then open `http://<vm-ip>:8888` from the lab PC. Keep the terminal open while the server runs. `--insecure` uses `conf/default.yml` and its default credentials; use it only in the isolated lab.

To keep CALDERA running after disconnecting, install `tmux` with `sudo apt install -y tmux`, start `tmux new -s caldera` **before** the server command, detach with **Ctrl+B**, then **D**, and reconnect with `tmux attach -t caldera`.

## Install the scenario bundle

Follow the [Git-clone porting steps](../Scenarios/README.md#install-from-a-git-clone) for the five small labs and four APT29 stages. Run the install dry check first, stop CALDERA with **Ctrl+C**, repeat it with `--apply`, then restart CALDERA. APT29 also requires [payloads and private facts](../Scenarios/portable/README.md); use the [APT29 endpoint guide](apt29-isolated-lab-setup.md) for the Windows VMs.

## CALDERA startup troubleshooting

| Symptom | Action |
| --- | --- |
| `Unable to import 'pyminizip'` or `Error enabling plugin=emu` | Stop CALDERA; run `~/caldera/venv/bin/python -m pip install -r ~/caldera/plugins/emu/requirements.txt`, verify with `~/caldera/venv/bin/python -c "import pyminizip"`, then restart. Check that the error is gone, not just a later `Enabled plugin: emu` line. |
| `Error importing plugin=builder, No module named 'docker'` | Builder is separate from EMU and is not required for the scenario definitions install. |
| Portable definitions or payload check fails | Follow the [porting troubleshooting](../Scenarios/README.md#troubleshooting); do not overwrite an unknown plugin or uploader version just to make the check pass. |

References: [CALDERA 5.3.0 installation](https://caldera.readthedocs.io/en/5.3.0/Installing-Caldera.html) and [server configuration](https://caldera.readthedocs.io/en/5.3.0/Server-Configuration.html).
