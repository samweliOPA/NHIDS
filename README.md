# NHIDS — Network & Host Intrusion Detection System

NHIDS is a professional standalone desktop IDS sensor for **DoS network detection** and **rootkit-related host monitoring**. It includes live packet capture, PCAP analysis, host monitoring, SQLite alert storage, reports, and machine-learning models.

## What was changed in this package

- Renamed the system from `NET_IDS` to **NHIDS**.
- Full name changed to **Network & Host Intrusion Detection System**.
- Added professional shield/network logo assets in `assets/`.
- Added dark cybersecurity theme and bright/light theme support from `Appearance` menu and Settings.
- Improved wording in the title, splash screen, footer, menus, reports, and dashboard branding.
- Added false-positive reduction gates:
  - DoS threshold default: **80%**
  - Rootkit threshold default: **85%**
  - Minimum packets before DoS alert: **12**
  - DoS confirmations before alert: **2**
  - Rootkit confirmations before alert: **3**
  - Alert cooldown to avoid repeated duplicate alerts
- Added Windows dependency installer, run script, PyInstaller spec, and build script.
- Added deployment and demonstration guides.

## Best demo placement

Do not install NHIDS only on the victim host for DoS demonstration. Use this setup:

```text
Attacker VM/Laptop  --->  Victim VM/Laptop
                            |
                            | mirrored / promiscuous traffic
                            v
                     NHIDS Monitoring VM/Laptop
```

For a physical lab, put NHIDS on a switch **SPAN/mirror port** or a **network TAP**. For a virtual lab, use VirtualBox/VMware and set the NHIDS adapter to **Promiscuous Mode: Allow All**.

## Quick run in VS Code

1. Extract the ZIP.
2. Open the whole `NHIDS` folder in VS Code.
3. Open Terminal in VS Code.
4. Run:

```powershell
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
python main.py
```

For live capture, install **Npcap**, close VS Code, then open VS Code using **Run as administrator** and run `python main.py` again.

## Live capture interface policy

NHIDS no longer starts capture on an automatic/default interface. Open **Live Packet Capture** and explicitly select the dedicated sensor adapter. For production, use a SPAN/mirror port or TAP adapter with no IP address assigned.

To hard-bind the sensor, edit `models/engine_config.json`:

```json
"capture": {
  "detection_interface": "YOUR_SCAPY_OR_ADAPTER_NAME",
  "detection_interface_mac": "AA:BB:CC:DD:EE:FF",
  "require_no_ip": true,
  "block_default_route_interface": true
}
```

Leave those strict flags disabled for a simple classroom/demo setup where you only have one network adapter.

## Windows simple run

Right-click and run:

```text
install_dependencies.bat
```

Then right-click and run as Administrator:

```text
run_nhids.bat
```

## Build Windows EXE

After confirming the source runs correctly:

```text
build_windows_exe.bat
```

The output should be in:

```text
dist\NHIDS\NHIDS.exe
```

## Login page recommendation

A login page is **not necessary** for your current standalone demo. Add login later only if you deploy a multi-user central web dashboard or need admin/user roles.
