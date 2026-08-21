# NHIDS Installation Guide

## A. Requirements

- Windows 10/11
- Python 3.11 or 3.12 recommended
- Npcap for live packet capture
- Administrator permission for live capture

## B. Install in VS Code

1. Extract the NHIDS ZIP.
2. Open the full `NHIDS` folder in VS Code.
3. Open Terminal.
4. Run:

```powershell
python -m venv venv
venv\Scripts\activate
pip install --upgrade pip
pip install -r requirements.txt
python main.py
```

If PowerShell blocks activation:

```powershell
Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned
venv\Scripts\activate
```

## C. Install Npcap

Install Npcap before testing live capture. During installation, tick:

```text
Install Npcap in WinPcap API-compatible Mode
```

Then restart VS Code and run it as Administrator.

## D. Start NHIDS

```powershell
venv\Scripts\activate
python main.py
```

## E. Common errors

### No module named PySide6 / scapy / xgboost
Run:

```powershell
pip install -r requirements.txt
```

### Live capture not working
Fix:

1. Install Npcap.
2. Run VS Code or `run_nhids.bat` as Administrator.
3. Select the correct dedicated detection interface. NHIDS will not auto-detect or use the OS default interface.
4. Confirm there is traffic on that interface.

For production-style monitoring, use a SPAN/mirror or TAP adapter with no IP address. You can lock the expected adapter name and MAC address in `models/engine_config.json`.

### Python not found
Install Python 3.12 and tick **Add Python to PATH**.
