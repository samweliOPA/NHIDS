"""Per-process feature extraction for rootkit/backdoor detection.

This is the SINGLE SOURCE OF TRUTH for the rootkit model's feature schema —
both the training pipeline (tools/prepare_rootkit_dataset.py, parsing the
ADFA-WD-SAA Procmon captures) and the live serving path
(backend/core/hybrid_ids.py) call `extract_process_features()` on a
`ProcessDescriptor` built from their respective data sources. Using one
function for both is what guarantees train/serve consistency — the exact
thing that was broken before (a model trained on Linux syscall-trace data,
served with unrelated Windows resource counters).

Feature design is grounded in verified patterns found in the actual
ADFA-WD-SAA dataset (see project notes): the clearest, most consistent
signal across all four attack scenarios was PARENT-CHILD CONTEXT, not module
composition or file attribution:
  - S1: Icecast2.exe (media server) spawns cmd.exe -> net.exe -> net1.exe;
        tlntsvr.exe (Telnet service) spawns regsvr32.exe.
  - S2: CesarFTP.exe spawns server.exe, which itself spawns a SECOND
        explorer.exe and dwwin.exe; svchost.exe spawns iexplore.exe.
  - S4: chameleon-unencoded.exe launched from inside a legitimate software's
        install directory (masquerading), unattributed (no CompanyName).
  - S3: a stealthy in-process injection with NO process-tree trace at all —
        a known, documented blind spot for this feature family (see
        docs/rootkit_model.md).
A network/interactive service unexpectedly spawning a shell, or a background
service unexpectedly spawning a GUI application, is one of the most
well-established, low-false-positive host detection heuristics used by real
EDR products — which is why it is both the dominant ML feature here AND a
standalone Tier-1 deterministic check in hybrid_ids.py.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import os

# Processes that are normal, expected launchers of a shell/admin tool.
_SAFE_SHELL_PARENTS = {
    "explorer.exe", "cmd.exe", "powershell.exe", "powershell_ise.exe",
    "windowsterminal.exe", "conhost.exe", "taskeng.exe", "taskhostw.exe",
    "mmc.exe", "wscript.exe", "cscript.exe",
}

# Command/admin/"living off the land" binaries a network service or daemon
# should essentially never spawn on its own.
_SHELL_OR_LOLBIN_TOOLS = {
    "cmd.exe", "powershell.exe", "net.exe", "net1.exe", "regsvr32.exe",
    "rundll32.exe", "wscript.exe", "cscript.exe", "mshta.exe", "wmic.exe",
    "certutil.exe", "bitsadmin.exe", "installutil.exe",
}

# GUI/interactive applications a background service should not be spawning.
_INTERACTIVE_GUI_APPS = {
    "explorer.exe", "iexplore.exe", "chrome.exe", "firefox.exe", "msedge.exe",
    "notepad.exe", "calc.exe", "mspaint.exe",
}

# Parents that legitimately launch interactive GUI applications.
_SAFE_GUI_PARENTS = {
    "userinit.exe", "winlogon.exe", "explorer.exe", "svchost.exe",  # svchost is intentionally NOT safe for GUI apps — see below
    "sihost.exe",  # Shell Infrastructure Host legitimately relaunches explorer.exe
    # (shell restart, fast startup/hybrid boot, explorer crash recovery) on Win10/11.
}
# svchost.exe spawning a GUI app (e.g. iexplore.exe) is itself one of the
# patterns observed in the dataset (S2), so it is deliberately excluded from
# the "safe" set despite being extremely common as a service host.
_SAFE_GUI_PARENTS.discard("svchost.exe")

_NETWORK_MODULES = {
    "ws2_32.dll", "wininet.dll", "winhttp.dll", "urlmon.dll",
    "wsock32.dll", "mswsock.dll", "iphlpapi.dll",
}
_CRYPTO_MODULES = {"crypt32.dll", "bcrypt.dll", "advapi32.dll", "ncrypt.dll"}

_SYSTEM_DIRS = ("system32", "syswow64", "windows\\system32", "windows/system32")


@dataclass
class ProcessDescriptor:
    """Generic process description — buildable from either the ADFA-WD-SAA
    Procmon XML (training) or psutil (live serving)."""
    name: str
    image_path: str = ""
    parent_name: str = ""
    parent_image_path: str = ""
    module_paths: list = field(default_factory=list)   # list[str] of loaded module file paths
    child_count: int = 0
    # Live-serving-only context (never present in the ADFA-WD-SAA training
    # rows, so it can only ever narrow a flag at serve time, never change a
    # trained label) — see _is_benign_dcom_activation below.
    cmdline: str = ""


def _basename_lower(path: str) -> str:
    return os.path.basename(str(path or "")).lower()


def _is_benign_dcom_activation(name_l: str, parent_l: str, cmdline_l: str) -> bool:
    """Recognize legitimate Windows COM "local server" activation.

    Any COM class whose LocalServer32 registry entry points at rundll32.exe
    gets launched exactly this way by the OS's own DCOM/RPC subsystem
    (hosted inside an svchost.exe instance) whenever some application asks
    for an instance of that class — "-Embedding" is a flag the COM runtime
    itself appends to mark an out-of-process server activation, not
    something malware adds. shell32.dll,SHCreateLocalServerRunDll is the
    entry point Windows registers for its own Shell COM objects (ShellWindows,
    ShellFolderView, etc.). Verified live against this exact pattern
    (svchost.exe -> rundll32.exe shell32.dll,SHCreateLocalServerRunDll
    {9BA05972-F6A8-11CF-A442-00A0C90A8F39} -Embedding, CLSID resolves to
    "ShellWindows" in the registry) — a well-documented false-positive class
    for "unexpected rundll32 parent" heuristics, not a code-execution
    technique: the CLSID argument only selects which already-registered COM
    class to instantiate, it can't run arbitrary code on its own.
    """
    return (
        name_l == "rundll32.exe"
        and parent_l == "svchost.exe"
        and "shell32.dll,shcreatelocalserverrundll" in cmdline_l
        and "-embedding" in cmdline_l
    )


def _path_trust_tier(image_path: str) -> int:
    """0 = core OS directory, 1 = Program Files, 2 = user profile/other,
    3 = Temp/AppData/Downloads (highest suspicion)."""
    p = str(image_path or "").lower()
    if any(d in p for d in _SYSTEM_DIRS):
        return 0
    if "program files" in p:
        return 1
    if "temp" in p or "appdata" in p or "downloads" in p:
        return 3
    return 2


def extract_process_features(proc: ProcessDescriptor) -> dict:
    """Compute the feature dict for one process. Keys here are the exact
    training columns (see tools/prepare_rootkit_dataset.py) and the exact
    keys hybrid_ids.py must produce live — keep both call sites in sync by
    only ever changing this function, never duplicating its logic.
    """
    name_l = (proc.name or "").lower()
    parent_l = (proc.parent_name or "").lower()
    # A process whose parent has already exited (very common for long-lived
    # processes started early at boot, e.g. explorer.exe's real parent
    # userinit.exe is usually gone by the time anything observes it) reports
    # an empty/unknown parent name. Treating "unknown" the same as
    # "suspicious" produced a false positive on Explorer.EXE during model
    # training (verified against tools/rootkit_training_data.csv) — an
    # unknown parent must be a no-op for these rules, not an anomaly signal,
    # in both training and live serving.
    parent_known = bool(parent_l)
    cmdline_l = (proc.cmdline or "").lower()

    parent_spawns_shell_anomaly = int(
        parent_known and name_l in _SHELL_OR_LOLBIN_TOOLS
        and parent_l not in _SAFE_SHELL_PARENTS and parent_l != name_l
        and not _is_benign_dcom_activation(name_l, parent_l, cmdline_l)
    )
    # parent_l != name_l: multi-process GUI apps (Edge/Chrome/Firefox) spawn
    # many child processes sharing their OWN executable name (renderer/GPU/
    # utility processes) — completely normal browser architecture, not an
    # anomaly. Verified live: msedge.exe spawning msedge.exe fired a false
    # positive on every one of ~7 legitimate Edge child processes before
    # this guard was added (same class of bug as the shell-anomaly rule
    # above already guarded against).
    service_spawns_gui_anomaly = int(
        parent_known and name_l in _INTERACTIVE_GUI_APPS
        and parent_l not in _SAFE_GUI_PARENTS and parent_l != name_l
    )
    is_lolbin_tool = int(name_l in _SHELL_OR_LOLBIN_TOOLS)

    mods = [_basename_lower(m) for m in (proc.module_paths or [])]
    module_count = len(mods)
    num_network_modules = sum(1 for m in mods if m in _NETWORK_MODULES)
    num_crypto_modules = sum(1 for m in mods if m in _CRYPTO_MODULES)

    return {
        "parent_spawns_shell_anomaly": parent_spawns_shell_anomaly,
        "service_spawns_gui_anomaly": service_spawns_gui_anomaly,
        "is_lolbin_tool": is_lolbin_tool,
        "child_process_count": int(proc.child_count or 0),
        "is_leaf_process": int((proc.child_count or 0) == 0),
        "module_count": module_count,
        "num_network_modules": num_network_modules,
        "num_crypto_modules": num_crypto_modules,
        "path_trust_tier": _path_trust_tier(proc.image_path),
    }


# Column order the model is trained/served on — a list (not just dict keys)
# so both sides can assert on exact ordering rather than relying on Python
# dict insertion order implicitly.
FEATURE_COLUMNS = [
    "parent_spawns_shell_anomaly",
    "service_spawns_gui_anomaly",
    "is_lolbin_tool",
    "child_process_count",
    "is_leaf_process",
    "module_count",
    "num_network_modules",
    "num_crypto_modules",
    "path_trust_tier",
]


def features_to_vector(feat: dict):
    """Order a feature dict into the model's expected column order."""
    return [feat[c] for c in FEATURE_COLUMNS]


def tier1_signature(proc: ProcessDescriptor, feat: dict) -> str | None:
    """Explicit, deterministic Tier-1 check — the same condition used to
    label the training data, exposed here as its own explainable signal
    rather than left implicit inside the model's weights.

    Why this is surfaced as a standalone check instead of trusting the ML
    layer alone: retraining analysis showed `parent_spawns_shell_anomaly` /
    `service_spawns_gui_anomaly` account for ~84% of the trained model's
    decision weight, and are exactly the conditions used to build the
    labels — meaning the model mostly re-derives this rule rather than
    learning something new from it. That's fine (it's a well-established,
    low-false-positive EDR heuristic — a network-facing service spawning a
    shell, or a service spawning a GUI app, is a real and reliable signal),
    but it should be applied as what it actually is: an explainable
    deterministic rule, not hidden inside an opaque model score. The ML
    model's job is the complementary one — weighing the *other* behavioral
    features (module composition, fan-out, path trust) to modulate
    confidence/severity around this signal, the same "model + evidence"
    split already used for DoS detection (see dos_heuristics.py).

    Returns a human-readable reason string, or None.
    """
    if feat.get("parent_spawns_shell_anomaly"):
        return f"{proc.name} (shell/admin tool) spawned by {proc.parent_name} (not a normal shell-launching parent)"
    if feat.get("service_spawns_gui_anomaly"):
        return f"{proc.name} (interactive/GUI app) spawned by {proc.parent_name} (not a normal GUI-launching parent)"
    return None
