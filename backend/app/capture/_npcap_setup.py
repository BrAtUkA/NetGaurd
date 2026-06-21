"""
NetGuard - Npcap setup utilities for Windows.

Provides:
    ensure_npcap_dll_path()      — DLL search-path injection (see below)
    list_windows_interfaces()    — friendly-name + NPF device path enumeration
    resolve_interface(name)      — convert "Ethernet" → "\\Device\\NPF_{GUID}"


NFStream's C engine (`_lib_engine`) is linked against `wpcap.dll` and
`Packet.dll`. Npcap (https://npcap.com) installs those DLLs to one of two
locations depending on installer options:

    1. With "Install Npcap in WinPcap API-compatible Mode" checked:
       C:\\Windows\\System32\\wpcap.dll  (and Packet.dll)
       => standard DLL search path; NFStream imports cleanly.

    2. Default install (compatibility mode UNCHECKED):
       C:\\Windows\\System32\\Npcap\\wpcap.dll  (and Packet.dll)
       => not on the standard search path; NFStream fails with
          'ImportError: DLL load failed while importing _lib_engine'.

This module fixes case (2) by calling `os.add_dll_directory()` (Python 3.8+)
to add the Npcap subdirectory to the loader search path before nfstream
imports. Idempotent and safe to call multiple times.

USAGE — call BEFORE the first `import nfstream`:

    from app.capture._npcap_setup import ensure_npcap_dll_path
    ensure_npcap_dll_path()
    import nfstream  # now succeeds even with default-mode Npcap install
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

_DEFAULT_NPCAP_DIRS = (
    r"C:\Windows\System32\Npcap",
    r"C:\Windows\SysWOW64\Npcap",
)

_added: list[str] = []


def ensure_npcap_dll_path() -> list[str]:
    """
    On Windows, add the Npcap DLL directory to the loader search path so
    `import nfstream` works without WinPcap-compatibility-mode reinstall.

    Returns the list of directories successfully added (empty on non-Windows
    platforms or if no Npcap install is detected).
    """
    if sys.platform != "win32":
        return []
    if not hasattr(os, "add_dll_directory"):
        # Python <3.8 — no-op; user will need to fix PATH manually.
        return []

    added: list[str] = []
    for d in _DEFAULT_NPCAP_DIRS:
        if d in _added:
            added.append(d)
            continue
        if Path(d).is_dir():
            try:
                os.add_dll_directory(d)
                _added.append(d)
                added.append(d)
            except (OSError, FileNotFoundError):
                # Directory disappeared between check and call — ignore.
                pass
    return added


# ---------------------------------------------------------------------------
# Interface enumeration & friendly-name resolution
# ---------------------------------------------------------------------------
#
# NFStream on Windows requires NPF-style device paths like
#     \Device\NPF_{D05F2E83-C369-486E-97BF-403BF5257CB7}
# rather than friendly names like "Ethernet". The mapping from friendly
# name to GUID lives in the registry under
#     HKLM\SYSTEM\CurrentControlSet\Control\Network\{4D36E972-E325-11CE-BFC1-08002BE10318}\<GUID>\Connection\Name
# (the {4D36E972...} class GUID is the universal "Network Adapters" class).

_NETWORK_CLASS = r"SYSTEM\CurrentControlSet\Control\Network\{4D36E972-E325-11CE-BFC1-08002BE10318}"


def list_windows_interfaces() -> list[dict]:
    """
    Enumerate every network interface known to Windows and return a list of
    {name, guid, npf_device} dicts. Only includes adapters that have a
    Connection\\Name entry — i.e. real interfaces, not pseudo-devices.
    """
    if sys.platform != "win32":
        return []
    try:
        import winreg
    except ImportError:
        return []

    out: list[dict] = []
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _NETWORK_CLASS) as root:
            num_subkeys = winreg.QueryInfoKey(root)[0]
            for i in range(num_subkeys):
                try:
                    guid = winreg.EnumKey(root, i)
                except OSError:
                    continue
                try:
                    with winreg.OpenKey(root, f"{guid}\\Connection") as conn:
                        name, _ = winreg.QueryValueEx(conn, "Name")
                except (FileNotFoundError, OSError):
                    continue
                out.append({
                    "name": name,
                    "guid": guid,
                    "npf_device": rf"\Device\NPF_{guid}",
                })
    except (FileNotFoundError, OSError):
        return []
    return out


def resolve_interface(user_input: str) -> str:
    """
    Translate a user-supplied interface identifier into the NPF device path
    NFStream wants. Accepts:
        * Friendly name like "Ethernet" or "Wi-Fi" — looked up via registry.
        * A bare GUID with or without braces — wrapped into NPF format.
        * An already-formed NPF device path — returned unchanged.
    Raises ValueError if the friendly name doesn't match any interface.
    """
    s = user_input.strip()
    if s.lower().startswith(r"\device\npf_"):
        return s
    if s.startswith("{") and s.endswith("}"):
        return rf"\Device\NPF_{s}"
    # Try friendly-name resolution.
    interfaces = list_windows_interfaces()
    for iface in interfaces:
        if iface["name"].lower() == s.lower():
            return iface["npf_device"]
    available = [i["name"] for i in interfaces]
    raise ValueError(
        f"Interface {user_input!r} not found. "
        f"Available friendly names: {available}"
    )
