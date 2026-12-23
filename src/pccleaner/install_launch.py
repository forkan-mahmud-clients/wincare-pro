"""Install app from the phone (0.3.1) — the safe way to install
fully from mobile without ever showing the UAC secure desktop.

Why this exists: Windows' UAC permission screen lives on the
secure desktop, which WinCare deliberately never captures or
clicks (that would need a SYSTEM service — removed, never
shipped). Instead the phone asks this server to LAUNCH the
installer. The server already runs elevated in Administrator
mode (highest-privileges scheduled task, verified elevated), so
the installer it launches is elevated too and Windows shows no
UAC prompt at all; Next/Finish are then ordinary installer
windows the phone can tap. If the server is NOT elevated, the
installer still launches but Windows may show the approve
screen on the PC — the phone warns about that in Bengali first.

Safety (this endpoint runs programs, so it is strict):
- Paired-device bearer auth only (enforced in remote_server).
- Only .exe / .msi files directly inside three folders:
  Downloads, Desktop, Downloads/WinCare Received (where Send
  Files uploads land). No arbitrary paths: the client sends a
  folder KEY + a bare filename, never a path.
- Path traversal is blocked: separators / ".." / drive letters
  in the name are rejected, and the resolved file's parent must
  be exactly the allowlisted folder (symlink escapes blocked).
- Launch requires an explicit confirm flag from the phone's
  confirm dialog; listing alone never runs anything.
- Every launch is written to the connection log
  (install_launch: file name + elevated or not).
- .msi files launch via msiexec /i; .exe files launch directly.
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

from . import file_transfer as ft
from .connlog import log_event

IS_WINDOWS = sys.platform.startswith("win")
INSTALLER_EXTS = {".exe", ".msi"}
# folder key -> label shown on the phone
FOLDER_LABELS = {
    "downloads": "Downloads",
    "desktop": "Desktop",
    "received": "WinCare Received",
}
MAX_LISTED = 30


def _known_folder(shell_name: str, guid: str, fallback: Path) -> Path:
    """Real Downloads/Desktop even when redirected (OneDrive
    Known Folder Move) via HKCU User Shell Folders; fallback
    to ~/Downloads, ~/Desktop anywhere else."""
    if IS_WINDOWS:
        try:
            import winreg

            key = winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion"
                r"\Explorer\User Shell Folders")
            try:
                for name in (shell_name, guid):
                    try:
                        value, _ = winreg.QueryValueEx(key, name)
                    except OSError:
                        continue
                    if value:
                        return Path(os.path.expandvars(str(value)))
            finally:
                winreg.CloseKey(key)
        except Exception:
            pass
    return fallback


def installer_folders(home=None, received=None) -> dict:
    """{folder_key: Path} — the only folders installers may
    launch from. home/received are injectable for tests; the
    WINCARE_INSTALL_HOME env override exists for the same
    reason (and for an elevated helper under another profile)."""
    if home is None:
        override = os.environ.get("WINCARE_INSTALL_HOME")
        home = Path(override) if override else Path.home()
    else:
        home = Path(home)
    if received is None:
        # Send Files uploads land here (~/Downloads/WinCare
        # Received, or WINCARE_RECEIVED_DIR). With an injected
        # home and no env override, keep it under that home.
        if os.environ.get("WINCARE_RECEIVED_DIR"):
            received = ft.received_dir()
        elif os.environ.get("WINCARE_INSTALL_HOME"):
            received = home / "Downloads" / "WinCare Received"
        else:
            received = ft.received_dir()
    downloads = _known_folder(
        "{374DE290-123F-4565-9164-39C4925E467B}",
        "{374DE290-123F-4565-9164-39C4925E467B}",
        home / "Downloads") if home == Path.home() else home / "Downloads"
    desktop = _known_folder(
        "Desktop", "{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}",
        home / "Desktop") if home == Path.home() else home / "Desktop"
    return {"downloads": downloads, "desktop": desktop,
            "received": Path(received)}


def list_installers(limit: int = MAX_LISTED, home=None,
                    received=None) -> list[dict]:
    """Recent .exe/.msi in the allowlisted folders, newest
    first: [{folder, folder_label, name, size, mtime}]."""
    rows = []
    seen = set()
    for key, folder in installer_folders(home, received).items():
        try:
            entries = list(folder.iterdir())
        except OSError:
            continue
        for path in entries:
            if path.suffix.lower() not in INSTALLER_EXTS:
                continue
            try:
                if not path.is_file():
                    continue
                st = path.stat()
            except OSError:
                continue
            ident = (key, path.name.lower())
            if ident in seen:
                continue
            seen.add(ident)
            rows.append({"folder": key,
                         "folder_label": FOLDER_LABELS[key],
                         "name": path.name,
                         "size": st.st_size,
                         "mtime": int(st.st_mtime)})
    rows.sort(key=lambda r: r["mtime"], reverse=True)
    return rows[:max(1, int(limit))]


def resolve_installer(folder_key: str, name: str, home=None,
                      received=None) -> Path:
    """Validate (folder_key, bare filename) -> real installer
    path inside the allowlisted folder, or raise ValueError.
    The client never supplies a path."""
    folders = installer_folders(home, received)
    folder = folders.get(str(folder_key or ""))
    if folder is None:
        raise ValueError("unknown folder")
    raw = str(name or "")
    if (not raw or raw != raw.strip() or "/" in raw
            or "\\" in raw or ":" in raw or "\x00" in raw
            or raw in (".", "..") or Path(raw).name != raw):
        raise ValueError("invalid installer name")
    if Path(raw).suffix.lower() not in INSTALLER_EXTS:
        raise ValueError("only .exe and .msi installers can launch")
    candidate = folder / raw
    try:
        resolved = candidate.resolve(strict=True)
        folder_resolved = folder.resolve(strict=True)
    except (OSError, RuntimeError):
        raise ValueError("installer not found")
    # Directly inside the allowlisted folder — no subfolders,
    # no symlink escape to somewhere else on disk.
    if resolved.parent != folder_resolved or not resolved.is_file():
        raise ValueError("installer is outside the allowed folders")
    return resolved


def launch_command(path: Path) -> list:
    """.msi -> msiexec /i <file>; .exe -> the file itself."""
    if Path(path).suffix.lower() == ".msi":
        return ["msiexec.exe", "/i", str(path)]
    return [str(path)]


def launch_installer(folder_key: str, name: str, elevated: bool,
                     device_name: str = "", popen=None,
                     home=None, received=None) -> dict:
    """Launch one allowlisted installer. When this server is
    elevated (Administrator mode) the installer inherits the
    elevated token, so no UAC approve screen appears and the
    phone can tap Next/Finish. Logs install_launch either way."""
    path = resolve_installer(folder_key, name, home=home,
                             received=received)
    cmd = launch_command(path)
    runner = popen or subprocess.Popen
    kwargs = {"cwd": str(path.parent), "close_fds": True}
    if IS_WINDOWS and popen is None:
        # Detached from the server process group so an installer
        # closing WinCare cannot take the installer down with it.
        kwargs["creationflags"] = 0x00000200  # CREATE_NEW_PROCESS_GROUP
    proc = runner(cmd, **kwargs)
    log_event("install_launch",
              f"{path.name} folder={folder_key} "
              f"elevated={bool(elevated)} "
              f"device={device_name or 'phone'}")
    return {"ok": True, "name": path.name, "folder": folder_key,
            "elevated": bool(elevated),
            "pid": getattr(proc, "pid", None)}
