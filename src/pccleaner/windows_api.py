"""Windows integration with graceful Linux degradation.

Registry/startup/process features return empty/None off Windows so the
GUI and tests run anywhere. psutil is used when available (bundled in the
installer); without it, basic stdlib fallbacks apply.
"""
from __future__ import annotations

import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path

from .apps import InstalledApp, parse_installed_apps
from .processes import PROTECTED_PROCESSES as _PROTECTED_BARE
from .processes import can_close
from .startup import StartupItem, make_startup_item, startup_approved_enabled

IS_WINDOWS = sys.platform.startswith("win")

try:
    import psutil  # type: ignore
except Exception:  # pragma: no cover
    psutil = None


# ------------------------------------------------------------------ system
def system_info() -> dict:
    info = {
        "os": f"{platform.system()} {platform.release()}",
        "machine": platform.machine(),
        "processor": platform.processor() or "Unknown",
        "python": platform.python_version(),
    }
    if psutil:
        vm = psutil.virtual_memory()
        info["ram_total_gb"] = round(vm.total / 2**30, 1)
        info["ram_used_percent"] = vm.percent
        info["ram_available_gb"] = round(vm.available / 2**30, 1)
        info["cpu_percent"] = psutil.cpu_percent(interval=0.2)
        info["cpu_count"] = psutil.cpu_count()
        battery = psutil.sensors_battery() if hasattr(psutil, "sensors_battery") else None
        info["battery_percent"] = int(battery.percent) if battery else None
        info["plugged"] = bool(battery.power_plugged) if battery else None
    return info


def drives() -> list[dict]:
    out = []
    if IS_WINDOWS:
        import string

        roots = [f"{c}:\\" for c in string.ascii_uppercase if Path(f"{c}:\\").exists()]
    else:
        roots = ["/", str(Path.home())]
    seen = set()
    for root in roots:
        try:
            usage = shutil.disk_usage(root)
        except OSError:
            continue
        key = (usage.total, usage.used)
        if key in seen and not IS_WINDOWS:
            continue
        seen.add(key)
        out.append({
            "root": root,
            "total_bytes": usage.total,
            "used_bytes": usage.used,
            "free_bytes": usage.free,
            "free_percent": round(usage.free / usage.total * 100, 1) if usage.total else 0,
        })
    return out


def top_processes(limit: int = 15) -> list[dict]:
    if not psutil:
        return []
    agg: dict[str, dict] = {}
    for proc in psutil.process_iter(["pid", "name", "memory_info"]):
        try:
            name = proc.info["name"] or "?"
            entry = agg.setdefault(name, {"name": name, "count": 0, "mb": 0, "pids": []})
            entry["count"] += 1
            entry["mb"] += (proc.info["memory_info"].rss // 2**20) if proc.info["memory_info"] else 0
            entry["pids"].append(proc.info["pid"])
        except Exception:
            continue
    return sorted(agg.values(), key=lambda r: -r["mb"])[:limit]


# Bare and .exe forms; source of truth is processes.PROTECTED_PROCESSES
# (Windows core, Defender, print spooler, WinCare itself). Essential
# driver/antivirus processes are refused via can_close() below.
PROTECTED_PROCESSES = set(_PROTECTED_BARE) | {
    f"{name}.exe" for name in _PROTECTED_BARE if " " not in name
}


def close_process(name: str) -> bool:
    if not psutil or not name or not can_close(name):
        return False
    closed = False
    for proc in psutil.process_iter(["name"]):
        try:
            if (proc.info["name"] or "") == name:
                proc.terminate()
                closed = True
        except Exception:
            continue
    return closed


def refresh_memory() -> dict:
    """Trim working sets (Windows). Honest: this frees standby pages briefly
    and can slow the PC while apps page back in; it is not magic RAM."""
    if not IS_WINDOWS:
        return {"ok": False, "message": "Memory refresh is Windows-only."}
    import ctypes

    before = system_info().get("ram_available_gb")
    psapi = ctypes.windll.psapi
    kernel32 = ctypes.windll.kernel32
    trimmed = 0
    if psutil:
        for proc in psutil.process_iter(["pid"]):
            try:
                handle = kernel32.OpenProcess(0x1F0FFF, False, proc.info["pid"])
                if handle:
                    if psapi.EmptyWorkingSet(handle):
                        trimmed += 1
                    kernel32.CloseHandle(handle)
            except Exception:
                continue
    after = system_info().get("ram_available_gb")
    return {"ok": True, "trimmed": trimmed, "available_before_gb": before,
            "available_after_gb": after}


# ------------------------------------------------------------- installed apps
def installed_apps() -> list[InstalledApp]:
    if not IS_WINDOWS:
        return []
    import winreg

    records = []
    keys = [
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
    ]
    for hive, subkey in keys:
        try:
            with winreg.OpenKey(hive, subkey) as key:
                count = winreg.QueryInfoKey(key)[0]
                for i in range(count):
                    try:
                        name = winreg.EnumKey(key, i)
                        with winreg.OpenKey(key, name) as sub:
                            record = {}
                            for field in ("DisplayName", "Publisher", "DisplayVersion",
                                          "EstimatedSize", "InstallLocation",
                                          "UninstallString", "SystemComponent",
                                          "DisplayIcon"):
                                try:
                                    record[field] = winreg.QueryValueEx(sub, field)[0]
                                except OSError:
                                    pass
                            # Last-used estimate from main exe access time.
                            exe = (record.get("DisplayIcon") or "").split(",")[0].strip('"')
                            if exe:
                                try:
                                    if Path(exe).is_file():
                                        from datetime import datetime, timezone

                                        ts = Path(exe).stat().st_atime
                                        record["LastAccessTime"] = datetime.fromtimestamp(
                                            ts, timezone.utc).isoformat()
                                except OSError:
                                    pass  # inaccessible exe: no estimate, keep app
                            records.append(record)
                    except OSError:
                        continue
        except OSError:
            continue
    return parse_installed_apps(records)


def launch_uninstall(app: InstalledApp) -> bool:
    if not IS_WINDOWS or not app.uninstall_command:
        return False
    try:
        subprocess.Popen(app.uninstall_command, shell=True)
        return True
    except OSError:
        return False


# ------------------------------------------------------------------ startup
def startup_items() -> list[StartupItem]:
    if not IS_WINDOWS:
        return []
    import winreg

    items: list[StartupItem] = []
    approved_base = r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved"

    def enabled(hive, sub, name):
        try:
            with winreg.OpenKey(hive, approved_base + "\\" + sub) as key:
                return startup_approved_enabled(winreg.QueryValueEx(key, name)[0])
        except OSError:
            return True

    run_keys = [
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", "Run"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run", "Run"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "Run32"),
    ]
    for hive, subkey, approved_sub in run_keys:
        try:
            with winreg.OpenKey(hive, subkey) as key:
                for i in range(winreg.QueryInfoKey(key)[1]):
                    try:
                        name, value, _ = winreg.EnumValue(key, i)
                    except OSError:
                        continue
                    item = make_startup_item("Run", name, str(value),
                                             enabled(hive, approved_sub, name))
                    item.command = f"{'HKCU' if hive == winreg.HKEY_CURRENT_USER else 'HKLM'}|{approved_sub}|{value}"
                    items.append(item)
        except OSError:
            continue

    for hive, folder in (
        (winreg.HKEY_CURRENT_USER,
         Path(os.environ.get("APPDATA", "")) / r"Microsoft\Windows\Start Menu\Programs\Startup"),
        (winreg.HKEY_LOCAL_MACHINE,
         Path(r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup")),
    ):
        try:
            entries = sorted(folder.iterdir()) if folder.is_dir() else []
        except OSError:
            entries = []
        for entry in entries:
            try:
                is_file = entry.is_file()
            except OSError:
                continue
            if is_file and entry.name != "desktop.ini":
                item = make_startup_item("Folder", entry.name, str(entry),
                                         enabled(hive, "StartupFolder", entry.name))
                item.command = f"{'HKCU' if hive == winreg.HKEY_CURRENT_USER else 'HKLM'}|StartupFolder|{entry}"
                items.append(item)
    return items


def set_startup_enabled(item: StartupItem, on: bool) -> bool:
    if not IS_WINDOWS or item.protected:
        return False
    import winreg

    try:
        hive_name, approved_sub, _ = item.command.split("|", 2)
    except ValueError:
        return False
    hive = winreg.HKEY_CURRENT_USER if hive_name == "HKCU" else winreg.HKEY_LOCAL_MACHINE
    path = r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved" + "\\" + approved_sub
    try:
        with winreg.CreateKey(hive, path) as key:
            value = bytearray(12)
            value[0] = 2 if on else 3
            if not on:
                import time as _time

                filetime = int((_time.time() + 11644473600) * 10_000_000)
                value[4:12] = filetime.to_bytes(8, "little")
            winreg.SetValueEx(key, item.name, 0, winreg.REG_BINARY, bytes(value))
        item.enabled = on
        return True
    except OSError:
        return False


# ------------------------------------------------------------------ admin
def is_admin() -> bool:
    if not IS_WINDOWS:
        return False
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def restart_as_admin() -> bool:
    """Relaunch this app elevated (UAC prompt). False if not possible."""
    if not IS_WINDOWS or is_admin():
        return False
    try:
        import ctypes
        exe = sys.executable
        params = " ".join(f'"{a}"' for a in sys.argv[1:])
        # Frozen (PyInstaller) exe relaunches itself; dev run relaunches python.
        if getattr(sys, "frozen", False):
            rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, None, 1)
        else:
            script = os.path.abspath(sys.argv[0])
            rc = ctypes.windll.shell32.ShellExecuteW(
                None, "runas", exe, f'"{script}" {params}', None, 1)
        return int(rc) > 32
    except Exception:
        return False
