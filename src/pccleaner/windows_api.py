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
    hive_names = {winreg.HKEY_LOCAL_MACHINE: "HKLM",
                  winreg.HKEY_CURRENT_USER: "HKCU"}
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
                                          "UninstallString", "QuietUninstallString",
                                          "SystemComponent",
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
                            record["RegistryKey"] = (
                                f"{hive_names[hive]}\\{subkey}\\{name}")
                            records.append(record)
                    except OSError:
                        continue
        except OSError:
            continue
    return parse_installed_apps(records)


def launch_uninstall(app: InstalledApp) -> bool:
    """Legacy fire-and-forget; GUI uses uninstall.run_uninstall (0.2.6)
    which waits and reports the real exit code/reason."""
    if not IS_WINDOWS or not app.uninstall_command:
        return False
    try:
        subprocess.Popen(app.uninstall_command, shell=True)
        return True
    except OSError:
        return False


def running_pieces(app: InstalledApp):
    """This app's running processes + related services (0.2.6)."""
    from .uninstall import match_running
    processes, services = [], []
    if psutil:
        for proc in psutil.process_iter(["pid", "name", "exe"]):
            try:
                processes.append({"pid": proc.info["pid"],
                                  "name": proc.info["name"] or "",
                                  "exe": proc.info["exe"] or ""})
            except Exception:
                continue
        if IS_WINDOWS and hasattr(psutil, "win_service_iter"):
            try:
                for svc in psutil.win_service_iter():
                    try:
                        info = svc.as_dict()
                        if (info.get("status") or "") == "running":
                            services.append({"name": info.get("name") or "",
                                             "display": info.get("display_name") or "",
                                             "binpath": info.get("binpath") or "",
                                             "pid": info.get("pid")})
                    except Exception:
                        continue
            except Exception:
                pass
    return match_running(app, processes, services)


def stop_running_pieces(pieces) -> dict:
    """Stop the app's services first, then terminate its processes.
    Only pieces matched to this app; protected ones never reach here."""
    stopped, failed = [], []
    for piece in pieces:
        if piece.kind == "service" and piece.service_name:
            try:
                r = subprocess.run(["sc.exe", "stop", piece.service_name],
                                   capture_output=True, text=True, timeout=60)
                (stopped if r.returncode in (0, 1062) else failed).append(piece.name)
            except (OSError, subprocess.TimeoutExpired):
                failed.append(piece.name)
    if psutil:
        procs = []
        for piece in pieces:
            if piece.kind == "process" and piece.pid:
                try:
                    procs.append(psutil.Process(piece.pid))
                except Exception:
                    pass
        for proc in procs:
            try:
                proc.terminate()
            except Exception:
                pass
        gone, alive = psutil.wait_procs(procs, timeout=5)
        for proc in alive:
            try:
                proc.kill()
            except Exception:
                pass
        gone2, alive2 = psutil.wait_procs(alive, timeout=3)
        stopped += [p.name() for p in gone + gone2]
        failed += [p.name() for p in alive2]
    return {"stopped": stopped, "failed": failed}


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


def startup_registry_entries() -> list[dict]:
    """Run-key startup entries (for force-uninstall matching)."""
    if not IS_WINDOWS:
        return []
    import winreg
    out = []
    for hive, hive_name, subkey in (
            (winreg.HKEY_CURRENT_USER, "HKCU",
             r"Software\Microsoft\Windows\CurrentVersion\Run"),
            (winreg.HKEY_LOCAL_MACHINE, "HKLM",
             r"Software\Microsoft\Windows\CurrentVersion\Run"),
            (winreg.HKEY_LOCAL_MACHINE, "HKLM",
             r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run")):
        try:
            with winreg.OpenKey(hive, subkey) as key:
                for i in range(winreg.QueryInfoKey(key)[1]):
                    try:
                        name, value, _ = winreg.EnumValue(key, i)
                        out.append({"hive": hive_name, "key": subkey,
                                    "name": name, "value": str(value)})
                    except OSError:
                        continue
        except OSError:
            continue
    return out


def _delete_registry_key(full_key: str) -> bool:
    """Delete HKLM\\...\\Uninstall\\{GUID} recursively (winreg)."""
    if not IS_WINDOWS:
        return False
    import winreg
    hive_name, _, subkey = full_key.partition("\\")
    hive = {"HKLM": winreg.HKEY_LOCAL_MACHINE,
            "HKCU": winreg.HKEY_CURRENT_USER}.get(hive_name)
    if hive is None or "\\uninstall\\" not in ("\\" + subkey.lower()):
        return False  # only ever an Uninstall entry, nothing else
    def _del(key_path):
        try:
            with winreg.OpenKey(hive, key_path, 0,
                                winreg.KEY_ALL_ACCESS) as key:
                while True:
                    try:
                        child = winreg.EnumKey(key, 0)
                    except OSError:
                        break
                    _del(key_path + "\\" + child)
            winreg.DeleteKey(hive, key_path)
            return True
        except OSError:
            return False
    return _del(subkey)


def _delete_startup_value(entry: dict) -> bool:
    if not IS_WINDOWS:
        return False
    import winreg
    hive = {"HKLM": winreg.HKEY_LOCAL_MACHINE,
            "HKCU": winreg.HKEY_CURRENT_USER}.get(entry.get("hive", ""))
    if hive is None or not entry.get("key", "").lower().endswith("\\run"):
        return False
    try:
        with winreg.OpenKey(hive, entry["key"], 0,
                            winreg.KEY_SET_VALUE) as key:
            winreg.DeleteValue(key, entry["name"])
        return True
    except OSError:
        return False


def execute_force_uninstall(app, plan, quarantine_fn, backup_fn) -> dict:
    """Stop pieces -> quarantine folder files -> backup+delete registry.
    quarantine_fn(folders)->dict, backup_fn(plan)->path injected by GUI
    (keeps this testable and the backup in WinCare's data dir)."""
    result = {"stopped": [], "stop_failed": [], "quarantined": 0,
              "quarantine_skipped": 0, "registry_deleted": [],
              "registry_failed": [], "startup_deleted": [],
              "backup": ""}
    if plan.stop_pieces:
        stopped = stop_running_pieces(plan.stop_pieces)
        result["stopped"] = stopped["stopped"]
        result["stop_failed"] = stopped["failed"]
    if plan.quarantine_folders:
        q = quarantine_fn(plan.quarantine_folders)
        result["quarantined"] = q.get("moved", 0)
        result["quarantine_skipped"] = q.get("skipped", 0)
        result["needs_admin"] = q.get("needs_admin", False)
    try:
        result["backup"] = backup_fn(plan) or ""
    except Exception:
        result["backup"] = ""
    for key in plan.registry_keys:
        ok = _delete_registry_key(key)
        result["registry_deleted" if ok else "registry_failed"].append(key)
    for entry in plan.startup_entries:
        if _delete_startup_value(entry):
            result["startup_deleted"].append(entry["name"])
        else:
            result["registry_failed"].append(
                f"{entry['hive']}\\{entry['key']} :: {entry['name']}")
    return result
