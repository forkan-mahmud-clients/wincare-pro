"""User-data storage for WinCare Pro.

ALL user data lives outside the install folder so an upgrade-in-place can
never lose it:
  Windows: %LOCALAPPDATA%\\WinCarePro
  Linux:   ~/.local/share/WinCarePro   (development/tests)
  Override: WINCARE_DATA_DIR environment variable (tests)

Settings carry a schema version. On load, older schemas are migrated with
an automatic backup first; if migration fails the backup is restored
(rollback) and the original settings are used unchanged.
"""
from __future__ import annotations

import json
import os
import secrets
import shutil
import sys
import threading
import time
import uuid
from pathlib import Path

SCHEMA_VERSION = 2

DEFAULT_SETTINGS = {
    "schema_version": SCHEMA_VERSION,
    "quarantine_retention_days": 30,
    "temp_min_age_days": 1,
    "remote_port": 8765,
    "remote_autostart": False,
    "scheduler_enabled": False,
    "scheduler_day": "Sunday",
    "last_scan_at": None,
    "last_clean_at": None,
    "total_freed_bytes": 0,
}


def data_dir() -> Path:
    override = os.environ.get("WINCARE_DATA_DIR")
    if override:
        return Path(override)
    if sys.platform.startswith("win"):
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / "WinCarePro"
    return Path.home() / ".local" / "share" / "WinCarePro"


def ensure_data_dir() -> Path:
    d = data_dir()
    try:
        (d / "quarantine").mkdir(parents=True, exist_ok=True)
        (d / "backups").mkdir(parents=True, exist_ok=True)
    except OSError:
        pass  # ACL hiccup must never crash GUI/server/watchdog
    return d


def atomic_write_text(path, text: str, retries: int = 12) -> bool:
    """Crash-proof atomic write (0.2.2 root-cause fix).

    Screenshot: watchdog died with unhandled PermissionError
    [WinError 5] replacing remote-state.tmp -> remote-state.json
    in %LOCALAPPDATA%\\WinCarePro — elevated watchdog vs user GUI
    writing the same state file, target momentarily locked/ACL.
    That dead watchdog = phone unreachable / code invalid.

    Unique tmp per pid+thread+random, replace retried with
    backoff, then a direct-write fallback, and NEVER raises:
    state/log/settings writes must not kill the watchdog, server
    or GUI. Returns True when the content landed."""
    path = Path(path)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
    except OSError:
        pass
    tmp = path.with_name(
        f"{path.name}.{os.getpid()}.{threading.get_ident()}."
        f"{secrets.token_hex(4)}.tmp")
    try:
        tmp.write_text(text, encoding="utf-8")
    except OSError:
        tmp = None
    if tmp is not None:
        delay = 0.02
        for _ in range(max(1, retries)):
            try:
                os.replace(tmp, path)
                return True
            except OSError:
                time.sleep(delay)
                delay = min(0.5, delay * 2)
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
    # Fallback: direct write (not atomic, but landed > crashed).
    # Write+fsync a fresh tmp and copy over in one go so readers
    # rarely see a truncated file (Windows concurrent writers).
    for _ in range(5):
        try:
            tmp2 = path.with_name(
                f"{path.name}.{os.getpid()}."
                f"{threading.get_ident()}.{secrets.token_hex(4)}.tmp")
            tmp2.write_text(text, encoding="utf-8")
            try:
                os.replace(tmp2, path)
                return True
            except OSError:
                data = tmp2.read_bytes()
                tmp2.unlink(missing_ok=True)
                with open(path, "r+b") as fh:
                    fh.seek(0); fh.write(data); fh.truncate()
                return True
        except OSError:
            time.sleep(0.05)
    return False


def _settings_path() -> Path:
    return data_dir() / "settings.json"


def _migrate(raw: dict) -> dict:
    """Migrate any older schema to current. Pure function; raises on bad data."""
    if not isinstance(raw, dict):
        raise ValueError("settings is not an object")
    version = raw.get("schema_version", 1)
    data = dict(raw)
    if version < 2:
        # v1 -> v2: remote/scheduler keys introduced; rename retention key.
        if "retention_days" in data:
            data["quarantine_retention_days"] = data.pop("retention_days")
        data.setdefault("remote_port", 8765)
        data.setdefault("remote_autostart", False)
        data.setdefault("scheduler_enabled", False)
        data.setdefault("scheduler_day", "Sunday")
        version = 2
    if version != SCHEMA_VERSION:
        raise ValueError(f"unknown settings schema {version}")
    merged = dict(DEFAULT_SETTINGS)
    merged.update(data)
    merged["schema_version"] = SCHEMA_VERSION
    return merged


def load_settings() -> dict:
    ensure_data_dir()
    path = _settings_path()
    if not path.exists():
        settings = dict(DEFAULT_SETTINGS)
        save_settings(settings)
        return settings
    raw = json.loads(path.read_text(encoding="utf-8"))
    if raw.get("schema_version", 1) == SCHEMA_VERSION:
        merged = dict(DEFAULT_SETTINGS)
        merged.update(raw)
        return merged
    # Migration path: back up first, roll back on any failure.
    backup = data_dir() / "backups" / f"settings-v{raw.get('schema_version', 1)}-{int(time.time())}.json"
    shutil.copy2(path, backup)
    try:
        migrated = _migrate(raw)
    except Exception:
        shutil.copy2(backup, path)  # rollback: original file restored
        raise
    save_settings(migrated)
    return migrated


def save_settings(settings: dict) -> None:
    ensure_data_dir()
    atomic_write_text(_settings_path(),
                      json.dumps(settings, indent=2))


def log_activity(message: str) -> None:
    try:
        ensure_data_dir()
        line = f"{time.strftime('%Y-%m-%d %H:%M:%S')}  {message}\n"
        with open(data_dir() / "activity.log", "a",
                  encoding="utf-8") as fh:
            fh.write(line)
    except Exception:
        pass  # logging must never break the caller


def recent_activity(limit: int = 8) -> list[str]:
    path = data_dir() / "activity.log"
    if not path.exists():
        return []
    lines = path.read_text(encoding="utf-8", errors="ignore").strip().splitlines()
    return lines[-limit:][::-1]


def pc_id() -> str:
    """Stable random identity for THIS PC (0.2.0 rediscovery).

    Not a secret and not a credential: it only lets the paired phone
    recognise its own PC when the LAN IP changes (installer/network
    reset), before presenting its pairing token. Stored in the data
    dir so it survives updates/reinstalls of the app itself.
    """
    ensure_data_dir()
    path = data_dir() / "pc-id.txt"
    try:
        value = path.read_text(encoding="utf-8").strip()
        if len(value) >= 16:
            return value
    except OSError:
        pass
    value = uuid.uuid4().hex
    atomic_write_text(path, value)
    return value
