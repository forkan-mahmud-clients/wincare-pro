"""Device pairing for the mobile remote.

- The PC shows a 6-digit pairing code, valid 5 minutes, max 5 attempts.
- A successful pair issues a per-device random token. Only the token's
  SHA-256 hash is stored on the PC (devices.json in the data dir,
  %LOCALAPPDATA%\\WinCarePro on Windows), so a leaked file does not hand
  out access. Pairing is PERMANENT until explicitly revoked from the
  Mobile Control page: it survives PC app restarts/updates, phone app
  updates and Wi-Fi reconnects. Tokens do not expire.
- No password, no public tunnel, no link file.

0.1.5 reliability fix: validate() used to rewrite devices.json on EVERY
request (last_seen) through one shared .tmp path from many server
threads. Concurrent screen/status/file polls raced that write; a torn
or colliding read returned an empty device list, validate() failed,
the server answered 401 and the phone permanently deleted its token
("Your pairing is no longer valid") even though nobody revoked it.
Now: all store access is lock-serialised, writes use a unique tmp file
+ atomic replace, last_seen is written at most once a minute, a failed
last_seen write never invalidates a token, and a corrupt/unreadable
store is reported as a transient error (503), never as "revoked".
Only a token whose hash is definitively absent from a successfully
read store is "revoked".
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import threading
import time
import uuid
from pathlib import Path

from .storage import (atomic_write_text, data_dir,
                      ensure_data_dir, log_activity)

CODE_TTL_SECONDS = 300
CODE_MAX_ATTEMPTS = 5
# Pairing never expires; kept for backwards-compatible records only.
TOKEN_TTL_SECONDS = 0
LAST_SEEN_WRITE_INTERVAL = 60  # seconds; validate() is called per request

_LOCK = threading.RLock()
# In-memory copy of devices.json keyed by (path, mtime_ns, size).
# validate() runs on EVERY screen poll (~10/s in 0.1.6); re-reading
# and re-parsing the file under the global lock each time put disk
# I/O on the stream's critical path. The cache is only trusted while
# the file's mtime+size are unchanged, so external edits/revokes and
# corruption are still seen immediately.
_CACHE: dict = {"key": None, "devices": None}


class PairingStoreError(Exception):
    """devices.json exists but could not be read/parsed (transient)."""


def _devices_path() -> Path:
    return data_dir() / "devices.json"


def _load_devices_strict() -> list[dict]:
    path = _devices_path()
    try:
        stat = path.stat()
    except OSError:
        _CACHE["key"] = None
        _CACHE["devices"] = None
        return []
    key = (str(path), stat.st_mtime_ns, stat.st_size)
    if _CACHE["key"] == key and _CACHE["devices"] is not None:
        return _CACHE["devices"]
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        _CACHE["key"] = None
        _CACHE["devices"] = None
        raise PairingStoreError(str(exc)) from exc
    if not isinstance(data, list):
        _CACHE["key"] = None
        _CACHE["devices"] = None
        raise PairingStoreError("devices.json is not a list")
    _CACHE["key"] = key
    _CACHE["devices"] = data
    return data


def _load_devices() -> list[dict]:
    try:
        return _load_devices_strict()
    except PairingStoreError:
        return []


def _save_devices(devices: list[dict]) -> None:
    ensure_data_dir()
    path = _devices_path()
    # Resilient atomic write (unique tmp, replace retry, direct
    # fallback, never raises): a WinError 5 here must not kill
    # pairing/server (0.2.2 root-cause class).
    atomic_write_text(path, json.dumps(devices, indent=2))
    try:
        stat = path.stat()
        _CACHE["key"] = (str(path), stat.st_mtime_ns, stat.st_size)
        _CACHE["devices"] = devices
    except OSError:
        _CACHE["key"] = None
        _CACHE["devices"] = None


class PairingManager:
    def __init__(self) -> None:
        self._code: str | None = None
        self._code_expires: float = 0
        self._attempts: int = 0

    def new_code(self) -> str:
        self._code = f"{secrets.randbelow(1_000_000):06d}"
        self._code_expires = time.time() + CODE_TTL_SECONDS
        self._attempts = 0
        return self._code

    @property
    def code_active(self) -> bool:
        return bool(self._code) and time.time() < self._code_expires

    def pair(self, code: str, device_name: str) -> dict | None:
        """Exchange a pairing code for a device token. None on failure."""
        if not self.code_active or self._attempts >= CODE_MAX_ATTEMPTS:
            return None
        self._attempts += 1
        if not secrets.compare_digest(str(code).strip(), self._code or ""):
            if self._attempts >= CODE_MAX_ATTEMPTS:
                self._code = None
            return None
        self._code = None  # one-time use
        token = secrets.token_urlsafe(32)
        device = {
            "device_id": uuid.uuid4().hex[:16],
            "name": (device_name or "Android phone")[:60],
            "token_hash": hashlib.sha256(token.encode()).hexdigest(),
            "paired_at": int(time.time()),
            "expires_at": 0,  # 0 = never; pairing lasts until revoked
            "last_seen": int(time.time()),
        }
        with _LOCK:
            try:
                devices = _load_devices_strict()
            except PairingStoreError:
                # Never silently wipe existing pairings: keep the corrupt
                # file aside for recovery, then start a fresh store.
                path = _devices_path()
                try:
                    os.replace(path, path.with_name(
                        f"devices.corrupt-{int(time.time())}.json"))
                except OSError:
                    pass
                devices = []
            devices.append(device)
            _save_devices(devices)
        log_activity(f"Paired device: {device['name']}")
        return {"token": token, "device_id": device["device_id"]}

    def validate_status(self, token: str) -> tuple[str, dict | None]:
        """Return ("ok", device) | ("revoked", None) | ("no_token", None)
        | ("store_error", None).

        "revoked" is definitive: a token was presented, the store was
        read successfully, and its hash is not there (revoked on the PC
        or never paired with this PC). Anything transient is
        "store_error" so callers can ask the phone to reconnect instead
        of throwing its pairing away.
        """
        if not token:
            return "no_token", None
        digest = hashlib.sha256(token.encode()).hexdigest()
        now = time.time()
        with _LOCK:
            try:
                devices = _load_devices_strict()
            except PairingStoreError:
                return "store_error", None
            for device in devices:
                if secrets.compare_digest(device.get("token_hash", ""), digest):
                    # Permanent until revoked: expires_at is ignored
                    # (older records carry a 90-day value; it no longer
                    # invalidates the pairing).
                    if now - device.get("last_seen", 0) >= LAST_SEEN_WRITE_INTERVAL:
                        device["last_seen"] = int(now)
                        try:
                            _save_devices(devices)
                        except OSError:
                            pass  # a failed bookkeeping write is not a revoke
                    return "ok", device
        return "revoked", None

    def validate(self, token: str) -> dict | None:
        status, device = self.validate_status(token)
        return device if status == "ok" else None

    def devices(self) -> list[dict]:
        with _LOCK:
            return [
                {k: d.get(k) for k in ("device_id", "name", "paired_at", "expires_at", "last_seen")}
                for d in _load_devices()
            ]

    def revoke(self, device_id: str) -> bool:
        with _LOCK:
            try:
                devices = _load_devices_strict()
            except PairingStoreError:
                return False
            kept = [d for d in devices if d.get("device_id") != device_id]
            if len(kept) == len(devices):
                return False
            _save_devices(kept)
        log_activity(f"Revoked device {device_id}")
        return True
