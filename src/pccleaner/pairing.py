"""Device pairing for the mobile remote.

- The PC shows a 6-digit pairing code, valid 5 minutes, max 5 attempts.
- A successful pair issues a per-device random token. Only the token's
  SHA-256 hash is stored on the PC (devices.json in the data dir), so a
  leaked file does not hand out access. Tokens expire after 90 days and
  can be revoked per device from the Mobile Control page.
- No password, no public tunnel, no link file.
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import time
import uuid
from pathlib import Path

from .storage import data_dir, ensure_data_dir, log_activity

CODE_TTL_SECONDS = 300
CODE_MAX_ATTEMPTS = 5
TOKEN_TTL_SECONDS = 90 * 86400


def _devices_path() -> Path:
    return data_dir() / "devices.json"


def _load_devices() -> list[dict]:
    path = _devices_path()
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except (json.JSONDecodeError, OSError):
        return []


def _save_devices(devices: list[dict]) -> None:
    ensure_data_dir()
    path = _devices_path()
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(devices, indent=2), encoding="utf-8")
    os.replace(tmp, path)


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
            "expires_at": int(time.time()) + TOKEN_TTL_SECONDS,
            "last_seen": int(time.time()),
        }
        devices = _load_devices()
        devices.append(device)
        _save_devices(devices)
        log_activity(f"Paired device: {device['name']}")
        return {"token": token, "device_id": device["device_id"]}

    def validate(self, token: str) -> dict | None:
        if not token:
            return None
        digest = hashlib.sha256(token.encode()).hexdigest()
        now = time.time()
        devices = _load_devices()
        for device in devices:
            if secrets.compare_digest(device.get("token_hash", ""), digest):
                if device.get("expires_at", 0) < now:
                    return None
                device["last_seen"] = int(now)
                _save_devices(devices)
                return device
        return None

    def devices(self) -> list[dict]:
        return [
            {k: d.get(k) for k in ("device_id", "name", "paired_at", "expires_at", "last_seen")}
            for d in _load_devices()
        ]

    def revoke(self, device_id: str) -> bool:
        devices = _load_devices()
        kept = [d for d in devices if d.get("device_id") != device_id]
        if len(kept) == len(devices):
            return False
        _save_devices(kept)
        log_activity(f"Revoked device {device_id}")
        return True
