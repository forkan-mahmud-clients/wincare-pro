"""Two-way LAN file transfer for WinCare Pro (phone <-> PC).

Design for maximum LAN throughput:
- Direct phone<->PC on the home network, no cloud/internet hop.
- Raw binary streaming, 1 MiB buffers, no base64, no compression pass.
- Buffered disk writes, no fsync per chunk (one flush+close at the end).
- Single well-buffered stream per file (parallel streams add complexity and
  rarely help on Wi-Fi, where the radio is the bottleneck).

Safety:
- Only paired-device bearer tokens (enforced in remote_server).
- Filenames are sanitized (path traversal impossible), never overwrite
  (auto-rename "name (1).ext"), partial uploads are removed on failure.
- PC -> phone queue entries have unguessable IDs, are bound to one device,
  expire after 24 h, and are removed after a complete download. The queue
  references the user's original file (no copy), so queuing is instant;
  if the original moves/changes before download, the transfer fails
  cleanly instead of sending wrong bytes.
"""
from __future__ import annotations

import os
import re
import secrets
import threading
import time
from pathlib import Path

from .storage import data_dir, ensure_data_dir, log_activity

CHUNK = 1024 * 1024                 # 1 MiB streaming buffer
MAX_FILE_BYTES = 10 * 1024**3       # 10 GiB sanity limit per file
QUEUE_TTL_SECONDS = 24 * 3600       # PC -> phone queue expiry
PART_SUFFIX = ".wincare-part"

_WINDOWS_RESERVED = {"CON", "PRN", "AUX", "NUL"} | {
    f"{p}{i}" for p in ("COM", "LPT") for i in range(1, 10)}


def received_dir() -> Path:
    """Where phone -> PC files land: ~/Downloads/WinCare Received."""
    override = os.environ.get("WINCARE_RECEIVED_DIR")
    if override:
        return Path(override)
    return Path.home() / "Downloads" / "WinCare Received"


def ensure_received_dir() -> Path:
    d = received_dir()
    d.mkdir(parents=True, exist_ok=True)
    return d


def sanitize_filename(name: str) -> str:
    """Make a client-supplied filename safe: basename only, no separators,
    no control/reserved characters, Windows-safe, length-capped."""
    raw = str(name or "").replace("\\", "/").split("/")[-1]
    raw = re.sub(r"[\x00-\x1f\x7f<>:\"|?*]", "_", raw).strip().strip(".")
    if not raw:
        raw = "file"
    stem, dot, ext = raw.rpartition(".")
    if not dot or not stem:            # no extension (or dotfile)
        stem, ext = raw, ""
    if stem.upper() in _WINDOWS_RESERVED:
        stem += "_"
    ext = ext[:20]
    stem = stem[: max(1, 180 - (len(ext) + 1 if ext else 0))].rstrip(". ")
    if not stem:
        stem = "file"
    return f"{stem}.{ext}" if ext else stem


def unique_path(folder: Path, filename: str) -> Path:
    """First free path in folder for filename; never overwrites."""
    candidate = folder / filename
    if not candidate.exists():
        return candidate
    stem, dot, ext = filename.rpartition(".")
    if not dot or not stem:
        stem, ext = filename, ""
    n = 1
    while True:
        name = f"{stem} ({n}).{ext}" if ext else f"{stem} ({n})"
        candidate = folder / name
        if not candidate.exists():
            return candidate
        n += 1


def recent_received(limit: int = 8) -> list[dict]:
    folder = received_dir()
    if not folder.exists():
        return []
    rows = []
    for p in folder.iterdir():
        if p.is_file() and not p.name.endswith(PART_SUFFIX):
            try:
                st = p.stat()
            except OSError:
                continue
            rows.append({"name": p.name, "size": st.st_size, "at": int(st.st_mtime)})
    rows.sort(key=lambda r: r["at"], reverse=True)
    return rows[:limit]


class TransferTracker:
    """Live progress of in-flight transfers (GUI polls this; updates are
    cheap dict writes, throttled by the caller to ~4/second)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._active: dict[str, dict] = {}
        self._recent: list[dict] = []

    def start(self, tid: str, direction: str, name: str, size: int, device: str) -> None:
        with self._lock:
            self._active[tid] = {
                "id": tid, "direction": direction, "name": name, "size": size,
                "done": 0, "device": device, "started": time.time(),
                "status": "active"}

    def progress(self, tid: str, done: int) -> None:
        with self._lock:
            row = self._active.get(tid)
            if row:
                row["done"] = done

    def finish(self, tid: str, status: str = "done") -> None:
        with self._lock:
            row = self._active.pop(tid, None)
            if row:
                row["status"] = status
                row["ended"] = time.time()
                self._recent.insert(0, row)
                del self._recent[10:]

    def snapshot(self) -> dict:
        with self._lock:
            now = time.time()
            active = []
            for row in self._active.values():
                r = dict(row)
                elapsed = max(0.001, now - r["started"])
                r["speed_bps"] = r["done"] / elapsed
                r["eta_s"] = ((r["size"] - r["done"]) / r["speed_bps"]
                              if r["speed_bps"] > 0 and r["size"] > r["done"] else None)
                active.append(r)
            return {"active": active, "recent": [dict(r) for r in self._recent]}


class OutgoingQueue:
    """PC -> phone files waiting for the target phone to download them.
    Persisted as JSON in the data dir (survives app restart; entries expire
    after QUEUE_TTL_SECONDS). References original files, never copies."""

    def __init__(self) -> None:
        self._lock = threading.Lock()

    def _path(self) -> Path:
        return data_dir() / "transfer_queue.json"

    def _load(self) -> list[dict]:
        import json

        path = self._path()
        if not path.exists():
            return []
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            return data if isinstance(data, list) else []
        except (ValueError, OSError):
            return []

    def _save(self, rows: list[dict]) -> None:
        import json

        ensure_data_dir()
        path = self._path()
        # Unique tmp per writer: a shared tmp path races when the GUI
        # and server queues save at the same time (same bug class as
        # the 0.1.5 pairing-store race).
        tmp = path.with_name(
            f"transfer_queue.{os.getpid()}.{threading.get_ident()}.tmp")
        tmp.write_text(json.dumps(rows, indent=2), encoding="utf-8")
        os.replace(tmp, path)

    def _prune(self, rows: list[dict]) -> list[dict]:
        now = time.time()
        kept = [r for r in rows if r.get("expires_at", 0) > now]
        if len(kept) != len(rows):
            for r in rows:
                if r not in kept:
                    log_activity(f"File transfer expired: {r.get('name')} "
                                 f"(to {r.get('device_name')})")
        return kept

    def queue(self, file_path: str, device_id: str, device_name: str) -> dict:
        p = Path(file_path)
        if not p.is_file():
            raise ValueError(f"Not a file: {file_path}")
        size = p.stat().st_size
        if size > MAX_FILE_BYTES:
            raise ValueError(
                f"{p.name} is larger than the 10 GB per-file limit")
        row = {
            "id": secrets.token_urlsafe(24),
            "name": sanitize_filename(p.name),
            "path": str(p.resolve()),
            "size": size,
            "mtime": p.stat().st_mtime,
            "device_id": device_id,
            "device_name": device_name,
            "queued_at": int(time.time()),
            "expires_at": int(time.time()) + QUEUE_TTL_SECONDS,
        }
        with self._lock:
            rows = self._prune(self._load())
            rows.append(row)
            self._save(rows)
        log_activity(f"Queued file to phone: {row['name']} "
                     f"({size} bytes) -> {device_name}")
        return {k: row[k] for k in ("id", "name", "size", "device_id",
                                     "device_name", "queued_at", "expires_at")}

    def pending_for(self, device_id: str) -> list[dict]:
        with self._lock:
            loaded = self._load()
            rows = self._prune(loaded)
            if len(rows) != len(loaded):
                self._save(rows)
        return [{k: r[k] for k in ("id", "name", "size", "queued_at")}
                for r in rows if r.get("device_id") == device_id]

    def get_for(self, transfer_id: str, device_id: str) -> dict | None:
        """Entry only if it belongs to this device and the file is unchanged."""
        with self._lock:
            loaded = self._load()
            rows = self._prune(loaded)
            if len(rows) != len(loaded):
                self._save(rows)
        for row in rows:
            if (secrets.compare_digest(row.get("id", ""), transfer_id)
                    and row.get("device_id") == device_id):
                p = Path(row["path"])
                try:
                    st = p.stat()
                except OSError:
                    return None
                if st.st_size != row["size"] or abs(st.st_mtime - row["mtime"]) > 1:
                    return None     # original changed: refuse wrong bytes
                return row
        return None

    def remove(self, transfer_id: str) -> bool:
        with self._lock:
            rows = self._load()
            kept = [r for r in rows if r.get("id") != transfer_id]
            if len(kept) == len(rows):
                return False
            self._save(kept)
        return True

    def all_pending(self) -> list[dict]:
        with self._lock:
            rows = self._prune(self._load())
            self._save(rows)
        return [{k: r.get(k) for k in ("id", "name", "size", "device_name",
                                        "queued_at", "expires_at")}
                for r in rows]
