"""Connection event log (0.1.9, copyable since 0.2.0): why did the phone disconnect?

Append-only JSONL in the data dir (connection.log), capped. Written by
the background server process, the watchdog and the GUI; read by the PC
Mobile Control page and by the phone via GET /api/connlog, so the next
drop is diagnosable instead of guesswork. Never contains tokens/codes.
"""
from __future__ import annotations

import json
import os
import threading
import time

from .storage import data_dir, ensure_data_dir

_LOCK = threading.Lock()
MAX_LINES = 600


def _path():
    return data_dir() / "connection.log"


def log_event(event: str, detail: str = "") -> None:
    try:
        ensure_data_dir()
        row = {"ts": int(time.time()),
               "time": time.strftime("%Y-%m-%d %H:%M:%S"),
               "event": str(event)[:60], "detail": str(detail)[:300],
               "pid": os.getpid()}
        line = json.dumps(row, ensure_ascii=False) + "\n"
        with _LOCK:
            path = _path()
            with open(path, "a", encoding="utf-8") as fh:
                fh.write(line)
            # Cheap cap: only trim when clearly over.
            try:
                if path.stat().st_size > 512 * 1024:
                    lines = path.read_text(encoding="utf-8",
                                           errors="ignore").splitlines()
                    tmp = path.with_name(f"connection.{os.getpid()}.tmp")
                    tmp.write_text("\n".join(lines[-MAX_LINES:]) + "\n",
                                   encoding="utf-8")
                    os.replace(tmp, path)
            except OSError:
                pass
    except Exception:
        pass  # logging must never break the connection


def recent_events(limit: int = 50) -> list[dict]:
    try:
        lines = _path().read_text(encoding="utf-8",
                                  errors="ignore").strip().splitlines()
    except OSError:
        return []
    out = []
    for line in lines[-max(1, limit):]:
        try:
            row = json.loads(line)
            if isinstance(row, dict) and "event" in row:
                out.append({k: row.get(k) for k in
                            ("ts", "time", "event", "detail")})
        except ValueError:
            continue
    return out[::-1]  # newest first


def format_events_text(events: list[dict], header: str = "") -> str:
    """Plain-text log for the Copy-log buttons (PC + phone).

    The user can paste/send this instead of screenshotting a list;
    install-period events (capture state, watchdog restarts, input
    errors, IP changes) are all in here with timestamps.
    """
    lines = []
    if header:
        lines.append(header)
    # recent_events() is newest-first; a copied log reads oldest-first.
    for row in reversed(events):
        lines.append(
            f"{row.get('time','')}  {row.get('event','')}  "
            f"{row.get('detail','')}".rstrip())
    return "\n".join(lines) if lines else (header or "Connection log is empty.")
