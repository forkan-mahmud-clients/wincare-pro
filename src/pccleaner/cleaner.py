"""Safe cleaning with quarantine, restore and log.

Rules (from the audit + blueprint):
- Scan -> preview -> confirm -> quarantine. Files are MOVED to quarantine,
  never permanently deleted by a clean. Permanent removal happens only when
  quarantine entries pass the retention age or the user purges explicitly.
- Only files inside a known junk target root (or an explicitly chosen
  duplicate copy) may be quarantined. Protected paths (blocklist) and
  symlinks are refused even if handed in.
- Browser targets: cache subfolders of profiles only.
- Thumbnail cache target: thumbcache*/iconcache* files only.
"""
from __future__ import annotations

import json
import os
import shutil
import time
import uuid
from dataclasses import asdict, dataclass
from pathlib import Path

from .core import ScanTarget, is_blocked_path
from .storage import data_dir, ensure_data_dir, log_activity

BROWSER_CACHE_SUBS = (
    "Cache", "Code Cache", "GPUCache", "DawnCache",
    "Service Worker/CacheStorage", "Service Worker/ScriptCache",
)
BROWSER_ROOT_SUBS = ("ShaderCache", "GrShaderCache", "GraphiteDawnCache")


@dataclass
class CleanItem:
    path: str
    size: int
    target_key: str
    target_label: str

    def to_dict(self) -> dict:
        return asdict(self)


def _iter_files(root: Path):
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [d for d in dirnames if not os.path.islink(os.path.join(dirpath, d))]
        for name in filenames:
            fp = Path(dirpath) / name
            if fp.is_symlink():
                continue
            yield fp


def target_roots(target: ScanTarget) -> list[Path]:
    """Concrete folders whose contents may be cleaned for this target."""
    root = Path(os.path.expandvars(target.path))
    if target.browser_cache:
        roots: list[Path] = []
        if root.is_dir():
            for child in sorted(root.iterdir()):
                if child.is_dir() and not child.is_symlink() and (
                    child.name == "Default" or child.name.startswith("Profile ")
                ):
                    roots.extend(child / s for s in BROWSER_CACHE_SUBS)
        roots.extend(root / s for s in BROWSER_ROOT_SUBS)
        return [r for r in roots if r.exists()]
    return [root] if root.exists() else []


def collect_items(target: ScanTarget, min_age_days: int = 0) -> list[CleanItem]:
    items: list[CleanItem] = []
    cutoff = time.time() - min_age_days * 86400 if min_age_days else None
    for root in target_roots(target):
        candidates = [root] if root.is_file() else list(_iter_files(root))
        for fp in candidates:
            if target.key == "thumb_cache" and not (
                fp.name.lower().startswith(("thumbcache", "iconcache"))
            ):
                continue
            try:
                st = fp.stat()
            except OSError:
                continue
            if cutoff and st.st_mtime > cutoff:
                continue
            items.append(CleanItem(str(fp), st.st_size, target.key, target.label))
    return items


def _manifest_path() -> Path:
    return data_dir() / "quarantine" / "manifest.jsonl"


def _append_manifest(entry: dict) -> None:
    ensure_data_dir()
    with open(_manifest_path(), "a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry) + "\n")


def _read_manifest() -> list[dict]:
    path = _manifest_path()
    if not path.exists():
        return []
    entries = []
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip()
        if line:
            try:
                entries.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return entries


def _write_manifest(entries: list[dict]) -> None:
    ensure_data_dir()
    path = _manifest_path()
    tmp = path.with_suffix(".jsonl.tmp")
    tmp.write_text("".join(json.dumps(e) + "\n" for e in entries), encoding="utf-8")
    os.replace(tmp, path)


_SYSTEM_FRAGMENTS = ("system32", "winsxs", "syswow64", "program files", "program files (x86)")


def _is_system_path(path: Path) -> bool:
    parts = tuple(p.lower() for p in str(path).replace("\\", "/").split("/") if p)
    return any(frag in parts for frag in _SYSTEM_FRAGMENTS)


def quarantine_items(items: list[CleanItem], allowed_roots: list[Path] | None = None) -> dict:
    """Move items into quarantine. Refuses blocked/outside-root/symlink paths.

    allowed_roots=None means the caller is quarantining explicitly chosen
    duplicate copies (may live in Documents etc. — user picked them, and
    quarantine is reversible); system paths are still always refused.
    """
    ensure_data_dir()
    qdir = data_dir() / "quarantine"
    moved, skipped, freed = 0, 0, 0
    roots = [Path(r).resolve() for r in allowed_roots] if allowed_roots else None
    for item in items:
        src = Path(item.path)
        try:
            blocked = is_blocked_path(src) if roots is not None else _is_system_path(src)
            if src.is_symlink() or not src.is_file() or blocked:
                skipped += 1
                continue
            if roots is not None:
                resolved = src.resolve()
                if not any(resolved == r or r in resolved.parents for r in roots):
                    skipped += 1
                    continue
            entry_id = uuid.uuid4().hex[:16]
            dest = qdir / f"{entry_id}__{src.name}"
            shutil.move(str(src), str(dest))
            _append_manifest({
                "id": entry_id,
                "original": str(src),
                "quarantine": str(dest),
                "size": item.size,
                "target_key": item.target_key,
                "target_label": item.target_label,
                "at": int(time.time()),
                "restored": False,
            })
            moved += 1
            freed += item.size
        except OSError:
            skipped += 1
    if moved:
        log_activity(f"Cleaned {moved} file(s), {freed} bytes moved to quarantine")
    return {"moved": moved, "skipped": skipped, "freed_bytes": freed}


def quarantine_entries(include_restored: bool = False) -> list[dict]:
    entries = _read_manifest()
    if not include_restored:
        entries = [e for e in entries if not e.get("restored")]
    return sorted(entries, key=lambda e: e.get("at", 0), reverse=True)


def restore_entry(entry_id: str) -> bool:
    entries = _read_manifest()
    for entry in entries:
        if entry.get("id") != entry_id or entry.get("restored"):
            continue
        src = Path(entry["quarantine"])
        dest = Path(entry["original"])
        if not src.exists():
            return False
        dest.parent.mkdir(parents=True, exist_ok=True)
        if dest.exists():  # never overwrite a newer file
            dest = dest.with_name(dest.stem + ".restored" + dest.suffix)
        shutil.move(str(src), str(dest))
        entry["restored"] = True
        entry["restored_to"] = str(dest)
        _write_manifest(entries)
        log_activity(f"Restored {dest}")
        return True
    return False


def purge_expired(retention_days: int) -> dict:
    """Permanently remove quarantine entries older than the retention age."""
    cutoff = time.time() - retention_days * 86400
    entries = _read_manifest()
    kept, purged, freed = [], 0, 0
    for entry in entries:
        if not entry.get("restored") and entry.get("at", 0) < cutoff:
            q = Path(entry["quarantine"])
            try:
                if q.exists():
                    q.unlink()
                purged += 1
                freed += entry.get("size", 0)
            except OSError:
                kept.append(entry)
        else:
            kept.append(entry)
    _write_manifest(kept)
    if purged:
        log_activity(f"Purged {purged} expired quarantine file(s)")
    return {"purged": purged, "freed_bytes": freed}
