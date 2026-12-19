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


def _iter_files(root: Path, stats: dict | None = None):
    def _on_error(exc: OSError) -> None:
        if stats is not None:
            stats["skipped"] = stats.get("skipped", 0) + 1
            if isinstance(exc, PermissionError):
                stats["needs_admin"] = True

    for dirpath, dirnames, filenames in os.walk(
        root, followlinks=False, onerror=_on_error
    ):
        kept = []
        for d in dirnames:
            try:
                if not os.path.islink(os.path.join(dirpath, d)):
                    kept.append(d)
            except OSError as exc:
                _on_error(exc)
        dirnames[:] = kept
        for name in filenames:
            fp = Path(dirpath) / name
            try:
                if fp.is_symlink():
                    continue
            except OSError as exc:
                _on_error(exc)
                continue
            yield fp


def target_roots(target: ScanTarget) -> list[Path]:
    """Concrete folders whose contents may be cleaned for this target."""
    root = Path(os.path.expandvars(target.path))
    if target.browser_cache:
        roots: list[Path] = []
        try:
            children = sorted(root.iterdir()) if root.is_dir() else []
        except OSError:
            children = []
        for child in children:
            try:
                if child.is_dir() and not child.is_symlink() and (
                    child.name == "Default" or child.name.startswith("Profile ")
                ):
                    roots.extend(child / s for s in BROWSER_CACHE_SUBS)
            except OSError:
                continue
        roots.extend(root / s for s in BROWSER_ROOT_SUBS)
        out = []
        for r in roots:
            try:
                if r.exists():
                    out.append(r)
            except OSError:
                continue
        return out
    try:
        return [root] if root.exists() else []
    except OSError:
        # Exists but inaccessible (e.g. ServiceProfiles): hand the root
        # back so collect/scan can count it as skipped/needs-admin
        # instead of silently pretending it is not there.
        return [root]


def collect_items_with_stats(
    target: ScanTarget, min_age_days: int = 0
) -> tuple[list[CleanItem], dict]:
    """Collect cleanable items; never raises on inaccessible paths.

    Returns (items, {"skipped": n, "needs_admin": bool}).
    """
    items: list[CleanItem] = []
    stats: dict = {"skipped": 0, "needs_admin": False}
    cutoff = time.time() - min_age_days * 86400 if min_age_days else None
    for root in target_roots(target):
        try:
            is_file = root.is_file()
        except OSError as exc:
            stats["skipped"] += 1
            if isinstance(exc, PermissionError):
                stats["needs_admin"] = True
            continue
        candidates = [root] if is_file else list(_iter_files(root, stats))
        if not is_file and not candidates:
            # Root exists but yielded nothing: probe it so an
            # inaccessible root (WinError 5) is counted, not silent.
            try:
                next(os.scandir(root), None)
            except PermissionError:
                stats["skipped"] += 1
                stats["needs_admin"] = True
            except OSError:
                pass
        for fp in candidates:
            if target.key == "thumb_cache" and not (
                fp.name.lower().startswith(("thumbcache", "iconcache"))
            ):
                continue
            try:
                st = fp.stat()
            except OSError as exc:
                stats["skipped"] += 1
                if isinstance(exc, PermissionError):
                    stats["needs_admin"] = True
                continue
            if cutoff and st.st_mtime > cutoff:
                continue
            items.append(CleanItem(str(fp), st.st_size, target.key, target.label))
    return items, stats


def collect_items(target: ScanTarget, min_age_days: int = 0) -> list[CleanItem]:
    return collect_items_with_stats(target, min_age_days)[0]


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
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []
    for line in text.splitlines():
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


def quarantine_items(items: list[CleanItem], allowed_roots: list[Path] | None = None,
                     explicit_app_leftover: bool = False) -> dict:
    """Move items into quarantine. Refuses blocked/outside-root/symlink paths.

    allowed_roots=None means the caller is quarantining explicitly chosen
    duplicate copies (may live in Documents etc. — user picked them, and
    quarantine is reversible); system paths are still always refused.
    """
    ensure_data_dir()
    qdir = data_dir() / "quarantine"
    moved, skipped, freed = 0, 0, 0
    failures: list[dict] = []
    roots = [Path(r).resolve() for r in allowed_roots] if allowed_roots else None
    for item in items:
        src = Path(item.path)
        try:
            if explicit_app_leftover:
                # User explicitly chose this app's leftover folder (0.2.6);
                # Program Files is allowed, Windows system folders never.
                parts = tuple(x.lower() for x in str(src).replace("\\", "/").split("/") if x)
                blocked = any(f in parts for f in ("system32", "winsxs", "syswow64"))
            else:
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
            try:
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
            except OSError:
                pass  # file is quarantined even if manifest append failed
            moved += 1
            freed += item.size
        except OSError as exc:
            skipped += 1
            if len(failures) < 50:
                failures.append({"path": str(src), "error": str(exc),
                                 "needs_admin": isinstance(exc, PermissionError)})
    if moved:
        log_activity(f"Cleaned {moved} file(s), {freed} bytes moved to quarantine")
    return {"moved": moved, "skipped": skipped, "freed_bytes": freed,
            "failures": failures,
            "needs_admin": any(f["needs_admin"] for f in failures)}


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
        try:
            if not src.exists():
                return False
            dest.parent.mkdir(parents=True, exist_ok=True)
            if dest.exists():  # never overwrite a newer file
                dest = dest.with_name(dest.stem + ".restored" + dest.suffix)
            shutil.move(str(src), str(dest))
        except OSError:
            return False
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
