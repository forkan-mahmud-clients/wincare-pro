from __future__ import annotations

import hashlib
import os
import shutil
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterable, Mapping


@dataclass(frozen=True)
class ScanTarget:
    key: str
    label: str
    path: str
    category: str  # safe | caution
    note: str = ""
    browser_cache: bool = False  # path is a browser "User Data" folder


@dataclass
class ScanResult:
    key: str
    label: str
    path: str
    category: str
    exists: bool
    file_count: int = 0
    total_bytes: int = 0
    errors: int = 0
    note: str = ""
    skipped: int = 0        # items skipped (no permission / vanished)
    needs_admin: bool = False  # part of this category needs Administrator

    def to_dict(self) -> dict:
        return asdict(self)


# Fragments that must never be treated as cleanable, even if a target or a
# user-supplied path points inside them. Matching is on normalised parts.
BLOCKED_FRAGMENTS = (
    ("windows", "system32"),
    ("windows", "winsxs"),
    ("windows", "syswow64"),
    ("program files",),
    ("program files (x86)",),
    ("documents",),
    ("pictures",),
    ("videos",),
    ("music",),
    ("desktop",),
)

# Known junk locations that sit inside otherwise-protected trees.
ALLOWED_EXCEPTIONS = (
    ("windows", "temp"),
    ("windows", "softwaredistribution", "download"),
    ("windows", "minidump"),
    ("windows", "memory.dmp"),
)


def _parts(path: str | Path) -> tuple[str, ...]:
    # Normalise Windows separators so blocklist checks work on any OS.
    normalised = str(path).replace("\\", "/")
    return tuple(p.lower() for p in normalised.split("/") if p)


def _contains(parts: tuple[str, ...], fragment: tuple[str, ...]) -> bool:
    n = len(fragment)
    return any(parts[i : i + n] == fragment for i in range(len(parts) - n + 1))


def is_blocked_path(path: str | Path) -> bool:
    """True when a path must never be offered for cleaning."""
    p = Path(path)
    parts = _parts(p)
    if len(parts) <= 1:  # drive root or filesystem root
        return True
    if any(_contains(parts, exc) for exc in ALLOWED_EXCEPTIONS):
        return False
    return any(_contains(parts, frag) for frag in BLOCKED_FRAGMENTS)


def _safe_stat(path: Path):
    """stat() that never raises. Returns (stat_or_None, error_or_None)."""
    try:
        return path.stat(), None
    except FileNotFoundError:
        return None, None
    except OSError as exc:  # PermissionError (WinError 5) included
        return None, exc


def scan_target(target: ScanTarget) -> ScanResult:
    """Read-only scan: count files and bytes, never follow symlinks.

    NEVER raises on inaccessible paths. Windows system locations such as
    DeliveryOptimization cache under ServiceProfiles deny access to
    non-admin users (WinError 5); those items are counted as skipped,
    the category is flagged needs_admin, and scanning continues.
    """
    root = Path(os.path.expandvars(target.path))
    result = ScanResult(
        key=target.key,
        label=target.label,
        path=str(root),
        category=target.category,
        exists=False,
        note=target.note,
    )

    def note_error(exc: OSError) -> None:
        result.errors += 1
        result.skipped += 1
        if isinstance(exc, PermissionError):
            result.needs_admin = True

    st, err = _safe_stat(root)
    if err is not None:
        # Path exists (or may exist) but we cannot even stat it.
        result.exists = True
        note_error(err)
        return result
    if st is None:
        return result
    result.exists = True
    try:
        if target.browser_cache:
            # Count cache subfolders of each profile only. Passwords,
            # cookies, history and logins are never scanned or offered.
            sub_names = (
                "Cache", "Code Cache", "GPUCache", "DawnCache",
                "Service Worker/CacheStorage", "Service Worker/ScriptCache",
            )
            roots: list[Path] = []
            try:
                children = sorted(root.iterdir())
            except OSError as exc:
                note_error(exc)
                children = []
            for child in children:
                try:
                    is_profile = child.is_dir() and not child.is_symlink() and (
                        child.name == "Default" or child.name.startswith("Profile ")
                    )
                except OSError as exc:
                    note_error(exc)
                    continue
                if is_profile:
                    roots.extend(child / s for s in sub_names)
            roots.extend(root / s for s in ("ShaderCache", "GrShaderCache", "GraphiteDawnCache"))
            for sub_root in roots:
                sub = scan_target(ScanTarget(target.key, target.label, str(sub_root), target.category))
                result.file_count += sub.file_count
                result.total_bytes += sub.total_bytes
                result.errors += sub.errors
                result.skipped += sub.skipped
                result.needs_admin = result.needs_admin or sub.needs_admin
            return result
        import stat as _stat
        if _stat.S_ISREG(st.st_mode):
            try:
                if root.is_symlink():
                    return result
            except OSError as exc:
                note_error(exc)
                return result
            result.file_count = 1
            result.total_bytes = st.st_size
            return result
        for dirpath, dirnames, filenames in os.walk(
            root, followlinks=False, onerror=note_error
        ):
            # Do not descend into symlinked directories.
            kept = []
            for d in dirnames:
                try:
                    if not os.path.islink(os.path.join(dirpath, d)):
                        kept.append(d)
                except OSError as exc:
                    note_error(exc)
            dirnames[:] = kept
            for name in filenames:
                fp = os.path.join(dirpath, name)
                try:
                    if os.path.islink(fp):
                        continue
                    result.total_bytes += os.path.getsize(fp)
                    result.file_count += 1
                except OSError as exc:
                    note_error(exc)
    except OSError as exc:  # last-resort guard: a scan must never abort
        note_error(exc)
    return result


def default_windows_targets(env: Mapping[str, str] | None = None) -> list[ScanTarget]:
    """Known Windows junk locations, built from environment variables."""
    e = dict(os.environ if env is None else env)
    local = e.get("LOCALAPPDATA", "")
    roaming = e.get("APPDATA", "")
    windir = e.get("WINDIR", r"C:\Windows")
    temp = e.get("TEMP", "")
    targets = [
        ScanTarget("user_temp", "User temporary files", temp, "safe"),
        ScanTarget("windows_temp", "Windows temporary files", rf"{windir}\Temp", "safe"),
        ScanTarget(
            "update_cache",
            "Windows Update download cache",
            rf"{windir}\SoftwareDistribution\Download",
            "caution",
            "Stop Windows Update service before cleaning (later version).",
        ),
        ScanTarget("crash_dumps", "Crash dumps", rf"{windir}\Minidump", "safe"),
        ScanTarget(
            "thumb_cache",
            "Thumbnail cache",
            rf"{local}\Microsoft\Windows\Explorer",
            "caution",
            "Only thumbcache/iconcache files, never the whole folder.",
        ),
        ScanTarget(
            "crash_reports",
            "App crash reports",
            rf"{local}\CrashDumps",
            "safe",
        ),
        ScanTarget(
            "delivery_opt",
            "Delivery Optimization cache",
            rf"{windir}\ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache",
            "caution",
        ),
        ScanTarget(
            "recent_docs_cache",
            "Recent items cache",
            rf"{roaming}\Microsoft\Windows\Recent",
            "caution",
            "Shortcuts only; documents themselves are never touched.",
        ),
        ScanTarget(
            "wer_user",
            "Windows Error Reports (user)",
            rf"{local}\Microsoft\Windows\WER",
            "safe",
        ),
        ScanTarget(
            "inet_cache",
            "INetCache",
            rf"{local}\Microsoft\Windows\INetCache",
            "safe",
        ),
        # Re-downloadable developer caches (from PC-Select.ps1 group B).
        ScanTarget("npm_cache", "npm download cache", rf"{local}\npm-cache", "caution",
                   "Re-downloads when needed."),
        ScanTarget("electron_cache", "Electron download cache", rf"{local}\electron", "caution",
                   "Re-downloads when needed."),
        ScanTarget("electron_builder_cache", "electron-builder cache",
                   rf"{local}\electron-builder", "caution", "Re-downloads when needed."),
        ScanTarget("playwright_cache", "Playwright browsers", rf"{local}\ms-playwright",
                   "caution", "Re-downloads when a script needs it."),
    ]
    # Browser caches only — never passwords, cookies, history or logins.
    # Profile subfolders are resolved at scan time on Windows.
    for key, label, base in (
        ("chrome_cache", "Chrome cache", rf"{local}\Google\Chrome\User Data"),
        ("edge_cache", "Edge cache", rf"{local}\Microsoft\Edge\User Data"),
        ("brave_cache", "Brave cache", rf"{local}\BraveSoftware\Brave-Browser\User Data"),
    ):
        targets.append(
            ScanTarget(key, label, base, "caution",
                       "Cache subfolders of each profile only.",
                       browser_cache=True)
        )
    return [t for t in targets if t.path and not t.path.startswith("\\")]


@dataclass
class DuplicateGroup:
    sha256: str
    size: int
    paths: list[str] = field(default_factory=list)

    @property
    def keep(self) -> str:
        return self.paths[0]

    @property
    def removable(self) -> list[str]:
        # The last copy is never removable.
        return self.paths[1:]

    @property
    def reclaimable_bytes(self) -> int:
        return self.size * len(self.removable)

    def to_dict(self) -> dict:
        return {
            "sha256": self.sha256,
            "size": self.size,
            "paths": self.paths,
            "keep": self.keep,
            "removable": self.removable,
            "reclaimable_bytes": self.reclaimable_bytes,
        }


def _sha256(path: Path, chunk: int = 1024 * 1024, limit: int | None = None) -> str:
    h = hashlib.sha256()
    remaining = limit
    with path.open("rb") as fh:
        while True:
            to_read = chunk if remaining is None else min(chunk, remaining)
            if to_read <= 0:
                break
            data = fh.read(to_read)
            if not data:
                break
            h.update(data)
            if remaining is not None:
                remaining -= len(data)
    return h.hexdigest()


def find_duplicates(
    roots: Iterable[str | Path], min_size: int = 1024 * 1024
) -> list[DuplicateGroup]:
    """Hash-verified duplicates. Read-only; grouping by size first."""
    by_size: dict[int, list[Path]] = {}
    for root in roots:
        root = Path(root)
        try:
            if not root.exists():
                continue
        except OSError:
            continue
        try:
            for dirpath, dirnames, filenames in os.walk(
                root, followlinks=False, onerror=lambda _e: None
            ):
                kept = []
                for d in dirnames:
                    try:
                        if not os.path.islink(os.path.join(dirpath, d)):
                            kept.append(d)
                    except OSError:
                        continue
                dirnames[:] = kept
                for name in filenames:
                    fp = Path(dirpath) / name
                    try:
                        if fp.is_symlink():
                            continue
                        size = fp.stat().st_size
                    except OSError:
                        continue
                    if size >= min_size:
                        by_size.setdefault(size, []).append(fp)
        except OSError:
            continue
    groups: dict[str, DuplicateGroup] = {}
    for size, paths in by_size.items():
        if len(paths) < 2:
            continue
        # Stage 2: first-MB hash (fast reject), stage 3: full SHA-256.
        by_partial: dict[str, list[Path]] = {}
        for fp in paths:
            try:
                by_partial.setdefault(_sha256(fp, limit=1024 * 1024), []).append(fp)
            except OSError:
                continue
        for partial_paths in by_partial.values():
            if len(partial_paths) < 2:
                continue
            for fp in partial_paths:
                try:
                    digest = _sha256(fp)
                except OSError:
                    continue
                group = groups.setdefault(digest, DuplicateGroup(digest, size))
                group.paths.append(str(fp))
    result = [g for g in groups.values() if len(g.paths) > 1]
    for g in result:
        g.paths.sort()
    return sorted(result, key=lambda g: g.reclaimable_bytes, reverse=True)


def health_snapshot(path: str | Path = ".") -> dict:
    try:
        usage = shutil.disk_usage(path)
    except OSError:
        return {"disk_total_bytes": 0, "disk_used_bytes": 0,
                "disk_free_bytes": 0, "disk_free_percent": 0.0,
                "cpu_count": os.cpu_count()}
    snap = {
        "disk_total_bytes": usage.total,
        "disk_used_bytes": usage.used,
        "disk_free_bytes": usage.free,
        "disk_free_percent": round(usage.free / usage.total * 100, 1)
        if usage.total
        else 0.0,
        "cpu_count": os.cpu_count(),
    }
    meminfo = Path("/proc/meminfo")
    if meminfo.exists():  # Linux test environment; Windows uses psutil later.
        values = {}
        for line in meminfo.read_text(errors="ignore").splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                values[k.strip()] = int(v.strip().split()[0]) * 1024
        snap["ram_total_bytes"] = values.get("MemTotal")
        snap["ram_available_bytes"] = values.get("MemAvailable")
    return snap
