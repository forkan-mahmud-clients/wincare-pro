from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone

# Entries that are never offered for uninstall in the product UI.
SYSTEM_NAME_FRAGMENTS = (
    "update for",
    "security update",
    "redistributable",
    "visual c++",
    "compatibility fix",
    "service pack",
    "microsoft .net",
    "windows sdk",
)


@dataclass
class InstalledApp:
    name: str
    publisher: str = ""
    version: str = ""
    size_mb: float | None = None
    install_location: str = ""
    uninstall_command: str = ""
    quiet_uninstall_command: str = ""
    registry_key: str = ""  # e.g. HKLM\SOFTWARE\...\Uninstall\{GUID}
    last_used_estimate: str | None = None  # ISO date; an estimate, never fact
    days_unused_estimate: int | None = None

    def to_dict(self) -> dict:
        return asdict(self)


def parse_installed_apps(records: list[dict], now: datetime | None = None) -> list[InstalledApp]:
    """Normalise Windows uninstall-registry records (read elsewhere).

    `records` items mirror registry values: DisplayName, Publisher,
    DisplayVersion, EstimatedSize (KB), InstallLocation, UninstallString,
    SystemComponent, and an optional LastAccessTime ISO string for the main
    exe. Last-used is labelled an estimate because NTFS last-access times
    are often disabled or touched by antivirus scans.
    """
    now = now or datetime.now(timezone.utc)
    apps: list[InstalledApp] = []
    seen: set[str] = set()
    for r in records:
        name = (r.get("DisplayName") or "").strip()
        if not name or r.get("SystemComponent"):
            continue
        low = name.lower()
        if any(frag in low for frag in SYSTEM_NAME_FRAGMENTS):
            continue
        if low in seen:
            continue
        seen.add(low)
        size_kb = r.get("EstimatedSize")
        last = r.get("LastAccessTime")
        days = None
        if last:
            try:
                dt = datetime.fromisoformat(str(last).replace("Z", "+00:00"))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                days = max(0, (now - dt).days)
            except ValueError:
                last = None
        apps.append(
            InstalledApp(
                name=name,
                publisher=(r.get("Publisher") or "").strip(),
                version=(r.get("DisplayVersion") or "").strip(),
                size_mb=round(size_kb / 1024, 1) if isinstance(size_kb, (int, float)) and size_kb else None,
                install_location=(r.get("InstallLocation") or "").strip(),
                uninstall_command=(r.get("UninstallString") or "").strip(),
                quiet_uninstall_command=(r.get("QuietUninstallString") or "").strip(),
                registry_key=(r.get("RegistryKey") or "").strip(),
                last_used_estimate=str(last) if last else None,
                days_unused_estimate=days,
            )
        )
    # Longest-unused first; unknown last-used at the end.
    return sorted(
        apps,
        key=lambda a: (a.days_unused_estimate is None, -(a.days_unused_estimate or 0)),
    )


def unused_apps(apps: list[InstalledApp], min_days: int = 90) -> list[InstalledApp]:
    return [
        a for a in apps
        if a.days_unused_estimate is not None and a.days_unused_estimate >= min_days
    ]
