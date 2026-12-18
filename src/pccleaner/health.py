"""Formula-based PC health score. Every deduction is documented and shown
in the UI breakdown — never a fixed or invented percentage.

Score starts at 100:
- Junk found:        -1 per 500 MB, max -25
- Disk free space:   <5% free -25, <10% -18, <15% -12, <25% -6
- RAM pressure:      >90% used -15, >80% -10, >70% -5
- Startup load:      -1 per enabled startup item beyond 8, max -15
- Unused apps:       -1 per app unused 90+ days, max -10
Clamped to 0..100.
"""
from __future__ import annotations


def health_score(
    junk_bytes: int = 0,
    disk_free_percent: float = 100.0,
    ram_used_percent: float = 0.0,
    startup_enabled: int = 0,
    unused_apps: int = 0,
) -> dict:
    deductions = []

    junk_mb = junk_bytes / (1024 * 1024)
    d = min(25, int(junk_mb // 500))
    if d:
        deductions.append({"label": f"Junk files ({junk_mb:.0f} MB)", "points": d})

    if disk_free_percent < 5:
        d = 25
    elif disk_free_percent < 10:
        d = 18
    elif disk_free_percent < 15:
        d = 12
    elif disk_free_percent < 25:
        d = 6
    else:
        d = 0
    if d:
        deductions.append({"label": f"Low disk space ({disk_free_percent:.0f}% free)", "points": d})

    if ram_used_percent > 90:
        d = 15
    elif ram_used_percent > 80:
        d = 10
    elif ram_used_percent > 70:
        d = 5
    else:
        d = 0
    if d:
        deductions.append({"label": f"High RAM use ({ram_used_percent:.0f}%)", "points": d})

    d = min(15, max(0, startup_enabled - 8))
    if d:
        deductions.append({"label": f"{startup_enabled} startup programs", "points": d})

    d = min(10, max(0, unused_apps))
    if d:
        deductions.append({"label": f"{unused_apps} unused apps (90+ days)", "points": d})

    score = max(0, min(100, 100 - sum(x["points"] for x in deductions)))
    if score >= 90:
        label = "Excellent"
    elif score >= 75:
        label = "Good"
    elif score >= 55:
        label = "Fair"
    else:
        label = "Needs attention"
    return {"score": score, "label": label, "deductions": deductions}
