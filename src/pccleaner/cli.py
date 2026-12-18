from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .core import (
    ScanTarget,
    default_windows_targets,
    find_duplicates,
    health_snapshot,
    is_blocked_path,
    scan_target,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="pccleaner",
        description="WinCare Pro CLI — scan is read-only; cleaning happens in the GUI with quarantine.",
    )
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Scan known junk locations (read-only)")
    p_scan.add_argument("--path", action="append", default=[],
                        help="Extra folder to scan (repeatable)")

    p_dup = sub.add_parser("duplicates", help="Find duplicate files (read-only)")
    p_dup.add_argument("paths", nargs="+")
    p_dup.add_argument("--min-size-mb", type=float, default=1.0)

    sub.add_parser("health", help="Disk/RAM/CPU snapshot")

    args = parser.parse_args(argv)

    if args.command == "scan":
        targets = default_windows_targets()
        for i, path in enumerate(args.path):
            targets.append(ScanTarget(f"custom_{i}", f"Custom: {path}", path, "caution"))
        results = []
        for target in targets:
            if is_blocked_path(target.path):
                results.append({"key": target.key, "path": target.path,
                                "blocked": True, "note": "Protected location, never cleaned."})
                continue
            results.append(scan_target(target).to_dict())
        total = sum(r.get("total_bytes", 0) for r in results)
        print(json.dumps({"version": __version__, "mode": "scan-only",
                          "total_junk_bytes": total, "targets": results}, indent=2))
        return 0

    if args.command == "duplicates":
        groups = find_duplicates(args.paths, int(args.min_size_mb * 1024 * 1024))
        print(json.dumps({"version": __version__, "mode": "scan-only",
                          "groups": [g.to_dict() for g in groups]}, indent=2))
        return 0

    if args.command == "health":
        print(json.dumps(health_snapshot(), indent=2))
        return 0

    return 2


if __name__ == "__main__":
    sys.exit(main())
