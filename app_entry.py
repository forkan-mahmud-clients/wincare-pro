"""WinCare Pro entry point.

No arguments  -> Windows GUI.
CLI arguments -> headless commands (scan / duplicates / health / --version),
used by CI smoke tests. WinCare Pro is free: no license checks anywhere.
"""

import sys
from pathlib import Path


def _bootstrap_src_path() -> None:
    """Make ``pccleaner`` importable when run unpackaged.

    The package lives in ``src/pccleaner``; nothing installs it and no
    PYTHONPATH is set in CI or on a dev machine, so a bare
    ``python app_entry.py --remote-server`` (exactly how the background
    server/watchdog are spawned unpackaged) died with
    ModuleNotFoundError before it could answer. The frozen PyInstaller
    exe bundles the package, so this is a no-op there.
    """
    if getattr(sys, "frozen", False):
        return
    src = Path(__file__).resolve().parent / "src"
    if (src / "pccleaner" / "__init__.py").is_file():
        entry = str(src)
        if entry not in sys.path:
            sys.path.insert(0, entry)


_bootstrap_src_path()


def main() -> int:
    # 0.1.9: Mobile Control runs as separate background processes so
    # closing/freezing this GUI (or an installer closing it) can never
    # drop the phone connection. No GUI libraries load in these modes.
    if len(sys.argv) > 1 and sys.argv[1] == "--remote-server":
        from pccleaner.server_process import run_server
        return run_server()
    if len(sys.argv) > 1 and sys.argv[1] == "--remote-watchdog":
        from pccleaner.server_process import run_watchdog
        return run_watchdog()
    if len(sys.argv) > 1:
        from pccleaner.cli import main as cli_main

        return cli_main(sys.argv[1:])
    from pccleaner.gui import main as gui_main

    return gui_main(sys.argv)


if __name__ == "__main__":
    sys.exit(main())
