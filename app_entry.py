"""WinCare Pro entry point.

No arguments  -> Windows GUI.
CLI arguments -> headless commands (scan / duplicates / health / --version),
used by CI smoke tests. WinCare Pro is free: no license checks anywhere.
"""

import os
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


def _apply_data_dir_arg() -> None:
    """--data-dir=PATH pins the owner's data dir (0.2.2).

    The elevated scheduled task / installer helper may run under
    a different admin profile; without this it reads a different
    %LOCALAPPDATA%\WinCarePro with no desired_on/pairing state,
    the watchdog exits as OFF, and the phone cannot reach the PC.
    """
    rest = []
    for arg in sys.argv[1:]:
        if arg.startswith("--data-dir="):
            os.environ["WINCARE_DATA_DIR"] = arg.split("=", 1)[1]
        else:
            rest.append(arg)
    sys.argv = [sys.argv[0], *rest]


def main() -> int:
    _apply_data_dir_arg()
    # 0.1.9: Mobile Control runs as separate background processes so
    # closing/freezing this GUI (or an installer closing it) can never
    # drop the phone connection. No GUI libraries load in these modes.
    if len(sys.argv) > 1 and sys.argv[1] == "--remote-server":
        from pccleaner.server_process import run_server
        return run_server()
    if len(sys.argv) > 1 and sys.argv[1] == "--remote-watchdog":
        from pccleaner.server_process import run_watchdog
        return run_watchdog()
    # 0.2.1 elevated one-shot helpers (run as Administrator via
    # the installer or the one-time UAC prompt at first enable):
    # register/unregister the highest-privileges scheduled task so
    # phone touch works inside installer windows.
    if len(sys.argv) > 1 and sys.argv[1] == "--register-remote-task":
        from pccleaner.server_process import register_task_helper
        return register_task_helper()
    if len(sys.argv) > 1 and sys.argv[1] == "--register-remote-task-if-wanted":
        from pccleaner.server_process import register_task_helper
        return register_task_helper(if_wanted=True)
    if len(sys.argv) > 1 and sys.argv[1] == "--unregister-remote-task":
        from pccleaner.server_process import unregister_task_helper
        return unregister_task_helper()
    # 0.2.2 installer post-install: if Mobile Control was ON,
    # restore a VERIFIED listening server before finishing.
    if len(sys.argv) > 1 and sys.argv[1] == "--fix-firewall":
        from pccleaner.server_process import fix_firewall_helper
        return fix_firewall_helper()
    # 0.3.1 SYSTEM service mode (AnyDesk model): service
    # supervisor + install/uninstall one-shots. The service
    # spawns the server agent in the console session as SYSTEM
    # so the UAC secure desktop is capturable/clickable.
    if len(sys.argv) > 1 and sys.argv[1] == "--remote-service":
        from pccleaner.service_host import run_service
        return run_service()
    if len(sys.argv) > 1 and sys.argv[1] == "--install-remote-service":
        from pccleaner.service_host import install_service_helper
        return install_service_helper()
    if len(sys.argv) > 1 and sys.argv[1] == "--install-remote-service-if-wanted":
        from pccleaner.service_host import install_service_helper
        return install_service_helper(if_wanted=True)
    if len(sys.argv) > 1 and sys.argv[1] == "--uninstall-remote-service":
        from pccleaner.service_host import uninstall_service_helper
        return uninstall_service_helper()
    if len(sys.argv) > 1 and sys.argv[1] == "--ensure-remote-running":
        from pccleaner.server_process import ensure_remote_helper
        return ensure_remote_helper()
    if len(sys.argv) > 1:
        from pccleaner.cli import main as cli_main

        return cli_main(sys.argv[1:])
    from pccleaner.gui import main as gui_main

    return gui_main(sys.argv)


if __name__ == "__main__":
    sys.exit(main())
