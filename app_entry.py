"""WinCare Pro entry point.

No arguments  -> Windows GUI.
CLI arguments -> headless commands (scan / duplicates / health / --version),
used by CI smoke tests. WinCare Pro is free: no license checks anywhere.
"""

import sys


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
