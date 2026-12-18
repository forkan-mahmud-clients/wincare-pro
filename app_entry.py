"""WinCare Pro entry point.

No arguments  -> Windows GUI.
CLI arguments -> headless commands (scan / duplicates / health / --version),
used by CI smoke tests. WinCare Pro is free: no license checks anywhere.
"""

import sys


def main() -> int:
    if len(sys.argv) > 1:
        from pccleaner.cli import main as cli_main

        return cli_main(sys.argv[1:])
    from pccleaner.gui import main as gui_main

    return gui_main(sys.argv)


if __name__ == "__main__":
    sys.exit(main())
