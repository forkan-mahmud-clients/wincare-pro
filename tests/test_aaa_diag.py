"""Temporary CI diagnostic: surface Windows failure via annotation."""
import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class DiagTests(unittest.TestCase):
    def test_diag(self):
        if os.environ.get("WINCARE_DIAG") == "1":
            self.skipTest("inner")
        env = dict(os.environ, WINCARE_DIAG="1")
        # Run every other test module in a subprocess; on failure
        # emit the tail as a GitHub annotation (logs need auth).
        mods = sorted(
            f"tests.{p.stem}" for p in (ROOT / "tests").glob("test_*.py")
            if p.stem != "test_aaa_diag")
        r = subprocess.run(
            [sys.executable, "-m", "unittest", *mods],
            cwd=ROOT, env=env, capture_output=True, text=True,
            timeout=900)
        if r.returncode != 0:
            tail = (r.stdout + r.stderr)[-3500:]
            msg = tail.replace("%", "%25").replace("\r", "") \
                      .replace("\n", "%0A")
            print(f"::error title=DIAG::{msg}", flush=True)
        self.assertEqual(r.returncode, 0, "see DIAG annotation")
