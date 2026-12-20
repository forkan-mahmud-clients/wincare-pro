"""0.2.6 integrity-true UIPI block tests.

0.2.4 real test (2026-12-19): Explorer in front, WinCare 0.2.4
green Administrator line — phone still toasted "সামনের app
Administrator হিসেবে চলছে". Two false-positive routes: the
block compared only TokenElevation booleans, and the phone
showed the Administrator toast for ANY input_blocked reason
(SendInput/SetCursorPos failure, timeout) — a busy-PC failure
looked like an elevation block.

Fix: compare Windows integrity RIDs (block only foreground >
self; equal allowed), unknown never blocks pre-emptively,
self/foreground process + level in health + connlog, phone
Administrator wording only for reason=foreground_elevated.
"""
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

MEDIUM, HIGH, SYSTEM, LOW = 0x2000, 0x3000, 0x4000, 0x1000


def sid_bytes(rid, count=1):
    # S-1-16-<rid>: revision, count, authority(6 BE), subauths LE.
    subs = [16] * (count - 1) + [rid]
    return (bytes([1, count]) + (16).to_bytes(6, "big")
            + b"".join(v.to_bytes(4, "little") for v in subs))


class IntegrityDecisionTests(unittest.TestCase):
    def test_equal_levels_allowed(self):
        from pccleaner.remote_server import uipi_blocked
        # Explorer Medium vs Medium server (the screenshot).
        self.assertFalse(uipi_blocked(MEDIUM, MEDIUM, False, False))
        # Installer High vs Administrator-mode High server.
        self.assertFalse(uipi_blocked(HIGH, HIGH, True, True))

    def test_higher_foreground_blocked(self):
        from pccleaner.remote_server import uipi_blocked
        self.assertTrue(uipi_blocked(MEDIUM, HIGH, False, True))
        self.assertTrue(uipi_blocked(HIGH, SYSTEM, True, True))

    def test_lower_foreground_allowed(self):
        from pccleaner.remote_server import uipi_blocked
        self.assertFalse(uipi_blocked(HIGH, MEDIUM, True, False))
        self.assertFalse(uipi_blocked(MEDIUM, LOW, False, False))

    def test_unknown_never_blocks_preemptively(self):
        from pccleaner.remote_server import uipi_blocked
        self.assertFalse(uipi_blocked(None, HIGH, None, True))
        self.assertFalse(uipi_blocked(MEDIUM, None, False, None))
        self.assertFalse(uipi_blocked(None, None, None, None))

    def test_elevation_fallback_only_when_both_known(self):
        from pccleaner.remote_server import uipi_blocked
        self.assertTrue(uipi_blocked(None, None, False, True))
        self.assertFalse(uipi_blocked(None, None, True, True))
        self.assertFalse(uipi_blocked(None, None, False, False))

    def test_rid_wins_over_contradictory_booleans(self):
        from pccleaner.remote_server import uipi_blocked
        # Equal RIDs allow even if a boolean probe disagreed —
        # the exact false-positive shape.
        self.assertFalse(uipi_blocked(MEDIUM, MEDIUM, False, True))
        self.assertFalse(uipi_blocked(HIGH, HIGH, False, True))

    def test_parse_integrity_rid(self):
        from pccleaner.remote_server import (integrity_level_name,
                                             parse_integrity_rid)
        self.assertEqual(parse_integrity_rid(sid_bytes(MEDIUM)), MEDIUM)
        self.assertEqual(parse_integrity_rid(sid_bytes(HIGH)), HIGH)
        self.assertEqual(
            parse_integrity_rid(sid_bytes(SYSTEM, count=2)), SYSTEM)
        self.assertIsNone(parse_integrity_rid(b""))
        self.assertIsNone(parse_integrity_rid(b"\x01\x01\x00"))
        self.assertIsNone(parse_integrity_rid(bytes([1, 0]) + b"\0" * 6))
        self.assertEqual(integrity_level_name(MEDIUM), "medium")
        self.assertEqual(integrity_level_name(HIGH), "high")
        self.assertEqual(integrity_level_name(None), "unknown")
        self.assertEqual(integrity_level_name(0x2100), "medium_plus")


class ForegroundInfoTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._old = os.environ.get("WINCARE_DATA_DIR")
        os.environ["WINCARE_DATA_DIR"] = str(
            Path(self._tmp.name) / "data dir")

    def tearDown(self):
        if self._old is None:
            os.environ.pop("WINCARE_DATA_DIR", None)
        else:
            os.environ["WINCARE_DATA_DIR"] = self._old
        self._tmp.cleanup()

    def _injector(self, self_rid, fg_rid):
        """InputInjector with token probes + foreground stubbed."""
        from pccleaner import remote_server as rs

        inj = rs.InputInjector.__new__(rs.InputInjector)
        inj.available = True
        inj._self_elevated = None
        inj._self_token = None
        inj._last_integrity_sig = ""

        def tok(pid):
            rid = self_rid if pid == os.getpid() else fg_rid
            return {"elevated": (rid >= HIGH) if rid else None,
                    "elevation_type": None, "integrity_rid": rid,
                    "integrity_level": rs.integrity_level_name(rid),
                    "error": ""}

        return rs, inj, tok

    def test_explorer_equal_medium_not_blocked_and_logged(self):
        from pccleaner.connlog import recent_events
        rs, inj, tok = self._injector(MEDIUM, MEDIUM)
        # Simulate the Windows foreground path on any platform by
        # driving the decision + log pieces foreground_info uses.
        with mock.patch.object(rs, "_process_token_info", tok):
            self_tok = inj.self_token_info()
        self.assertEqual(self_tok["integrity_rid"], MEDIUM)
        self.assertFalse(rs.uipi_blocked(
            self_tok["integrity_rid"], MEDIUM,
            self_tok["elevated"], False))
        info = {"process": "explorer.exe", "title": "Programs",
                "integrity_level": "medium", "integrity_rid": MEDIUM,
                "self_process": "WinCare Pro.exe",
                "self_integrity_level": "medium",
                "self_integrity_rid": MEDIUM, "blocked": False}
        inj._log_integrity(info)
        inj._log_integrity(info)  # same signature: no duplicate
        events = [e for e in recent_events(10)
                  if e["event"] == "input_integrity"]
        self.assertEqual(len(events), 1)
        self.assertIn("explorer.exe(medium/8192)", events[0]["detail"])
        self.assertIn("WinCare Pro.exe(medium/8192)",
                      events[0]["detail"])
        self.assertIn("blocked=False", events[0]["detail"])

    def test_health_carries_levels(self):
        rs, inj, tok = self._injector(HIGH, HIGH)
        with mock.patch.object(rs, "_process_token_info", tok), \
                mock.patch.object(
                    rs.InputInjector, "foreground_info",
                    lambda self: {
                        "available": True, "process": "setup.exe",
                        "integrity_level": "high",
                        "integrity_rid": HIGH,
                        "self_process": "WinCare Pro.exe",
                        "self_integrity_level": "high",
                        "self_integrity_rid": HIGH,
                        "blocked": False, "reason": ""}), \
                mock.patch.object(rs.InputInjector, "cursor_pos",
                                  lambda self: (1, 2)), \
                mock.patch.object(rs, "IS_WINDOWS", False):
            health = inj.health()
        self.assertFalse(health["blocked"])
        self.assertEqual(health["foreground"]["integrity_level"],
                         "high")
        self.assertEqual(
            health["foreground"]["self_integrity_level"], "high")

    def test_failed_self_probe_not_cached(self):
        rs, inj, _tok = self._injector(MEDIUM, MEDIUM)
        calls = []

        def flaky(pid):
            calls.append(pid)
            if len(calls) == 1:
                return {"elevated": None, "elevation_type": None,
                        "integrity_rid": None,
                        "integrity_level": "unknown",
                        "error": "OpenProcessToken:5"}
            return {"elevated": True, "elevation_type": 2,
                    "integrity_rid": HIGH,
                    "integrity_level": "high", "error": ""}

        with mock.patch.object(rs, "_process_token_info", flaky):
            self.assertIsNone(inj.self_elevated())
            self.assertTrue(inj.self_elevated())   # retried, not pinned
            self.assertTrue(inj.self_elevated())   # now cached
        self.assertEqual(len(calls), 2)

    def test_version_025(self):
        from pccleaner import __version__
        self.assertEqual(__version__, "0.2.9")
        build = (ROOT / "android/build.sh").read_text(encoding="utf-8")
        self.assertIn('VERSION_NAME="0.2.9"', build)
        self.assertIn("VERSION_CODE=21", build)
        kt = (ROOT / "android/app/src/main/java/com/dgrowth/"
              "wincarepro/MainActivity.kt").read_text(encoding="utf-8")
        # Administrator toast gated on the real reason.
        self.assertIn('reason == "foreground_elevated"', kt)
        self.assertIn("PC busy — touch পৌঁছায়নি", kt)


if __name__ == "__main__":
    unittest.main()
