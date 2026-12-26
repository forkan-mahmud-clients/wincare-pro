"""0.3.4: one tap must click/select.

User (2026-12-24): "ওয়ান ট্যাপে ক্লিক হয়না বা সিলেক্ট হয়না".
Root cause: tap slop was 12dp and drag-scroll started past the same
12dp, so normal finger drift during a tap became a scroll and the
click was lost. Server click also sent down/up with no gap.
"""
import pathlib
import time
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
MAIN = (ROOT / "android/app/src/main/java/com/dgrowth/wincarepro"
        "/MainActivity.kt").read_text(encoding="utf-8")
SERVER = (ROOT / "src/pccleaner/remote_server.py").read_text(
    encoding="utf-8")


class OneTapClickTest(unittest.TestCase):
    def test_version_035(self):
        from pccleaner import __version__
        self.assertEqual(__version__, "0.3.6")
        build = (ROOT / "android/build.sh").read_text(encoding="utf-8")
        self.assertIn('VERSION_NAME="0.3.6"', build)
        self.assertIn("VERSION_CODE=28", build)
        self.assertIn('APP_VERSION = "0.3.6"', MAIN)
        self.assertIn('#define AppVersion "0.3.6"',
                      (ROOT / "installer/WinCarePro.iss").read_text(
                          encoding="utf-8"))

    def test_tap_tolerance_24dp(self):
        self.assertIn("val tapSlop = dp(24).toFloat()", MAIN)
        self.assertIn("FullscreenMath.isTap(held, maxMoved, tapSlop)",
                      MAIN)

    def test_scroll_threshold_matches_tap_slop(self):
        # Small movement neither scrolls nor loses the click.
        self.assertIn("if (!scrolling && moved > tapSlop) {", MAIN)
        # Trackpad/pan keep the tighter 12dp threshold.
        self.assertIn("if (!cursorDragging && moved > slop)", MAIN)
        self.assertIn("if (!panning && moved > slop)", MAIN)

    def test_long_press_uses_tap_slop(self):
        self.assertIn("maxMoved, tapSlop))", MAIN)
        self.assertIn("if (maxMoved > tapSlop) cancelLong()", MAIN)

    def test_click_failure_is_never_silent(self):
        self.assertIn("Click পৌঁছায়নি — আবার tap করুন", MAIN)
        self.assertIn('if (label == "Click")', MAIN)

    def test_server_click_holds_down(self):
        body = SERVER.split("def _click_local(self", 1)[1][:2600]
        self.assertLess(body.index("_mouse_input(down"),
                        body.index("time.sleep(0.06)"))
        self.assertLess(body.index("time.sleep(0.06)"),
                        body.index("_mouse_input(up"))

    def test_server_click_timing_real(self):
        # Behavioural: down -> held -> up; double = two such clicks.
        # Hold is sleep(0.06) in code; Windows timer granularity
        # measures it as low as 0.046s on CI, so assert >=0.04:
        # still proves a real hold, not a no-gap down/up.
        # with down-to-down well inside Windows' 500ms window.
        from pccleaner.remote_server import InputInjector
        inj = InputInjector.__new__(InputInjector)
        inj.available = True
        inj.force_local = True
        inj._helper = None
        inj._preferred_path = None
        inj._check_blocked = lambda: None
        inj._move_abs_verified = lambda fx, fy, kind="move": (1, 2, 3, 4)
        inj._log_input = lambda *a, **k: None
        events = []
        inj._mouse_input = lambda flag, data=0, dx=0, dy=0: flag
        def fake_batch(inputs):
            for f in inputs:
                if f in (0x0002, 0x0004, 0x0008, 0x0010):
                    events.append((f, time.monotonic()))
            return len(inputs)
        inj._send_batch = fake_batch
        inj.click(0.5, 0.5)
        self.assertEqual([f for f, _ in events], [0x0002, 0x0004])
        self.assertGreaterEqual(events[1][1] - events[0][1], 0.04)
        events.clear()
        inj.click(0.5, 0.5, double=True)
        self.assertEqual([f for f, _ in events],
                         [0x0002, 0x0004, 0x0002, 0x0004])
        self.assertLess(events[2][1] - events[0][1], 0.5)
        self.assertGreaterEqual(events[1][1] - events[0][1], 0.04)
        self.assertGreaterEqual(events[3][1] - events[2][1], 0.04)


if __name__ == "__main__":
    unittest.main()
