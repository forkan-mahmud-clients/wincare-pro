"""0.3.6: click/scroll must land on the tapped point, never silently.

User screenshot 2026-12-24 13:07: tap ripple on Hunter's "Google
Search Lead" menu, menu never opens, scroll dead too, no toast.
Silent paths found in audit: SetCursorPos coordinates are
DPI-virtualised while capture is physical (click lands scaled away
from the tap), SendInput=0 fell back to mouse_event whose result is
unknowable yet answered ok, and the cursor was never verified.
Fix: absolute VIRTUALDESK batch injection + GetCursorPos verify +
retry + raised error (phone toast) + connlog coordinates/result.
"""
import pathlib
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
MAIN = (ROOT / "android/app/src/main/java/com/dgrowth/wincarepro"
        "/MainActivity.kt").read_text(encoding="utf-8")
SERVER = (ROOT / "src/pccleaner/remote_server.py").read_text(
    encoding="utf-8")


def bare_injector():
    from pccleaner.remote_server import InputInjector
    inj = InputInjector.__new__(InputInjector)
    inj.available = True
    inj.force_local = True
    inj._helper = None
    inj._preferred_path = None
    inj.last_win_error = 0
    inj._last_scroll_log_at = 0.0
    inj._check_blocked = lambda: None
    inj._attach_input_desktop = lambda: {}
    inj.screen_size = lambda: (1920, 1080)
    inj.virtual_rect = lambda: (0, 0, 1920, 1080)
    inj.foreground_info = lambda: {}
    inj._mouse_input = lambda flags, data=0, dx=0, dy=0: (flags, data, dx, dy)
    return inj


class AbsoluteCoordTest(unittest.TestCase):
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

    def test_absolute_coord_single_monitor(self):
        from pccleaner.remote_server import absolute_coord
        self.assertEqual(absolute_coord(0.0, 1920, 0, 1920), 0)
        self.assertEqual(absolute_coord(1.0, 1920, 0, 1920), 65535)
        self.assertAlmostEqual(absolute_coord(0.5, 1920, 0, 1920),
                               32768, delta=20)

    def test_absolute_coord_negative_origin_monitor(self):
        # Second monitor left of primary: virtual origin -1920,
        # width 3840. Primary left edge (frac 0) is virtual middle.
        from pccleaner.remote_server import absolute_coord
        self.assertAlmostEqual(absolute_coord(0.0, 1920, -1920, 3840),
                               32768, delta=20)
        self.assertEqual(absolute_coord(1.0, 1920, -1920, 3840), 65535)
        # Menu tap ~24% across primary stays 24% of primary, mapped
        # into the right half of the virtual desktop.
        v = absolute_coord(0.24, 1920, -1920, 3840)
        self.assertGreater(v, 32768)
        self.assertAlmostEqual((v / 65535 - 0.5) * 2, 0.24, delta=0.01)

    def test_absolute_coord_clamps(self):
        from pccleaner.remote_server import absolute_coord
        self.assertEqual(absolute_coord(-1, 1920, 0, 1920), 0)
        self.assertEqual(absolute_coord(2, 1920, 0, 1920), 65535)


class VerifiedInjectionTest(unittest.TestCase):
    def test_click_batch_move_down_up_absolute(self):
        inj = bare_injector()
        inj.cursor_pos = lambda: (460, 486)  # near 0.24/0.45 of 1920x1080
        batches = []
        inj._send_batch = lambda inputs: batches.append(inputs) or len(inputs)
        with mock.patch("pccleaner.remote_server.log_event") as log:
            result = inj.click(0.24, 0.45)
        self.assertTrue(result["ok"])
        flags = [i[0] for b in batches for i in b]
        move = 0x0001 | 0x8000 | 0x4000
        self.assertEqual(flags, [move, move, 0x0002, move, 0x0004])
        # Absolute coords ride in every batch item.
        self.assertTrue(all(i[2] > 0 and i[3] > 0
                            for b in batches for i in b))
        log.assert_called()
        self.assertEqual(log.call_args[0][0], "input_click")
        self.assertIn("result=ok", log.call_args[0][1])

    def test_cursor_mismatch_retries_then_raises(self):
        from pccleaner.remote_server import InputBlocked
        inj = bare_injector()
        inj.cursor_pos = lambda: (10, 10)  # never reaches target
        inj._send_batch = lambda inputs: len(inputs)
        inj._user32 = mock.Mock()
        inj._user32.SetCursorPos.return_value = True
        inj._ctypes = mock.Mock()
        inj._ctypes.set_last_error = lambda v: None
        inj._ctypes.get_last_error = lambda: 0
        with mock.patch("pccleaner.remote_server.log_event"):
            with self.assertRaises(InputBlocked) as ctx:
                inj.click(0.24, 0.45)
        self.assertEqual(ctx.exception.reason, "cursor_mismatch")
        inj._user32.SetCursorPos.assert_called_once()

    def test_cursor_retry_via_setcursorpos_recovers(self):
        inj = bare_injector()
        positions = iter([(10, 10), (460, 486), (460, 486)])
        inj.cursor_pos = lambda: next(positions, (460, 486))
        inj._send_batch = lambda inputs: len(inputs)
        inj._user32 = mock.Mock()
        inj._user32.SetCursorPos.return_value = True
        inj._ctypes = mock.Mock()
        inj._ctypes.set_last_error = lambda v: None
        inj._ctypes.get_last_error = lambda: 0
        with mock.patch("pccleaner.remote_server.log_event"):
            self.assertTrue(inj.click(0.24, 0.45)["ok"])

    def test_partial_batch_raises_not_silent(self):
        from pccleaner.remote_server import InputBlocked
        inj = bare_injector()
        inj.cursor_pos = lambda: (460, 486)
        calls = {"n": 0}
        def partial(inputs):
            calls["n"] += 1
            return len(inputs) if calls["n"] == 1 else 1  # down lost
        inj._send_batch = partial
        with mock.patch("pccleaner.remote_server.log_event"):
            with self.assertRaises(InputBlocked) as ctx:
                inj.click(0.24, 0.45)
        self.assertEqual(ctx.exception.reason, "send_input_failed")

    def test_scroll_batch_and_log_rate_limit(self):
        inj = bare_injector()
        inj.cursor_pos = lambda: (960, 540)
        batches = []
        inj._send_batch = lambda inputs: batches.append(inputs) or len(inputs)
        with mock.patch("pccleaner.remote_server.log_event") as log:
            for _ in range(5):
                self.assertTrue(inj.scroll(-360, 0.5, 0.5)["ok"])
        wheel = [i for b in batches for i in b if i[0] == 0x0800]
        self.assertEqual(len(wheel), 5)
        self.assertTrue(all(i[1] == -360 & 0xFFFFFFFF or i[1] == -360
                            for i in wheel))
        scroll_logs = [c for c in log.call_args_list
                       if c[0][0] == "input_scroll"]
        self.assertEqual(len(scroll_logs), 1)  # 1/s rate limit

    def test_scroll_partial_batch_raises(self):
        from pccleaner.remote_server import InputBlocked
        inj = bare_injector()
        inj.cursor_pos = lambda: (960, 540)
        calls = {"n": 0}
        def partial(inputs):
            calls["n"] += 1
            return len(inputs) if calls["n"] == 1 else 0
        inj._send_batch = partial
        with mock.patch("pccleaner.remote_server.log_event"):
            with self.assertRaises(InputBlocked):
                inj.scroll(-360, 0.5, 0.5)


class PhoneFeedbackTest(unittest.TestCase):
    def test_scroll_failure_toast_bengali_throttled(self):
        self.assertIn("Scroll পৌঁছায়নি — আবার drag করুন", MAIN)
        self.assertIn("lastScrollToastAt", MAIN)
        self.assertIn('label == "Scroll"', MAIN)

    def test_click_failure_toast_kept(self):
        self.assertIn("Click পৌঁছায়নি — আবার tap করুন", MAIN)

    def test_server_returns_click_scroll_result(self):
        self.assertIn('url.path in ("/api/click", "/api/scroll")', SERVER)
        self.assertIn("MOUSEEVENTF_VIRTUALDESK", SERVER)
        self.assertIn("_move_abs_verified", SERVER)


if __name__ == "__main__":
    unittest.main()
