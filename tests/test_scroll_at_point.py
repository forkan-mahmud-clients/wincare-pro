"""0.3.4: drag-scroll must scroll at the finger, not the parked cursor.

User (2026-12-24): "আগে হাত দিয়ে মোবাইলে স্ক্রল করতে পারতাম এখন
সেটা নাই" — one-finger drag scroll stopped working. Root cause:
Android sent /api/scroll {d,n} with no x,y and the server wheeled at
wherever the cursor was parked (taskbar/desktop/other window), so
the page under the finger never scrolled.
"""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
MAIN = (ROOT / "android/app/src/main/java/com/dgrowth/wincarepro"
        "/MainActivity.kt").read_text(encoding="utf-8")
SERVER = (ROOT / "src/pccleaner/remote_server.py").read_text(
    encoding="utf-8")


class ScrollAtPointTest(unittest.TestCase):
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

    def test_android_scroll_always_carries_xy(self):
        # Exactly one /api/scroll send site, and it carries x,y.
        self.assertEqual(MAIN.count('send("/api/scroll"'), 1)
        self.assertIn('.put("x", x).put("y", y)', MAIN)
        self.assertIn("private fun scrollAt(", MAIN)
        self.assertIn("private fun scrollAtCursor(", MAIN)

    def test_drag_and_fling_scroll_at_finger(self):
        self.assertIn("fracXY(e.x, e.y)?.let { (x, y) ->", MAIN)
        self.assertIn("scrollAt(flingX, flingY,", MAIN)

    def test_two_finger_and_buttons_scroll_at_point(self):
        # Trackpad two-finger + side/card buttons: cursor point.
        self.assertIn("if (fullscreen && fsTrackpad) scrollAtCursor(d, 2)",
                      MAIN)
        self.assertGreaterEqual(MAIN.count("scrollAtCursor("), 5)

    def test_server_moves_before_wheel(self):
        self.assertIn("def _scroll_local(self, delta, fx=None, fy=None):", SERVER)
        body = SERVER.split("def _scroll_local(self, delta", 1)[1][:900]
        self.assertLess(body.index("_move_abs_verified(fx, fy"),
                        body.index("MOUSEEVENTF_WHEEL"))
        self.assertIn('sx, sy = data.get("x"), data.get("y")', SERVER)

    def test_hints_explain_scroll_per_mode(self):
        self.assertIn("এক আঙুল drag = scroll", MAIN)
        self.assertIn("দুই আঙুল drag", MAIN)
        self.assertIn("zoom বন্ধ, drag-scroll ফিরবে", MAIN)


if __name__ == "__main__":
    unittest.main()
