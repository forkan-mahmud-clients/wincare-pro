"""0.3.2: double-tap opens apps + Close app button (Alt+F4).

User (2026-12-23): "ডাবল ক্লিকে যেনো কম্পিউটার এপস ওপেন করতে পারি৷
আর এপস এক্সিট/ক্লোজ করতে পারি" — double-click must open computer
apps, and apps must be closable from the phone.
"""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
MAIN = (ROOT / "android/app/src/main/java/com/dgrowth/wincarepro"
        "/MainActivity.kt").read_text(encoding="utf-8")
MATH = (ROOT / "android/app/src/main/java/com/dgrowth/wincarepro"
        "/FullscreenMath.kt").read_text(encoding="utf-8")
SERVER = (ROOT / "src/pccleaner/remote_server.py").read_text(
    encoding="utf-8")


class DoubleTapCloseTest(unittest.TestCase):
    def test_version_032(self):
        from pccleaner import __version__
        self.assertEqual(__version__, "0.3.2")
        build = (ROOT / "android/build.sh").read_text(encoding="utf-8")
        self.assertIn('VERSION_NAME="0.3.2"', build)
        self.assertIn("VERSION_CODE=24", build)
        self.assertIn('APP_VERSION = "0.3.2"', MAIN)
        self.assertIn('#define AppVersion "0.3.2"',
                      (ROOT / "installer/WinCarePro.iss").read_text(
                          encoding="utf-8"))

    def test_double_tap_logic_pure(self):
        self.assertIn("const val DOUBLE_TAP_MS = 400L", MATH)
        self.assertIn("fun isDoubleTap(", MATH)

    def test_both_modes_send_double(self):
        # Trackpad + direct both route through isDoubleTap and send
        # one double=true click on the second tap.
        self.assertEqual(MAIN.count("FullscreenMath.isDoubleTap("), 2)
        self.assertEqual(MAIN.count("double = dbl"), 2)
        # First tap stays an immediate single click (no delay added).
        self.assertIn("Immediate click at the cursor — no delay", MAIN)

    def test_other_gestures_clear_double_tap(self):
        # Scroll/pan/trackpad-drag/long-press/multitouch clear state.
        self.assertGreaterEqual(MAIN.count("lastTapAt = 0L"), 6)

    def test_close_app_button(self):
        self.assertIn('"⏻ Close"', MAIN)
        self.assertIn('"Close app on PC"', MAIN)
        self.assertIn('put("key", "alt+f4")', MAIN)
        # Never auto-retried: a second Alt+F4 would close the next app.
        self.assertIn("allowRetry = false", MAIN)
        self.assertIn("app বন্ধ পাঠানো হয়েছে", MAIN)
        # Distinct from fullscreen-exit ✕ (which still only exits).
        self.assertIn('"Exit full screen"', MAIN)
        self.assertIn("closeFullscreen()", MAIN)

    def test_server_supports_alt_f4_and_double(self):
        self.assertIn('"alt": 0x12', SERVER)
        self.assertIn('"f4": 0x73', SERVER)
        self.assertIn("range(2 if double else 1)", SERVER)

    def test_hints(self):
        self.assertIn("double-tap = app open", MAIN)
        self.assertIn("Close বাটন = app বন্ধ", MAIN)


if __name__ == "__main__":
    unittest.main()
