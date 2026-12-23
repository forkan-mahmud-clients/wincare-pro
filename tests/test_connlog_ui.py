"""0.3.0 connection-log UI: the log must actually show and copy.

Regression: showConnectionLog() used openWindow(), which adds the
panel to the desktop windowLayer — detached after showControl()
replaced the content view, so nothing showed and nothing was
clickable/copyable. The log is now a real full screen with big
Copy/Share/Refresh buttons, selectable text, auto-load, and
visible error/empty states. PC Copy gets in-card status feedback.
"""
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))


def _main_activity() -> str:
    return (ROOT / "android/app/src/main/java/com/dgrowth/"
            "wincarepro/MainActivity.kt").read_text(encoding="utf-8")


def _log_fn(src: str) -> str:
    start = src.index("private fun showConnectionLog()")
    end = src.index("// ---------- status / apps / launchers ----------",
                    start)
    return src[start:end]


class AndroidLogUiTests(unittest.TestCase):
    def test_log_is_full_screen_not_detached_window(self):
        fn = _log_fn(_main_activity())
        self.assertIn("setContentView(scrollRoot(root))", fn)
        self.assertNotIn("openWindow(", fn)

    def test_open_window_guards_detached_layer(self):
        src = _main_activity()
        self.assertIn("!layer.isAttachedToWindow", src)

    def test_big_copy_share_refresh_and_selectable_text(self):
        fn = _log_fn(_main_activity())
        for needle in ('bigButton("📋 Copy log"', 'bigButton("↗ Share log"',
                       'bigButton("↻ Refresh', "setTextIsSelectable(true)",
                       "Intent.ACTION_SEND", "createChooser",
                       "copyToClipboard"):
            self.assertIn(needle, fn)

    def test_auto_load_and_visible_error_empty_states(self):
        fn = _log_fn(_main_activity())
        self.assertIn("loadLog()  // auto-load on open", fn)
        self.assertIn("/api/connlog", fn)
        self.assertIn("HTTP $code", fn)          # non-200 shown
        self.assertIn("log খালি", fn)            # empty shown
        self.assertIn("PC পাওয়া যাচ্ছে না", fn)  # unreachable shown
        # Copyable text is seeded before the fetch, never empty.
        self.assertIn('var logText = "WinCare Pro 0.3.2 connection log',
                      fn)

    def test_entry_button_is_big(self):
        src = _main_activity()
        self.assertIn('bigButton("🧾 Connection log', src)
        self.assertIn("minHeight = dp(58)", src)

    def test_version_029_vc21(self):
        from pccleaner import __version__
        self.assertEqual(__version__, "0.3.2")
        build = (ROOT / "android/build.sh").read_text(encoding="utf-8")
        self.assertIn('VERSION_NAME="0.3.2"', build)
        self.assertIn("VERSION_CODE=24", build)


class PcLogCopyTests(unittest.TestCase):
    def test_gui_copy_feedback_in_log_card(self):
        gui = (ROOT / "src/pccleaner/gui.py").read_text(encoding="utf-8")
        self.assertIn("conn_log_status", gui)
        self.assertIn('copy_log_btn.setProperty("class", "green")', gui)
        self.assertIn("Log is empty so far", gui)
        self.assertIn("Could not read", gui)

    def test_format_events_text_empty_and_order(self):
        with tempfile.TemporaryDirectory() as td:
            os.environ["WINCARE_DATA_DIR"] = td
            try:
                from pccleaner.connlog import (format_events_text,
                                               log_event, recent_events)
                self.assertEqual(recent_events(5), [])
                self.assertIn("empty", format_events_text([]))
                log_event("input_error", "send_input_failed win_error=5")
                text = format_events_text(recent_events(5), "hdr")
                self.assertIn("hdr", text)
                self.assertIn("win_error=5", text)
            finally:
                os.environ.pop("WINCARE_DATA_DIR", None)


if __name__ == "__main__":
    unittest.main()
